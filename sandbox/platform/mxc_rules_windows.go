//go:build windows

package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/sandbox"
	"github.com/safedep/pmg/sandbox/util"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/windows"
)

// mxcMaxScanEntries bounds the search for credential files. PMG refuses the
// run above the limit, because a partial search can miss a file. Tests lower
// it.
var mxcMaxScanEntries int64 = 1000000

const mxcScanWorkers = 16

// mxcDefaultDir is the directory that npm or pip uses by default on Windows
// for a directory in the built-in profiles. Windows gives a process in MXC a
// LOCALAPPDATA of its own, so toolEnv points the tool back to the directory.
type mxcDefaultDir struct {
	base, dir string
	toolEnv   string
}

var mxcDefaultDirs = map[string]mxcDefaultDir{
	"${HOME}/.npm/**":           {base: "LOCALAPPDATA", dir: "npm-cache", toolEnv: "npm_config_cache"},
	"${XDG_CACHE_HOME}/pip/**":  {base: "LOCALAPPDATA", dir: `pip\Cache`, toolEnv: "PIP_CACHE_DIR"},
	"${XDG_CONFIG_HOME}/pip/**": {base: "APPDATA", dir: "pip"},
}

// mxcPythonDirs hold only Python installs, so a grant there shows no other
// project.
var mxcPythonDirs = []struct{ base, dir string }{
	{"LOCALAPPDATA", `Programs\Python`},
	{"LOCALAPPDATA", "Python"},
	{"APPDATA", `uv\python`},
	{"USERPROFILE", `.pyenv\pyenv-win\versions`},
}

// mxcCAEnvVars name the CA bundle that PMG writes for the run.
var mxcCAEnvVars = []string{"NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "PIP_CERT"}

type mxcAccess int

const (
	mxcNone mxcAccess = iota
	mxcRead
	mxcWrite
)

// mxcHost is the state of one run that the path rules depend on.
type mxcHost struct {
	cwd     string
	tmpDir  string
	program string
	env     []string
}

// mxcRules holds a policy as paths. A directory covers its whole tree. MXC
// takes no patterns, and its nearest rule wins.
type mxcRules struct {
	host  mxcHost
	paths pathResolver

	allowRead, allowWrite, denyRead, denyWrite []string

	// readRoot is set when the policy allows reads of /. The driver then grants
	// the system and toolchain directories and not whole drives, so the
	// credential files of other projects stay unreadable.
	readRoot   bool
	systemDirs []string
}

func newMXCRules(policy *sandbox.SandboxPolicy, host mxcHost) (*mxcRules, error) {
	home, err := platform.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve the home directory: %w", err)
	}
	for _, dir := range []string{host.cwd, home} {
		if util.ContainsGlob(dir) {
			return nil, mxcPolicyError(fmt.Sprintf("the path %s holds a [ character, which a rule reads as a pattern", dir),
				"Move the project to a directory without [ in its path.")
		}
	}

	mandatory, err := mandatoryDenies(policy)
	if err != nil {
		return nil, err
	}

	r := &mxcRules{host: host, paths: pathResolver{}}
	fsPolicy := policy.Filesystem
	writeDirs, err := r.defaultDirs(fsPolicy.AllowWrite, true)
	if err != nil {
		return nil, err
	}
	readPaths, err := r.defaultDirs(fsPolicy.AllowRead, false)
	if err != nil {
		return nil, err
	}
	for _, name := range mxcCAEnvVars {
		if path := envValue(host.env, name); filepath.IsAbs(path) && isRegularFile(path) {
			readPaths = append(readPaths, path)
		}
	}
	if err := r.allow(&r.allowWrite, fsPolicy.AllowWrite, append(writeDirs, host.tmpDir)); err != nil {
		return nil, err
	}
	if err := r.allow(&r.allowRead, fsPolicy.AllowRead, append(readPaths, host.tmpDir)); err != nil {
		return nil, err
	}

	if err := r.allowExecutables(policy.Process.AllowExec); err != nil {
		return nil, err
	}
	if r.readRoot {
		if err := r.allowToolchain(r.paths.resolve(home)); err != nil {
			return nil, err
		}
	}

	// MXC has no exec rule. A program that is not readable cannot start.
	denyRead := slices.Concat(fsPolicy.DenyRead, policy.Process.DenyExec)
	authoredRead, err := r.deny(&r.denyRead, denyRead, mandatory.DenyRead)
	if err != nil {
		return nil, err
	}
	authoredWrite, err := r.deny(&r.denyWrite, fsPolicy.DenyWrite, mandatory.DenyWrite)
	if err != nil {
		return nil, err
	}
	if err := r.denyCredentialFiles(mandatory, authoredRead, authoredWrite); err != nil {
		return nil, err
	}
	return r, nil
}

func mxcPolicyError(message, help string) error {
	return usefulerror.NewUsefulError().
		WithCode(errcodes.SandboxPolicyInvalid).
		WithHumanError("MXC cannot enforce the sandbox policy: " + message).
		WithHelp(help).
		WithAdditionalHelp(mxcDocs).
		Wrap(errors.New(message))
}

func mxcPatternError(rule string) error {
	return mxcPolicyError(fmt.Sprintf("the rule %s is a pattern", rule),
		"MXC takes paths. Replace the rule with a path, or with a directory that ends in /**.")
}

// allow adds paths and the path of each rule. A Unix path such as /usr/**
// names nothing on Windows, so it grants nothing.
func (r *mxcRules) allow(list *[]string, rules, paths []string) error {
	var patterns []string
	for _, rule := range rules {
		path, pattern, err := r.expand(rule)
		if err != nil {
			return err
		}
		switch {
		case path == `\` && list == &r.allowRead:
			r.readRoot = true
		case path == `\`:
			return mxcPolicyError("the policy allows writes to every path", "Name the directories that the command writes to.")
		case !filepath.IsAbs(path):
			log.Debugf("MXC sandbox: %s names no Windows path, so it grants nothing", rule)
		case pattern:
			patterns = append(patterns, path)
		default:
			paths = append(paths, path)
		}
	}
	if err := r.grant(list, paths); err != nil {
		return err
	}

	for _, path := range patterns {
		if !withinAny(r.paths.resolve(patternBase(path)), *list) {
			return mxcPatternError(path)
		}
	}
	return nil
}

// grant adds the target of each path. A package can replace a path that it
// can write with a link, and the link must not add a grant to the next run.
// The check needs all writable directories, so it does not depend on the
// order of the rules. A writable directory is readable only when the policy
// allows reads of /, so a read rule cannot rely on it otherwise.
func (r *mxcRules) grant(list *[]string, paths []string) error {
	granted := slices.Clone(*list)
	if r.readRoot {
		granted = append(granted, r.allowWrite...)
	}
	for _, path := range paths {
		*list = append(*list, r.paths.resolve(path))
	}

	var linked []string
	for _, path := range paths {
		if r.paths.crossesAny(path, r.allowWrite) {
			linked = append(linked, path)
			continue
		}
		granted = append(granted, r.paths.resolve(path))
	}
	for _, path := range linked {
		if target := r.paths.resolve(path); !withinAny(target, granted) {
			return mxcPolicyError(fmt.Sprintf("the path %s goes through a link to %s, and a command can change the link", path, target),
				"Check the link. Then name its target in the rule.")
		}
	}
	return nil
}

// deny adds the path of each rule. It refuses a pattern that can match a path
// the command can reach. denyCredentialFiles handles the mandatory patterns.
// authored holds the ones that the profile also names.
func (r *mxcRules) deny(list *[]string, rules, mandatory []string) (authored []string, err error) {
	granted := slices.Concat(r.allowRead, r.allowWrite)
	for i, rule := range slices.Concat(rules, mandatory) {
		path, pattern, err := r.expand(rule)
		if err != nil {
			return nil, err
		}
		if path == `\` {
			return nil, mxcPolicyError("the policy denies every path", "Name the directories that the policy protects.")
		}
		if pattern && slices.Contains(mandatory, path) {
			if i < len(rules) {
				if filepath.IsAbs(path) {
					base := patternBase(path)
					path = filepath.Join(r.paths.resolve(base), path[len(base):])
				}
				authored = append(authored, path)
			}
			continue
		}
		if strings.HasPrefix(path, `\`) && filepath.VolumeName(path) == "" {
			path = filepath.VolumeName(r.host.cwd) + path
		}
		if !pattern {
			if !filepath.IsAbs(path) {
				path = filepath.Join(r.host.cwd, path)
			}
			r.paths.addPathAndTarget(list, path)
			continue
		}
		if !filepath.IsAbs(path) {
			return nil, mxcPatternError(rule)
		}
		base := r.paths.resolve(patternBase(path))
		if withinAny(base, granted) || slices.ContainsFunc(granted, func(root string) bool { return pathWithin(root, base) }) {
			return nil, mxcPatternError(path)
		}
	}
	return authored, nil
}

// expand returns the path of a rule without a trailing /**. pattern is true
// when the rest still holds a wildcard.
func (r *mxcRules) expand(rule string) (path string, pattern bool, err error) {
	expanded, err := util.ExpandVariablesWith(rule, r.host.cwd, "", r.host.tmpDir)
	if err != nil {
		return "", false, fmt.Errorf("failed to expand the rule %s: %w", rule, err)
	}
	path = strings.TrimSuffix(expanded, `\**`)
	if path == filepath.VolumeName(path) {
		path += `\`
	}
	return path, util.ContainsGlob(path), nil
}

// patternBase returns the directory above the first wildcard of an absolute
// pattern.
func patternBase(path string) string {
	literal := path[:strings.IndexAny(path, "*?[")]
	return filepath.Clean(literal[:strings.LastIndex(literal, `\`)+1])
}

// allowExecutables grants the files that allow_exec names. A directory grants
// nothing, because MXC would also make its other files readable.
func (r *mxcRules) allowExecutables(rules []string) error {
	var files []string
	for _, rule := range rules {
		path, pattern, err := r.expand(rule)
		if err != nil {
			return err
		}
		if !pattern && filepath.IsAbs(path) && isRegularFile(path) {
			files = append(files, path)
		}
	}
	return r.allow(&r.allowRead, files, nil)
}

func (r *mxcRules) defaultDirs(rules []string, create bool) ([]string, error) {
	var dirs []string
	for _, rule := range rules {
		target, ok := mxcDefaultDirs[rule]
		if !ok {
			continue
		}
		base := envValue(r.host.env, target.base)
		if !filepath.IsAbs(base) {
			continue
		}
		dir := filepath.Join(base, target.dir)
		// The parent is not writable in the sandbox, so the tool cannot create
		// its cache directory there.
		if create {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("failed to create the cache directory %s: %w", dir, err)
			}
		}
		dirs = append(dirs, dir)
		if create && target.toolEnv != "" && envValue(r.host.env, target.toolEnv) == "" {
			r.host.env = append(r.host.env, target.toolEnv+"="+dir)
		}
	}
	return dirs, nil
}

// allowToolchain grants reads of Windows, Program Files, the PATH directories
// and the Python that a virtual environment uses.
func (r *mxcRules) allowToolchain(home string) error {
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Windows, windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		dir, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			return fmt.Errorf("failed to resolve a Windows system directory: %w", err)
		}
		r.systemDirs = append(r.systemDirs, dir)
	}
	r.allowRead = append(r.allowRead, r.systemDirs...)

	dirs := filepath.SplitList(envValue(r.host.env, "PATH"))
	python := venvPythonDir(r.host.program)
	if python != "" {
		dirs = append(dirs, r.pythonInstallDirs(python)...)
	}
	for _, dir := range dirs {
		// A package can replace a directory that it can write with a link. The
		// link must not add a grant to the next run.
		if !filepath.IsAbs(dir) || !pathExists(dir) || withinAny(dir, r.allowWrite) || r.paths.crossesAny(dir, r.allowWrite) {
			continue
		}
		target := r.paths.resolve(dir)
		if pathWithin(home, target) || pathWithin(r.paths.resolve(r.host.cwd), target) {
			log.Warnf("MXC sandbox: the PATH directory %s holds the home or project directory, so it stays unreadable", dir)
			continue
		}
		for _, path := range []string{filepath.Clean(dir), target} {
			if !withinAny(path, r.allowRead) {
				r.allowRead = append(r.allowRead, path)
			}
		}
	}

	if python != "" && r.access(r.paths.resolve(python)) == mxcNone {
		return mxcPolicyError(fmt.Sprintf("the pyvenv.cfg of the virtual environment names the Python in %s, and a package can change that file", python),
			"Check that this directory is your Python. Then add --sandbox-allow read="+python)
	}
	return nil
}

// pythonInstallDirs returns the directories of mxcPythonDirs that hold python.
// uv names a Python through a link, and MXC lists a link only when the
// directory above it is readable.
func (r *mxcRules) pythonInstallDirs(python string) []string {
	var dirs []string
	for _, known := range mxcPythonDirs {
		base := envValue(r.host.env, known.base)
		if dir := filepath.Join(base, known.dir); filepath.IsAbs(base) && pathWithin(r.paths.resolve(python), r.paths.resolve(dir)) {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// venvPythonDir returns the Python directory that pyvenv.cfg names for a
// program in a virtual environment. A package can write that file, so the
// caller must not trust the directory.
func venvPythonDir(program string) string {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(program)), "pyvenv.cfg"))
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		key, value, _ := strings.Cut(line, "=")
		if dir := strings.TrimSpace(value); strings.TrimSpace(key) == "home" && filepath.IsAbs(dir) && isRegularFile(filepath.Join(dir, "python.exe")) {
			return dir
		}
	}
	return ""
}

// denyCredentialFiles denies each existing path that a mandatory pattern
// matches in the granted directories, without the Windows and Program Files
// directories. It fails when it cannot finish the search. A path that the
// command creates later is not covered. An exact allow lifts a mandatory
// pattern, and does not lift a pattern that the profile authored.
func (r *mxcRules) denyCredentialFiles(mandatory mandatoryDenySet, authoredRead, authoredWrite []string) error {
	read, err := newMXCGlobs(mandatory.DenyRead)
	if err != nil {
		return err
	}
	write, err := newMXCGlobs(mandatory.DenyWrite)
	if err != nil {
		return err
	}
	profileRead, err := newMXCGlobs(authoredRead)
	if err != nil {
		return err
	}
	profileWrite, err := newMXCGlobs(authoredWrite)
	if err != nil {
		return err
	}
	readable := r.paths.resolveAll(mandatory.expandedAllowRead)
	writable := r.paths.resolveAll(mandatory.expandedAllowWrite)

	var (
		mu      sync.Mutex
		entries atomic.Int64
		group   errgroup.Group
		walk    func(dir string) error
	)
	// check reports whether the search must go below path.
	check := func(path string, isDir bool) (bool, error) {
		if entries.Add(1) > mxcMaxScanEntries {
			return false, fmt.Errorf("it holds more than %d files", mxcMaxScanEntries)
		}
		denyRead := read.match(path) && (!containsPath(readable, path) || profileRead.match(path))
		denyWrite := write.match(path) && (!containsPath(writable, path) || profileWrite.match(path))
		if denyRead || denyWrite {
			mu.Lock()
			defer mu.Unlock()
		}
		if denyRead {
			r.paths.addPathAndTarget(&r.denyRead, path)
		}
		if denyWrite {
			r.paths.addPathAndTarget(&r.denyWrite, path)
		}
		return isDir && (!denyRead || !denyWrite), nil
	}
	walk = func(dir string) error {
		children, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, child := range children {
			path := filepath.Join(dir, child.Name())
			below, err := check(path, child.IsDir())
			if err != nil {
				return err
			}
			if !below || group.TryGo(func() error { return walk(path) }) {
				continue
			}
			if err := walk(path); err != nil {
				return err
			}
		}
		return nil
	}

	roots := slices.DeleteFunc(slices.Concat(r.allowRead, r.allowWrite), func(root string) bool {
		return slices.Contains(r.systemDirs, root)
	})
	group.SetLimit(mxcScanWorkers)
	for i, root := range roots {
		if withinAny(root, roots[:i]) {
			continue
		}
		if target := r.paths.resolve(root); !strings.EqualFold(target, root) && withinAny(target, roots) {
			continue
		}
		// Stat follows a link. Without that, the search would skip its target.
		info, err := os.Stat(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			var below bool
			if below, err = check(root, info.IsDir()); err == nil && below {
				err = walk(root)
			}
		}
		if err = errors.Join(err, group.Wait()); err != nil {
			return mxcPolicyError(fmt.Sprintf("PMG cannot search %s for credential files: %v", root, err),
				"Run the command in the project directory, or remove the rule that allows this directory.")
		}
	}
	return nil
}

// mxcGlobs matches the mandatory patterns. names holds their last elements,
// which rule out most files before the slower path match.
type mxcGlobs struct {
	names []string
	paths *regexp.Regexp
}

func newMXCGlobs(rules []string) (mxcGlobs, error) {
	globs := mxcGlobs{}
	parts := []string{`^$`}
	for _, rule := range rules {
		if !util.ContainsGlob(strings.TrimSuffix(rule, `\**`)) {
			continue
		}
		name := strings.ToLower(filepath.Base(rule))
		if _, err := filepath.Match(name, ""); err != nil {
			return mxcGlobs{}, fmt.Errorf("invalid mandatory deny pattern %q: %w", rule, err)
		}
		globs.names = append(globs.names, name)
		parts = append(parts, util.GlobToRegex(filepath.ToSlash(rule)))
	}

	var err error
	if globs.paths, err = regexp.Compile("(?i)" + strings.Join(parts, "|")); err != nil {
		return mxcGlobs{}, fmt.Errorf("invalid mandatory deny pattern: %w", err)
	}
	return globs, nil
}

func (g mxcGlobs) match(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	return slices.ContainsFunc(g.names, func(pattern string) bool {
		ok, err := filepath.Match(pattern, name)
		return ok || err != nil
	}) && g.paths.MatchString(filepath.ToSlash(path))
}

// access resolves the policy for path. A deny wins over an allow. MXC cannot
// allow a write and deny the read, so such a path is denied.
func (r *mxcRules) access(path string) mxcAccess {
	inWrite := withinAny(path, r.allowWrite)
	read := withinAny(path, r.allowRead) || (r.readRoot && inWrite)
	switch {
	case !read || withinAny(path, r.denyRead):
		return mxcNone
	case inWrite && !withinAny(path, r.denyWrite):
		return mxcWrite
	default:
		return mxcRead
	}
}

// filesystem returns the MXC path rules, and the writable directories that
// must keep their name because a rule names a path directly below them.
func (r *mxcRules) filesystem() (mxcFilesystem, []string) {
	rules := map[string]mxcAccess{}
	pinned := map[string]bool{}

	for _, path := range slices.Concat(r.allowRead, r.allowWrite, r.denyRead, r.denyWrite) {
		access := r.access(path)
		exists := pathExists(path)

		// MXC refuses a rule for a path whose parent does not exist. The rule
		// moves up to the first missing directory, so nothing can create it.
		if !exists {
			for parent := filepath.Dir(path); parent != path && !pathExists(parent); parent = filepath.Dir(path) {
				path = parent
			}
		}

		parent := filepath.Dir(path)
		parentAccess := mxcNone
		if parent != path {
			parentAccess = r.access(parent)
		}
		switch {
		case !exists && (access == mxcWrite || parentAccess != mxcWrite):
			continue
		case access == parentAccess:
			continue
		case parentAccess == mxcWrite:
			pinned[parent] = true
		}
		if current, ok := rules[path]; !ok || access < current {
			rules[path] = access
		}
	}

	out := mxcFilesystem{ReadWrite: []string{}, ReadOnly: []string{}, Denied: []string{}}
	for _, path := range slices.Sorted(maps.Keys(rules)) {
		switch rules[path] {
		case mxcWrite:
			out.ReadWrite = append(out.ReadWrite, path)
		case mxcRead:
			out.ReadOnly = append(out.ReadOnly, path)
		default:
			out.Denied = append(out.Denied, path)
		}
	}
	return out, slices.Sorted(maps.Keys(pinned))
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// pathResolver resolves links and short names in the part of a path that
// exists. It keeps each result, because one policy resolves the same
// directories many times.
type pathResolver map[string]string

func (p pathResolver) resolve(path string) string {
	path = filepath.Clean(path)
	if resolved, ok := p[path]; ok {
		return resolved
	}
	resolved, err := finalPath(path)
	if err != nil || strings.HasPrefix(resolved, `\\`) {
		resolved = path
		if parent := filepath.Dir(path); parent != path {
			resolved = filepath.Join(p.resolve(parent), filepath.Base(path))
		}
	}
	p[path] = resolved
	return resolved
}

// finalPath returns the path that Windows opens for path.
// filepath.EvalSymlinks does not follow a junction.
func finalPath(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(name, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := windows.CloseHandle(handle); err != nil {
			log.Warnf("failed to close %s: %v", path, err)
		}
	}()

	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", fmt.Errorf("the path of %s is too long", path)
	}
	final := windows.UTF16ToString(buf[:n])
	if share, ok := strings.CutPrefix(final, `\\?\UNC\`); ok {
		return `\\` + share, nil
	}
	return strings.TrimPrefix(final, `\\?\`), nil
}

func canonicalPath(path string) string { return pathResolver{}.resolve(path) }

func (p pathResolver) resolveAll(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		if !util.ContainsGlob(path) {
			out = append(out, p.resolve(path))
		}
	}
	return out
}

// addPathAndTarget adds path, and its target when path is a link.
func (p pathResolver) addPathAndTarget(list *[]string, path string) {
	name := filepath.Join(p.resolve(filepath.Dir(path)), filepath.Base(path))
	*list = append(*list, name)
	if target := p.resolve(path); !strings.EqualFold(target, name) {
		*list = append(*list, target)
	}
}

func pathWithin(path, root string) bool {
	path, root = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(root))
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, `\`)+`\`)
}

func withinAny(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return pathWithin(path, root) })
}

// crossesAny reports whether path goes through a link that lies in roots.
func (p pathResolver) crossesAny(path string, roots []string) bool {
	for dir := filepath.Clean(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		link := filepath.Join(p.resolve(filepath.Dir(dir)), filepath.Base(dir))
		target, err := os.Readlink(link)
		if err != nil {
			continue
		}
		if withinAny(link, roots) {
			return true
		}
		// A link that Windows cannot follow resolves to itself. It can be a loop.
		if strings.EqualFold(p.resolve(link), link) {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(link), target)
		}
		if p.crossesAny(target, roots) {
			return true
		}
	}
	return false
}

func containsPath(paths []string, path string) bool {
	return slices.ContainsFunc(paths, func(p string) bool { return strings.EqualFold(p, path) })
}
