//go:build linux
// +build linux

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/utils"
	"github.com/safedep/pmg/sandbox"
	"github.com/safedep/pmg/sandbox/util"
)

// bubblewrapPolicyTranslator translates PMG SandboxPolicy to Bubblewrap (bwrap) CLI arguments.
//
// Bubblewrap uses command-line arguments instead of profile files (like Seatbelt).
// The translator generates arguments for:
// - Filesystem bind mounts (--bind, --ro-bind, --dev-bind)
// - Network isolation (--unshare-net)
// - Process isolation (--unshare-pid, --unshare-ipc)
// - Device access (--dev-bind /dev/null, etc.)
// - Essential system permissions
type bubblewrapPolicyTranslator struct {
	config *bubblewrapConfig

	// cwd anchors the "**/<file>" mandatory denies, which bwrap can only
	// enforce on paths it can name. cwdIndex caches one bounded listing of
	// the working directory for all of them.
	cwd      string
	cwdIndex *cwdIndex
}

// newBubblewrapPolicyTranslator creates a new translator with the given config.
func newBubblewrapPolicyTranslator(config *bubblewrapConfig) *bubblewrapPolicyTranslator {
	return &bubblewrapPolicyTranslator{
		config: config,
	}
}

// translate converts a PMG SandboxPolicy to bwrap CLI arguments.
// Returns a slice of arguments to pass to the bwrap command.
func (t *bubblewrapPolicyTranslator) translate(policy *sandbox.SandboxPolicy) ([]string, error) {
	args := []string{}

	cwd, err := os.Getwd()
	if err != nil {
		log.Warnf("sandbox: working directory unknown, nested credential files are not hidden: %v", err)
	}
	t.cwd = cwd
	t.cwdIndex = nil

	// 1. Add essential system permissions (filesystem, proc)
	systemArgs, err := t.addEssentialSystemPermissions()
	if err != nil {
		return nil, fmt.Errorf("failed to add essential system permissions: %w", err)
	}

	args = append(args, systemArgs...)

	// 2. Add isolation namespaces
	isolationArgs := t.addIsolationNamespaces(policy)
	args = append(args, isolationArgs...)

	// 3. Add filesystem rules (allow read, allow write, deny patterns)
	filesystemArgs, err := t.translateFilesystem(policy)
	if err != nil {
		return nil, fmt.Errorf("failed to translate filesystem rules: %w", err)
	}

	args = append(args, filesystemArgs...)

	// 4. Add PTY support if needed
	if utils.SafelyGetValue(policy.AllowPTY) {
		ptyArgs := t.addPTYSupport()
		args = append(args, ptyArgs...)
	}

	args = resolveSymlinkMounts(args)

	// 5. Check total argument limit and log warning if exceeded
	// Do not fail, let bwrap fail naturally if it does.
	if len(args) > t.config.totalArgsLimit {
		log.Warnf("Total bwrap arguments (%d) exceeds safety limit (%d), sandbox may fail with 'Argument list too long' error",
			len(args), t.config.totalArgsLimit)
	}

	log.Debugf("Translated policy '%s' to %d bwrap arguments (limit: %d)", policy.Name, len(args), t.config.totalArgsLimit)

	return args, nil
}

// resolveSymlinkMounts moves each mount whose destination is a symlink inside
// the sandbox to the symlink target. bwrap cannot create a mount point on an
// absolute symlink, and bwrap 0.12 refuses to mount on any symlink.
//
// A symlink is inside the sandbox only when an earlier bind of a parent
// directory exposes it. Otherwise bwrap creates the destination itself, as
// for the essential system paths, and the path stays as it is. The target is
// resolved as the sandbox sees it, which can differ from the host: the mount
// point of a bound directory symlink is a real directory there.
func resolveSymlinkMounts(args []string) []string {
	out := append([]string{}, args...)
	var mounts []bwrapMount
	// The previous --tmpfs destination, before and after resolving, for the
	// --remount-ro that follows it.
	var tmpfsPath, tmpfsTarget string

	for i := 0; i < len(out); i++ {
		var src, dst int
		switch out[i] {
		case "--bind", "--bind-try", "--ro-bind", "--ro-bind-try", "--dev-bind-try":
			src, dst = i+1, i+2
		case "--tmpfs", "--proc":
			src, dst = -1, i+1
		case "--remount-ro":
			if out[i+1] == tmpfsPath {
				out[i+1] = tmpfsTarget
			}
			i++
			continue
		default:
			continue
		}

		path := out[dst]
		hostBind := src >= 0 && out[src] == path
		if target, ok := sandboxSymlinkTarget(mounts, path); ok {
			if hostBind {
				out[src] = target
			}
			out[dst] = target
			log.Debugf("Mounting on '%s', the target of symlink '%s'", target, path)
		}

		if out[i] == "--tmpfs" {
			tmpfsPath, tmpfsTarget = path, out[dst]
		}

		mounts = append(mounts, bwrapMount{
			dest:      out[dst],
			hostBind:  hostBind,
			otherBind: src >= 0 && !hostBind,
		})
		i = dst
	}

	return out
}

// bwrapMount is a mount already in the argument list. hostBind binds a host
// path onto the same path, otherBind binds it onto a different one.
type bwrapMount struct {
	dest      string
	hostBind  bool
	otherBind bool
}

// coveringMount returns the latest mount that decides what path is in the
// sandbox, and whether path is that mount point itself.
func coveringMount(mounts []bwrapMount, path string) (mount bwrapMount, isMountPoint, found bool) {
	for i := len(mounts) - 1; i >= 0; i-- {
		if mounts[i].dest == path {
			return mounts[i], true, true
		}
		if strings.HasPrefix(path, strings.TrimSuffix(mounts[i].dest, "/")+"/") {
			return mounts[i], false, true
		}
	}
	return bwrapMount{}, false, false
}

// sandboxSymlinkTarget returns where path leads when it is a symlink in the
// sandbox. It reports false when path is not one, or when the target cannot
// be established from the mounts.
func sandboxSymlinkTarget(mounts []bwrapMount, path string) (string, bool) {
	// The same limit as the kernel.
	const maxLinks = 40

	if mount, isMountPoint, found := coveringMount(mounts, path); !found || isMountPoint || !mount.hostBind {
		return "", false
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", false
	}

	current := "/"
	pending := strings.Split(path, "/")
	links := 0
	for len(pending) > 0 {
		next := filepath.Join(current, pending[0])
		pending = pending[1:]

		mount, isMountPoint, found := coveringMount(mounts, next)
		if !found || isMountPoint {
			current = next
			continue
		}
		if mount.otherBind {
			return "", false
		}

		if info, err := os.Lstat(next); !mount.hostBind || err != nil || info.Mode()&os.ModeSymlink == 0 {
			current = next
			continue
		}

		link, err := os.Readlink(next)
		links++
		if err != nil || links > maxLinks {
			return "", false
		}
		if filepath.IsAbs(link) {
			current = "/"
		}
		pending = append(strings.Split(link, "/"), pending...)
	}

	if _, err := os.Stat(current); err != nil {
		return "", false
	}

	return current, true
}

// addEssentialSystemPermissions adds bind mounts for essential system paths
// that package managers need to function properly. Device binds are emitted
// separately, after the filesystem rules (see translate).
func (t *bubblewrapPolicyTranslator) addEssentialSystemPermissions() ([]string, error) {
	args := []string{}

	// Add essential system paths (read-only)
	for _, path := range t.config.getEssentialSystemPaths() {
		args = append(args, "--ro-bind-try", path, path)
	}

	// Add proc filesystem (read-only for safety)
	for _, procPath := range t.config.procPaths {
		args = append(args, "--proc", procPath)
	}

	return args, nil
}

// addEssentialDevices binds the essential device files. Emitted between the
// allow mounts and the deny overlays (see translateFilesystem) so a broad
// allow bind cannot shadow them while explicit denies still win.
func (t *bubblewrapPolicyTranslator) addEssentialDevices() []string {
	args := []string{}
	for _, device := range t.config.getEssentialDevices() {
		args = append(args, "--dev-bind-try", device, device)
	}
	return args
}

// addIsolationNamespaces adds namespace isolation arguments based on policy and config.
func (t *bubblewrapPolicyTranslator) addIsolationNamespaces(policy *sandbox.SandboxPolicy) []string {
	args := []string{}

	// Network isolation
	hasAllowRules := len(policy.Network.AllowOutbound) > 0
	hasDenyAll := false
	for _, pattern := range policy.Network.DenyOutbound {
		if pattern == "*:*" {
			hasDenyAll = true
			break
		}
	}

	if t.config.shouldUnshareNetwork(hasAllowRules, hasDenyAll) {
		args = append(args, "--unshare-net")
		log.Debugf("Network isolated (--unshare-net)")
	} else {
		log.Debugf("Network allowed (no --unshare-net)")
	}

	// Note: AllowNetworkBind and Network.AllowBind are not handled here because
	// bwrap's --unshare-net creates a namespace with loopback available, so
	// localhost binding already works. Non-localhost binding requires full host
	// network (no --unshare-net), which is controlled by AllowOutbound rules.

	// PID namespace isolation
	if t.config.unsharePID {
		args = append(args, "--unshare-pid")
	}

	// IPC namespace isolation
	if t.config.unshareIPC {
		args = append(args, "--unshare-ipc")
	}

	// New session
	if t.config.newSession {
		args = append(args, "--new-session")
	}

	// Die with parent
	if t.config.dieWithParent {
		args = append(args, "--die-with-parent")
	}

	return args
}

// translateFilesystem converts filesystem policy rules to bwrap bind mount arguments.
//
// Bubblewrap filesystem isolation works via bind mounts:
// - --ro-bind: Read-only bind mount
// - --bind: Read-write bind mount
// - --dev-bind: Device file bind mount
// - --tmpfs: Temporary file system mount (used to hide specific files/directories)
// - Paths not mounted are inaccessible (deny-by-default)
//
// Strategy:
//  1. Start with essential system paths (added separately)
//  2. Add user-specified allow_read paths FIRST (read-only bind mounts)
//     This establishes the base filesystem view (e.g., "/" for full access)
//  3. Add user-specified allow_write paths SECOND (read-write bind mounts)
//     These OVERRIDE earlier read-only binds (bwrap: later mounts win)
//  4. Bind the writable tmpdir. It is an allow, so it must come before every
//     deny: a deny under the tmpdir (a repository checked out in /tmp) is
//     shadowed when the tmpdir bind comes later.
//  5. Handle deny patterns by mounting /dev/null or read-only for directories
//  6. Add mandatory deny patterns
func (t *bubblewrapPolicyTranslator) translateFilesystem(policy *sandbox.SandboxPolicy) ([]string, error) {
	args := []string{}

	// Track paths we've already bound for read and write to avoid duplicates
	// Bubblewrap later mounts win, so we need to track both read and write bound paths.
	readBoundPaths := make(map[string]bool)
	writeBoundPaths := make(map[string]bool)

	// Add essential system paths to bound paths (already handled separately)
	for _, path := range t.config.getEssentialSystemPaths() {
		readBoundPaths[path] = true
	}

	// Mark tmpdir as already bound (will be handled by addTmpdirSupport())
	// This prevents conflicts from policy patterns like /tmp/**
	tmpDir := os.TempDir()
	writeBoundPaths[tmpDir] = true

	rwDirs := writeBoundDirs(policy.Filesystem.AllowWrite)

	// 1. Process allow_read rules FIRST (read-only bind mounts)
	// This establishes the base read-only filesystem view (including "/" if specified)
	for _, pattern := range policy.Filesystem.AllowRead {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			log.Warnf("Failed to expand variables in allow_read pattern '%s': %v", pattern, err)
			continue
		}

		// Glob chars are handled by the processReadRule function.
		readArgs, err := t.processReadRule(expanded, readBoundPaths, rwDirs)
		if err != nil {
			log.Warnf("Failed to process allow_read rule '%s': %v", expanded, err)
			continue
		}

		args = append(args, readArgs...)
	}

	// 2. Process allow_write rules SECOND (read-write bind mounts)
	// These OVERRIDE earlier read-only binds (bwrap: later mounts win)
	// Use a separate map so we don't skip paths that need write access
	writeBoundPaths[tmpDir] = true // tmpdir handled by addTmpdirSupport
	for _, pattern := range policy.Filesystem.AllowWrite {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			log.Warnf("Failed to expand variables in allow_write pattern '%s': %v", pattern, err)
			continue
		}

		// Glob chars are handled by the processWriteRule function.
		writeArgs, err := t.processWriteRule(expanded, writeBoundPaths, rwDirs)
		if err != nil {
			log.Warnf("Failed to process allow_write rule '%s': %v", expanded, err)
			continue
		}

		args = append(args, writeArgs...)
	}

	// The writable tmpdir is an allow, so it sits before every deny. --bind,
	// not --bind-try, so a missing tmpdir fails loudly.
	args = append(args, "--bind", tmpDir, tmpDir)

	// Essential devices are bound after the allow mounts but before the deny
	// overlays: bwrap mounts in argument order, so a broad allow_read rule
	// (e.g. `/`) emitted above would otherwise shadow the device binds with a
	// plain ro-bind (breaking /dev/null on kernels that restrict device nodes
	// through non-dev binds), while an explicit policy deny on a device must
	// still win by mounting over the rebind.
	args = append(args, t.addEssentialDevices()...)

	// 3. Process deny_write rules after allow_write so read-only binds override writable parents.
	mandatoryResult, err := mandatoryDenies(policy)
	if err != nil {
		return nil, err
	}

	// bwrap has no primitive that denies reads while allowing writes — --bind
	// exposes both, and read-blocking mounts (--tmpfs, --ro-bind /dev/null)
	// also block writes. When the user opts out of write but not read for a
	// mandatory path, the read-side deny is unenforceable; warn so it's not
	// silent.
	suppressedWriteSet := make(map[string]bool, len(mandatoryResult.SuppressedWrite))
	for _, p := range mandatoryResult.SuppressedWrite {
		suppressedWriteSet[p] = true
	}
	for _, p := range mandatoryResult.DenyRead {
		if suppressedWriteSet[p] {
			log.Warnf("sandbox: read-side mandatory deny %q cannot be enforced on linux because allow_write for the same path exposes both read and write; consider also listing the path in allow_read if read access is intended, or remove from allow_write if not", p)
		}
	}

	// A rename of a directory carries the deny overlays below it along. A
	// mount point cannot be renamed, so the directories between a writable
	// base and a deny target are bound onto themselves before the overlays.
	protected := append([]string{}, mandatoryResult.DenyRead...)
	protected = append(protected, mandatoryResult.DenyWrite...)
	protected = append(protected, policy.Filesystem.DenyRead...)
	protected = append(protected, policy.Filesystem.DenyWrite...)
	args = append(args, t.pinProtectedAncestors(protected, rwDirs)...)

	for _, pattern := range policy.Filesystem.DenyRead {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			log.Warnf("Failed to expand variables in deny_read pattern '%s': %v", pattern, err)
			continue
		}

		denyArgs, err := t.processDenyReadRule(expanded)
		if err != nil {
			log.Debugf("Deny read rule '%s' skipped: %v", expanded, err)
			continue
		}

		args = append(args, denyArgs...)
	}

	for _, pattern := range policy.Filesystem.DenyWrite {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			log.Warnf("Failed to expand variables in deny pattern '%s': %v", pattern, err)
			continue
		}

		denyArgs, err := t.processDenyWriteRule(expanded, rwDirs)
		if err != nil {
			log.Debugf("Deny rule '%s' skipped: %v", expanded, err)
			continue
		}

		args = append(args, denyArgs...)
	}

	// A mandatory deny on both sides masks a file with /dev/null. A write-only
	// deny, or one the policy opted into reading, must keep reads working, so
	// it gets a read-only re-bind instead. The earlier allow_read --ro-bind is
	// not sufficient: a later writable parent bind (allow_write ${CWD}/.git/**
	// over allow_read ${CWD}/.git/config) wins in bwrap's last-mount-wins
	// ordering, so the re-bind must come after all allow_write mounts. The
	// write-only case matters for a linked worktree, where .git is a file
	// that names the repository.
	allowReadSet := make(map[string]bool, len(mandatoryResult.expandedAllowRead))
	for _, p := range mandatoryResult.expandedAllowRead {
		allowReadSet[filepath.Clean(p)] = true
	}
	denyReadSet := make(map[string]bool, len(mandatoryResult.DenyRead))
	for _, p := range mandatoryResult.DenyRead {
		denyReadSet[p] = true
	}
	for _, pattern := range mandatoryResult.DenyWrite {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			log.Warnf("Failed to expand variables in deny pattern '%s': %v", pattern, err)
			continue
		}

		var denyArgs []string
		if allowReadSet[filepath.Clean(pattern)] || !denyReadSet[pattern] {
			denyArgs, err = t.processDenyWriteRule(expanded, rwDirs)
		} else {
			denyArgs, err = t.processDenyRule(expanded, rwDirs, allowReadSet)
		}
		if err != nil {
			log.Debugf("Deny rule '%s' skipped: %v", expanded, err)
			continue
		}

		args = append(args, denyArgs...)
	}

	// 4. Tmpfs-hide credential directories. Only paths denied on both sides
	// qualify. A bare tmpfs is writable, so a write into a hidden directory
	// would succeed into the void and report success. --remount-ro makes it
	// fail like it does on the other drivers.
	tmpfsCandidates := intersectStrings(mandatoryResult.DenyRead, mandatoryResult.DenyWrite)
	hiddenDirs := make(map[string]bool)
	for _, pattern := range tmpfsCandidates {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			continue
		}

		var dirsToHide []string
		if util.ContainsGlob(expanded) {
			matches, _, err := t.expandGlobPattern(expanded, t.config.mandatoryDenyScanDepth, t.config.maxGlobPaths)
			if err != nil {
				continue
			}

			dirsToHide = matches
		} else {
			dirsToHide = []string{expanded}
		}

		for _, dir := range dirsToHide {
			if hiddenDirs[dir] {
				continue
			}

			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				args = append(args, "--tmpfs", dir, "--remount-ro", dir)
				hiddenDirs[dir] = true

				log.Debugf("Hiding credential directory '%s' with tmpfs", dir)
			}
		}
	}

	// 5. Process deny_exec rules (mount /dev/null over executables)
	for _, exePath := range policy.Process.DenyExec {
		expanded, err := util.ExpandVariables(exePath)
		if err != nil {
			log.Warnf("Failed to expand variables in deny_exec pattern '%s': %v", exePath, err)
			continue
		}

		// Handle glob patterns (e.g., /usr/bin/python*)
		if util.ContainsGlob(expanded) {
			matches, err := filepath.Glob(expanded)
			if err != nil {
				log.Warnf("Failed to expand deny_exec glob '%s': %v", expanded, err)
				continue
			}
			for _, match := range matches {
				if info, err := os.Stat(match); err == nil && !info.IsDir() {
					args = append(args, "--ro-bind", "/dev/null", match)
					log.Debugf("Blocked execution of '%s'", match)
				}
			}
		} else {
			if info, err := os.Stat(expanded); err == nil && !info.IsDir() {
				args = append(args, "--ro-bind", "/dev/null", expanded)
				log.Debugf("Blocked execution of '%s'", expanded)
			}
		}
	}

	return args, nil
}

// processDenyReadRule hides readable content. Files are masked with /dev/null;
// directories are overlaid with tmpfs so their host contents are not visible.
func (t *bubblewrapPolicyTranslator) processDenyReadRule(path string) ([]string, error) {
	args := []string{}

	if util.ContainsGlob(path) {
		if strings.Contains(path, "**") {
			parentDir := t.extractParentDir(path)
			if parentDir == "" || parentDir == "." {
				return args, nil
			}
			log.Warnf("Deny read glob '%s' uses **; hiding parent directory '%s' to avoid expanding many bubblewrap arguments", path, parentDir)
			return t.processDenyReadRule(parentDir)
		}

		paths, _, err := t.expandGlobPattern(path, t.config.mandatoryDenyScanDepth, t.config.maxGlobPaths)
		if err != nil {
			return args, nil
		}

		for _, p := range paths {
			if info, err := os.Stat(p); err == nil {
				if info.IsDir() {
					args = append(args, "--tmpfs", p)
				} else {
					args = append(args, "--ro-bind", "/dev/null", p)
				}
			}
		}

		return args, nil
	}

	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			args = append(args, "--tmpfs", path)
		} else {
			args = append(args, "--ro-bind", "/dev/null", path)
		}
	} else if os.IsNotExist(err) {
		log.Debugf("Deny read rule: skipping non-existent path '%s'", path)
	}

	return args, nil
}

// processDenyWriteRule handles deny_write rules without masking reads. Files
// and directories are mounted read-only over any earlier writable parent bind.
func (t *bubblewrapPolicyTranslator) processDenyWriteRule(path string, rwDirs map[string]bool) ([]string, error) {
	args := []string{}

	if util.ContainsGlob(path) {
		// "<dir>/**" denies the whole subtree. One read-only bind of the base
		// directory covers every file, including files created later, and
		// skips a walk that per-file binds would need (and would truncate).
		// Other globstar forms ("**/<file>", "<dir>/**/<name>") name a subset
		// of the tree, so they keep the per-match expansion below.
		if baseDir := subtreeBase(path); baseDir != "" {
			if _, err := os.Stat(baseDir); err == nil {
				args = append(args, "--ro-bind-try", baseDir, baseDir)
				log.Debugf("Deny write rule: mounted '%s' as read-only", baseDir)
			} else {
				args = append(args, denyMissingSubtreeArgs(baseDir, rwDirs)...)
			}
			return args, nil
		}

		paths, _, err := t.expandGlobPattern(path, t.config.mandatoryDenyScanDepth, t.config.maxGlobPaths)
		if err != nil {
			return args, nil
		}

		for _, p := range paths {
			if _, err := os.Stat(p); err == nil {
				args = append(args, "--ro-bind-try", p, p)
				log.Debugf("Deny write rule: mounted '%s' as read-only", p)
			}
		}

		return args, nil
	}

	if _, err := os.Stat(path); err == nil {
		args = append(args, "--ro-bind-try", path, path)
		log.Debugf("Deny write rule: mounted '%s' as read-only", path)
	} else if os.IsNotExist(err) {
		log.Debugf("Deny write rule: skipping non-existent path '%s'", path)
	}

	return args, nil
}

// processReadRule handles a single allow_read rule, expanding globs and creating ro-bind mounts.
// A file below a directory in rwDirs gets no mount of its own (see writeBoundDirs).
func (t *bubblewrapPolicyTranslator) processReadRule(path string, boundPaths map[string]bool, rwDirs map[string]bool) ([]string, error) {
	args := []string{}

	// Check if path contains glob pattern
	if util.ContainsGlob(path) {
		// Check if the base directory is already bound
		baseDir := t.extractParentDir(path)
		if boundPaths[baseDir] {
			log.Debugf("Skipping pattern '%s' - base directory '%s' already bound", path, baseDir)
			return args, nil
		}

		// Expand glob pattern to concrete paths with fallback detection
		paths, useFallback, err := t.expandGlobPattern(path, t.config.maxGlobDepth, t.config.maxGlobPaths)
		if err != nil {
			return nil, fmt.Errorf("failed to expand glob pattern: %w", err)
		}

		if useFallback {
			// Coarse-grained: bind parent directory
			for _, parentDir := range paths {
				if !boundPaths[parentDir] {
					args = append(args, "--ro-bind-try", parentDir, parentDir)
					boundPaths[parentDir] = true
					log.Debugf("Coarse-grained fallback: bound parent directory '%s' (read-only)", parentDir)
				}
			}
		} else {
			// Fine-grained: bind individual paths
			for _, p := range paths {
				if isFileUnderBoundDir(p, rwDirs) {
					log.Debugf("Skipping read bind for '%s': a parent directory is bound read-write", p)
					continue
				}
				if !boundPaths[p] {
					args = append(args, "--ro-bind-try", p, p)
					boundPaths[p] = true
				}
			}
		}
	} else {
		// Literal path - create read-only bind
		if isFileUnderBoundDir(path, rwDirs) {
			log.Debugf("Skipping read bind for '%s': a parent directory is bound read-write", path)
			return args, nil
		}
		if !boundPaths[path] {
			args = append(args, "--ro-bind-try", path, path)
			boundPaths[path] = true
		}
	}

	return args, nil
}

// processWriteRule handles a single allow_write rule, expanding globs and creating rw-bind mounts.
// A file below a directory in rwDirs gets no mount of its own (see writeBoundDirs).
func (t *bubblewrapPolicyTranslator) processWriteRule(path string, boundPaths map[string]bool, rwDirs map[string]bool) ([]string, error) {
	args := []string{}

	// Check if path contains glob pattern
	if util.ContainsGlob(path) {
		baseDir := t.extractParentDir(path)

		// Globstar write rules always bind the parent directory read-write. Per-path
		// binds interact badly with earlier read-only parent mounts (e.g. ${CWD}/**)
		// and miss files beyond maxGlobDepth — see https://github.com/safedep/pmg/issues/315.
		// Base dir is the path prefix before the first "/**" (see extractGlobstarWriteBaseDir).
		if strings.Contains(path, "**") {
			baseDir = extractGlobstarWriteBaseDir(path)
			args = append(args, "--bind-try", baseDir, baseDir)
			boundPaths[baseDir] = true
			log.Debugf("Globstar allow_write: bound parent directory '%s' (read-write)", baseDir)
			return args, nil
		}

		// Check if the base directory is already bound (e.g., /tmp already bound, skip /tmp/**)
		if boundPaths[baseDir] {
			log.Debugf("Skipping pattern '%s' - base directory '%s' already bound", path, baseDir)
			return args, nil
		}

		// Expand glob pattern to concrete paths with fallback detection
		paths, useFallback, err := t.expandGlobPattern(path, t.config.maxGlobDepth, t.config.maxGlobPaths)
		if err != nil {
			return nil, fmt.Errorf("failed to expand glob pattern: %w", err)
		}

		if useFallback {
			// Coarse-grained: bind parent directory
			for _, parentDir := range paths {
				if !boundPaths[parentDir] {
					args = append(args, "--bind-try", parentDir, parentDir)
					boundPaths[parentDir] = true
					log.Debugf("Coarse-grained fallback: bound parent directory '%s' (read-write)", parentDir)
				} else {
					log.Debugf("Parent directory '%s' already bound for write, skipping duplicate bind", parentDir)
				}
			}
		} else {
			// Fine-grained: bind individual paths
			for _, p := range paths {
				if isFileUnderBoundDir(p, rwDirs) {
					log.Debugf("Skipping write bind for '%s': a parent directory is bound read-write", p)
					continue
				}

				// Check if path exists - if not, bind parent directory instead
				// This allows creating new directories (e.g., node_modules/** when node_modules doesn't exist)
				pathToBind := p
				if _, err := os.Stat(p); os.IsNotExist(err) {
					parentDir := filepath.Dir(p)
					if parentDir != "" && parentDir != "." && parentDir != "/" {
						pathToBind = parentDir
						log.Debugf("Path '%s' doesn't exist, binding parent '%s' as writable to allow creation", p, parentDir)
					}
				}

				if !boundPaths[pathToBind] {
					args = append(args, "--bind-try", pathToBind, pathToBind)
					boundPaths[pathToBind] = true
				} else {
					// Path already bound, add another bind to upgrade to read-write
					// bwrap: later mounts override earlier ones
					args = append(args, "--bind-try", pathToBind, pathToBind)
					log.Debugf("Path '%s' already bound, adding write bind to override", pathToBind)
				}
			}
		}
	} else {
		// Literal path - create read-write bind
		if isFileUnderBoundDir(path, rwDirs) {
			log.Debugf("Skipping write bind for '%s': a parent directory is bound read-write", path)
			return args, nil
		}
		if !boundPaths[path] {
			args = append(args, "--bind-try", path, path)
			boundPaths[path] = true
		}
	}

	return args, nil
}

// writeBoundDirs returns the directories that allow_write rules bind
// read-write as a whole: the base of every globstar pattern and every literal
// directory. A path below one of them is writable through that mount and must
// not get a mount of its own: a bind mount on a file blocks rename(2) onto it
// inside the sandbox, which breaks package managers that write package.json
// and lockfiles through a sibling temp file and a rename (aube, pnpm).
// Variable expansion errors are reported by the caller's rule loop.
func writeBoundDirs(allowWrite []string) map[string]bool {
	dirs := make(map[string]bool, len(allowWrite))
	for _, pattern := range allowWrite {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			continue
		}

		switch {
		case strings.Contains(expanded, "**"):
			// processWriteRule binds the base with --bind-try, which bubblewrap
			// skips when the directory is missing. Only a directory that exists
			// covers the files below it.
			base := extractGlobstarWriteBaseDir(expanded)
			if info, err := os.Stat(base); err == nil && info.IsDir() {
				dirs[base] = true
			}
		case util.ContainsGlob(expanded):
			// Matches are bound one by one; they never cover a subtree.
		default:
			if info, err := os.Stat(expanded); err == nil && info.IsDir() {
				dirs[expanded] = true
			}
		}
	}

	return dirs
}

// isFileUnderBoundDir reports whether path is not a directory and lies below
// one of dirs. A missing path counts as a file: it is created inside the
// writable directory.
func isFileUnderBoundDir(path string, dirs map[string]bool) bool {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return false
	}

	return isStrictlyUnderBoundDir(path, dirs)
}

// isStrictlyUnderBoundDir reports whether path lies below one of dirs.
func isStrictlyUnderBoundDir(path string, dirs map[string]bool) bool {
	for dir := range dirs {
		if strings.HasPrefix(path, dir+string(filepath.Separator)) {
			return true
		}
	}

	return false
}

// pinProtectedAncestors binds each directory between a writable base and an
// existing deny target onto itself. The base is not pinned: its parent is
// not writable. The deny loops report a pattern that fails to expand.
func (t *bubblewrapPolicyTranslator) pinProtectedAncestors(denyPatterns []string, rwDirs map[string]bool) []string {
	args := []string{}
	pinned := make(map[string]bool)

	for _, pattern := range denyPatterns {
		expanded, err := util.ExpandVariables(pattern)
		if err != nil {
			continue
		}

		for _, target := range denyTargets(expanded) {
			if _, err := os.Stat(target); err != nil {
				continue
			}

			for dir := filepath.Dir(target); isStrictlyUnderBoundDir(dir, rwDirs); dir = filepath.Dir(dir) {
				if pinned[dir] {
					continue
				}
				pinned[dir] = true
				args = append(args, "--bind-try", dir, dir)
				log.Debugf("Pinned '%s' as a mount point: it holds the protected path '%s'", dir, target)
			}
		}
	}

	return args
}

// denyTargets lists the paths a deny pattern overlays. A globstar maps to
// the directory the deny rules hide.
func denyTargets(expanded string) []string {
	if !util.ContainsGlob(expanded) {
		return []string{expanded}
	}

	if strings.Contains(expanded, "**") {
		parent := extractGlobParentDir(expanded)
		if parent == "." {
			return nil
		}
		return []string{parent}
	}

	matches, err := filepath.Glob(expanded)
	if err != nil {
		return nil
	}
	return matches
}

// processDenyRule handles deny rules by mounting /dev/null to prevent file access.
// This technique is borrowed from Anthropic's sandbox-runtime.
// readAllowed lists the paths the policy opted into reading. A match on one of
// them keeps its read-only bind instead of the /dev/null mask, so a glob deny
// never overrides an exact-match read opt-out.
func (t *bubblewrapPolicyTranslator) processDenyRule(path string, rwDirs map[string]bool, readAllowed map[string]bool) ([]string, error) {
	args := []string{}

	// For glob patterns, expand and deny each path
	if util.ContainsGlob(path) {
		if baseDir := subtreeBase(path); baseDir != "" && !pathExists(baseDir) {
			return denyMissingSubtreeArgs(baseDir, rwDirs), nil
		}

		// For deny rules, we scan for existing files matching the pattern
		// Note: For deny rules, we ignore the fallback indicator since we want to
		// deny all matched paths individually for maximum security
		paths, _, err := t.expandGlobPattern(path, t.config.mandatoryDenyScanDepth, t.config.maxGlobPaths)
		if err != nil {
			// If glob expansion fails, it's not critical for deny rules
			return args, nil
		}

		for _, p := range paths {
			info, err := os.Stat(p)
			if err == nil {
				if info.IsDir() || readAllowed[p] {
					// For directories, mount as read-only to prevent writes
					// This overrides any previous writable bind of parent directories
					args = append(args, "--ro-bind-try", p, p)
					log.Debugf("Deny rule: mounted '%s' as read-only", p)
				} else {
					// For files, mount /dev/null to prevent access
					args = append(args, "--ro-bind", "/dev/null", p)
				}
			}
		}
	} else {
		// For literal paths, check if they exist
		if info, err := os.Stat(path); err == nil {
			if info.IsDir() || readAllowed[path] {
				// For directories, mount as read-only to prevent writes
				// This overrides any previous writable bind of parent directories
				args = append(args, "--ro-bind-try", path, path)
				log.Debugf("Deny rule: mounted '%s' as read-only", path)
			} else {
				// File exists - mount /dev/null over it
				args = append(args, "--ro-bind", "/dev/null", path)
			}
		} else if os.IsNotExist(err) {
			// File doesn't exist - skip it
			// IMPORTANT: We cannot use --ro-bind /dev/null for non-existent paths because
			// bwrap creates the file on the host filesystem as a mount point, which leaves
			// empty files (.env, .aws, etc.) in the user's directory after sandbox exits.
			// Non-existent files are harmless (no secrets to leak), and blocking creation
			// in writable directories isn't critical since an attacker creating an empty
			// .env is not a security threat.
			log.Debugf("Deny rule: skipping non-existent path '%s' (bwrap would create empty file as mount point)", path)
		}
	}

	return args, nil
}

// expandGlobPattern expands a glob pattern to a list of concrete paths.
// Implements depth limiting and path count limiting to prevent DoS.
// Returns (paths, useFallback, error) where useFallback indicates if
// coarse-grained parent directory fallback should be used.
func (t *bubblewrapPolicyTranslator) expandGlobPattern(pattern string, maxDepth int, maxPaths int) ([]string, bool, error) {
	if suffix, ok := strings.CutPrefix(pattern, "**/"); ok {
		return t.matchUnderCwd(suffix, maxDepth, maxPaths), false, nil
	}

	// Handle ** globstar patterns specially
	if strings.Contains(pattern, "**") {
		paths, err := t.expandGlobstarPattern(pattern, maxDepth, maxPaths)
		if err != nil {
			return nil, false, err
		}

		// Check if we should use fallback
		if len(paths) > t.config.globFallbackThreshold {
			log.Warnf("Glob pattern '%s' matched %d paths (threshold: %d), using coarse-grained parent directory fallback for scalability",
				pattern, len(paths), t.config.globFallbackThreshold)

			parentDir := t.extractParentDir(pattern)
			return []string{parentDir}, true, nil
		}

		return paths, false, nil
	}

	// Use filepath.Glob for simple patterns (*, ?, [])
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, false, fmt.Errorf("glob expansion failed: %w", err)
	}

	// Check fallback threshold before applying maxPaths limit
	if len(matches) > t.config.globFallbackThreshold {
		log.Warnf("Glob pattern '%s' matched %d paths (threshold: %d), using coarse-grained parent directory fallback for scalability",
			pattern, len(matches), t.config.globFallbackThreshold)
		parentDir := t.extractParentDir(pattern)
		return []string{parentDir}, true, nil
	}

	// Limit number of matches (shouldn't happen if fallback threshold < maxPaths)
	if len(matches) > maxPaths {
		log.Warnf("Glob pattern '%s' matched %d paths, limiting to %d", pattern, len(matches), maxPaths)
		matches = matches[:maxPaths]
	}

	return matches, false, nil
}

func (t *bubblewrapPolicyTranslator) expandGlobstarPattern(pattern string, maxDepth, maxPaths int) ([]string, error) {
	return expandGlobstarPattern(pattern, maxDepth, maxPaths)
}

// matchUnderCwd resolves a "**/<file>" pattern below the working directory.
// The listing is bounded by depth and entry count, so a credential file
// deeper than mandatoryDenyScanDepth or beyond the entry cap stays visible
// under bwrap. Landlock and Seatbelt match the pattern at any depth.
func (t *bubblewrapPolicyTranslator) matchUnderCwd(suffix string, maxDepth, maxPaths int) []string {
	if t.cwd == "" {
		return nil
	}

	if t.cwdIndex == nil {
		tree, complete := scanTree(t.cwd, maxDepth, t.config.cwdScanMaxEntries)
		if !complete {
			log.Warnf("sandbox: nested credential scan of %s stopped at %d entries, deeper files are not hidden", t.cwd, len(tree))
		}
		t.cwdIndex = newCwdIndex(tree)
	}

	matches := t.cwdIndex.matchSuffix(suffix)
	if len(matches) > maxPaths {
		matches = matches[:maxPaths]
	}
	return matches
}

// denyMissingSubtreeArgs hides a deny target that does not exist yet. Only a
// directory below a writable bind needs it: the sandboxed process could
// create it and every file inside. bwrap creates the mount point, so an
// empty read-only directory is what the process sees, and an empty
// directory stays on the host after the run. The direct parent must be an
// existing directory: creating a chain such as .git/hooks in a directory
// that is not a repository would leave a stray .git behind, and in a linked
// worktree or a submodule .git is a file that bwrap cannot mkdir into.
func denyMissingSubtreeArgs(dir string, rwDirs map[string]bool) []string {
	if info, err := os.Stat(filepath.Dir(dir)); err != nil || !info.IsDir() {
		return nil
	}
	for parent := range rwDirs {
		if strings.HasPrefix(dir, parent+string(filepath.Separator)) {
			log.Debugf("Deny rule: hiding missing directory '%s' below writable '%s'", dir, parent)
			return []string{"--tmpfs", dir, "--remount-ro", dir}
		}
	}
	return nil
}

func (t *bubblewrapPolicyTranslator) extractParentDir(pattern string) string {
	return extractGlobParentDir(pattern)
}

// addPTYSupport adds arguments for pseudo-terminal support.
// Required for interactive package manager commands.
func (t *bubblewrapPolicyTranslator) addPTYSupport() []string {
	args := []string{}

	// Bind /dev/pts for PTY allocation
	args = append(args, "--dev-bind-try", "/dev/pts", "/dev/pts")

	// Bind /dev/ptmx for PTY master
	args = append(args, "--dev-bind-try", "/dev/ptmx", "/dev/ptmx")

	return args
}

// addTmpdirSupport adds arguments for temporary directory access.
// Package managers need writable temp space for downloads, extraction, etc.
// intersectStrings returns the order-preserving intersection of a and b.
func intersectStrings(a, b []string) []string {
	bset := make(map[string]bool, len(b))
	for _, x := range b {
		bset[x] = true
	}
	out := []string{}
	for _, x := range a {
		if bset[x] {
			out = append(out, x)
		}
	}
	return out
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// subtreeBase returns the directory a "<dir>/**" deny covers, or "" when the
// pattern is not a plain subtree. A glob in the base, as in "<dir>/*/**",
// names several directories and keeps the per-match expansion.
func subtreeBase(pattern string) string {
	if !strings.HasSuffix(pattern, "/**") {
		return ""
	}
	base := extractGlobstarWriteBaseDir(pattern)
	if util.ContainsGlob(base) {
		return ""
	}
	return base
}
