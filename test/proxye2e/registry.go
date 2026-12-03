package proxye2e

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/cargo"
	"golang.org/x/mod/module"
)

type NpmVersion struct {
	Version     string
	PublishedAt time.Time
	Tarball     []byte

	// NoTime omits the version from the time map, modeling a registry that
	// serves a version with no publish time.
	NoTime bool

	// TarballURL overrides the canonical dist URL, so a test can advertise an
	// opaque or off-host artifact that resolves only through discovery.
	TarballURL string
}

type NpmPackage struct {
	Name          string
	DistTagLatest string
	Versions      []NpmVersion
}

type PypiVersion struct {
	Version      string
	PublishedAt  time.Time
	Bytes        []byte
	Filename     string
	CoreMetadata []byte

	// FileURL overrides the canonical hash-directory file URL a custom pypi
	// mount would otherwise generate, mirroring NpmVersion.TarballURL.
	FileURL string

	// NoUploadTime omits the optional upload-time field of the file, modeling
	// an index that does not serve upload times.
	NoUploadTime bool
}

func (v PypiVersion) filename(name string) string {
	if v.Filename != "" {
		return v.Filename
	}
	return fmt.Sprintf("%s-%s.tar.gz", name, v.Version)
}

type PypiPackage struct {
	Name     string
	Versions []PypiVersion
}

// mount is a host+basePath a custom registry test registers with the mock,
// mirroring the prefix the real interceptor strips before parsing. Several
// mounts can share a host; matchMount picks the longest matching basePath,
// the same rule the interceptor's own registry matching uses.
type mount struct {
	host     string
	basePath string
}

func normalizeMountBasePath(basePath string) string {
	basePath = strings.TrimSuffix(basePath, "/")
	if basePath != "" && !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	return basePath
}

func matchMount(mounts []mount, host, path string) (mount, bool) {
	var best mount
	found := false
	for _, m := range mounts {
		if m.host != host {
			continue
		}
		if m.basePath != "" && path != m.basePath && !strings.HasPrefix(path, m.basePath+"/") {
			continue
		}
		if !found || len(m.basePath) > len(best.basePath) {
			best = m
			found = true
		}
	}
	return best, found
}

type GoVersion struct {
	Version     string
	PublishedAt time.Time
}

type GoModule struct {
	Path     string
	Versions []GoVersion
}

type CargoVersion struct {
	Version     string
	PublishedAt time.Time

	// NoPubTime omits the optional pubtime field from the index line, modeling
	// registries that do not serve publish times.
	NoPubTime bool
}

type CargoCrate struct {
	Name     string
	Versions []CargoVersion
}

// CargoRole says what a custom Cargo mount serves.
type CargoRole uint8

const (
	// CargoServesIndex serves config.json and the sparse index files at the base
	// path.
	CargoServesIndex CargoRole = 1 << iota
	// CargoServesDownloads serves .crate files under the base path, in the
	// <name>/<version>/download and <name>-<version>.crate layouts.
	CargoServesDownloads
)

type RecordedRequest struct {
	Host    string
	Method  string
	Path    string
	Headers http.Header
}

// Registry is an in-process stand-in for the npm and PyPI registries. The proxy
// upstream is redirected here, so it answers for every registry hostname and
// records each request for routing assertions.
type Registry struct {
	mu          sync.Mutex
	npm         map[string]NpmPackage
	pypi        map[string]PypiPackage
	gomod       map[string]GoModule
	cargo       map[string]CargoCrate
	npmMounts   []mount
	pypiMounts  []mount
	cargoMounts []mount
	cargoRoles  map[mount]CargoRole
	requests    []RecordedRequest
	server      *httptest.Server
	plainServer *httptest.Server
	goServer    *httptest.Server
	cargoServer *httptest.Server
}

func newRegistry() *Registry {
	r := &Registry{
		npm:        map[string]NpmPackage{},
		pypi:       map[string]PypiPackage{},
		gomod:      map[string]GoModule{},
		cargo:      map[string]CargoCrate{},
		cargoRoles: map[mount]CargoRole{},
	}
	r.server = httptest.NewTLSServer(http.HandlerFunc(r.serve))
	// Plain-HTTP twin of the registry. A client the kernel redirected from
	// port 80 speaks plain HTTP, and the proxy forwards it as plain HTTP.
	r.plainServer = httptest.NewServer(http.HandlerFunc(r.serve))
	// Plain-HTTP GOPROXY endpoint for the interceptor's out-of-band .info
	// fetches, which go straight to the upstream base URL rather than through
	// the proxy under test. It also serves the /goproxy base path used to
	// exercise GOPROXY path-prefix handling.
	r.goServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.record(req)
		r.serveGoWithOptionalPrefix(w, req)
	}))
	// Plain-HTTP sparse-index endpoint for the cargo interceptor's
	// out-of-band publish-time fetches. The fetch path starts with the host
	// of the endpoint, so the server answers as that endpoint would.
	r.cargoServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.record(req)
		r.serveCargoUpstream(w, req)
	}))
	return r
}

func (r *Registry) addr() string { return r.server.Listener.Addr().String() }

func (r *Registry) plainAddr() string { return r.plainServer.Listener.Addr().String() }

func (r *Registry) goBaseURL() string { return r.goServer.URL }

func (r *Registry) cargoBaseURL() string { return r.cargoServer.URL }

func (r *Registry) close() {
	r.server.Close()
	r.plainServer.Close()
	r.goServer.Close()
	r.cargoServer.Close()
}

func (r *Registry) AddNpm(pkg NpmPackage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.npm[pkg.Name] = pkg
}

func (r *Registry) AddPypi(pkg PypiPackage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pypi[normalizePypiName(pkg.Name)] = pkg
}

func (r *Registry) AddGoModule(mod GoModule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gomod[mod.Path] = mod
}

// AddCustomNpm registers a custom npm mount point: requests to host under
// basePath are served packument/tarball style, exactly like the built-in
// registry.npmjs.org host, using packages registered via AddNpm.
func (r *Registry) AddCustomNpm(host, basePath string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.npmMounts = append(r.npmMounts, mount{host: host, basePath: normalizeMountBasePath(basePath)})
}

// AddCustomPypi registers a custom PyPI Simple API mount point: requests to
// host under basePath are served project-index style using packages
// registered via AddPypi, as PEP 691 JSON or PEP 503 HTML depending on Accept.
func (r *Registry) AddCustomPypi(host, basePath string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pypiMounts = append(r.pypiMounts, mount{host: host, basePath: normalizeMountBasePath(basePath)})
}

// AddCustomCargo registers a custom Cargo mount point on host under basePath,
// serving crates registered via AddCargo in the given roles. A registry that
// serves the index and the downloads under one base, as Gitea does, gets
// both roles.
func (r *Registry) AddCustomCargo(host, basePath string, roles CargoRole) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := mount{host: host, basePath: normalizeMountBasePath(basePath)}
	r.cargoMounts = append(r.cargoMounts, m)
	r.cargoRoles[m] |= roles
}

func (r *Registry) AddCargo(crate CargoCrate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cargo[strings.ToLower(crate.Name)] = crate
}

// Requests returns every request the proxy forwarded upstream, in order.
func (r *Registry) Requests() []RecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecordedRequest, len(r.requests))
	copy(out, r.requests)
	return out
}

// DownloadedTarball reports whether a tarball for the given npm package version
// was fetched from the registry.
func (r *Registry) DownloadedTarball(name, version string) bool {
	want := fmt.Sprintf("/%s/-/%s-%s.tgz", name, name, version)
	for _, req := range r.Requests() {
		if req.Path == want {
			return true
		}
	}
	return false
}

// Requested reports whether the registry received a request for the exact
// host and path. The general-purpose counterpart to
// DownloadedTarball/DownloadedGoZip for a custom mount's arbitrary paths.
func (r *Registry) Requested(host, path string) bool {
	for _, req := range r.Requests() {
		if req.Host == host && req.Path == path {
			return true
		}
	}
	return false
}

func (r *Registry) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, RecordedRequest{Host: hostOnly(req.Host), Method: req.Method, Path: req.URL.Path, Headers: req.Header.Clone()})
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	r.record(req)

	host := hostOnly(req.Host)

	r.mu.Lock()
	npmMount, npmOK := matchMount(r.npmMounts, host, req.URL.Path)
	pypiMount, pypiOK := matchMount(r.pypiMounts, host, req.URL.Path)
	cargoMount, cargoOK := matchMount(r.cargoMounts, host, req.URL.Path)
	r.mu.Unlock()

	switch {
	case npmOK:
		r.serveCustomNpm(w, req, npmMount)
		return
	case pypiOK:
		r.serveCustomPypi(w, req, pypiMount)
		return
	case cargoOK:
		r.serveCustomCargo(w, req, cargoMount)
		return
	}

	switch host {
	case "registry.npmjs.org", "registry.yarnpkg.com":
		r.serveNpm(w, req)
	case "pypi.org":
		r.servePypiSimple(w, req)
	case "files.pythonhosted.org":
		r.servePypiFile(w, req)
	case "proxy.golang.org", "corp.example.com", "goproxy.corp.test":
		r.serveGoWithOptionalPrefix(w, req)
	case "index.crates.io":
		r.serveCargoIndex(w, req.URL.Path)
	case "static.crates.io":
		r.serveCargoDownload(w, req)
	default:
		http.NotFound(w, req)
	}
}

// serveGoWithOptionalPrefix serves the GOPROXY protocol either at the root
// (proxy.golang.org) or under the /goproxy base path (corp.example.com,
// goproxy.corp.test and the corp base URL of the plain-HTTP go server).
func (r *Registry) serveGoWithOptionalPrefix(w http.ResponseWriter, req *http.Request) {
	if strings.HasPrefix(req.URL.Path, "/goproxy/") {
		http.StripPrefix("/goproxy", http.HandlerFunc(r.serveGo)).ServeHTTP(w, req)
		return
	}
	r.serveGo(w, req)
}

// DownloadedGoZip reports whether the module zip for the given path and
// version was fetched from the registry.
func (r *Registry) DownloadedGoZip(modulePath, version string) bool {
	want := "/" + goEscapePath(modulePath) + "/@v/" + goEscapeVersion(version) + ".zip"
	for _, req := range r.Requests() {
		if req.Path == want {
			return true
		}
	}
	return false
}

// serveGo implements a minimal GOPROXY protocol endpoint: .info (with publish
// time), .mod and .zip per registered module version, plus /sumdb/* which the
// real proxy serves for checksum-database lookups.
func (r *Registry) serveGo(w http.ResponseWriter, req *http.Request) {
	p := strings.TrimPrefix(req.URL.Path, "/")

	if strings.HasPrefix(p, "sumdb/") {
		_, _ = w.Write([]byte("e2e-sumdb"))
		return
	}

	escapedPath, versionPart, found := strings.Cut(p, "/@v/")
	if !found {
		http.NotFound(w, req)
		return
	}

	modulePath, err := module.UnescapePath(escapedPath)
	if err != nil {
		http.NotFound(w, req)
		return
	}

	r.mu.Lock()
	mod, ok := r.gomod[modulePath]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}

	ext := path.Ext(versionPart)
	version, err := module.UnescapeVersion(strings.TrimSuffix(versionPart, ext))
	if err != nil {
		http.NotFound(w, req)
		return
	}

	var published time.Time
	versionFound := false
	for _, v := range mod.Versions {
		if v.Version == version {
			published = v.PublishedAt
			versionFound = true
			break
		}
	}
	if !versionFound {
		http.NotFound(w, req)
		return
	}

	switch ext {
	case ".info":
		w.Header().Set("Content-Type", "application/json")
		body, _ := json.Marshal(map[string]string{
			"Version": version,
			"Time":    published.UTC().Format(time.RFC3339),
		})
		_, _ = w.Write(body)
	case ".mod":
		_, _ = fmt.Fprintf(w, "module %s\n", modulePath)
	case ".zip":
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write([]byte("e2e-module-zip"))
	default:
		http.NotFound(w, req)
	}
}

func goEscapePath(p string) string {
	escaped, err := module.EscapePath(p)
	if err != nil {
		return p
	}
	return escaped
}

func goEscapeVersion(v string) string {
	escaped, err := module.EscapeVersion(v)
	if err != nil {
		return v
	}
	return escaped
}

// DownloadedCrate reports whether the .crate file for the given crate version
// was fetched from the registry.
func (r *Registry) DownloadedCrate(name, version string) bool {
	want := fmt.Sprintf("/crates/%s/%s/download", name, version)
	for _, req := range r.Requests() {
		if req.Path == want {
			return true
		}
	}
	return false
}

// RequestForPath returns the first upstream request recorded for path.
func (r *Registry) RequestForPath(path string) (RecordedRequest, bool) {
	for _, req := range r.Requests() {
		if req.Path == path {
			return req, true
		}
	}
	return RecordedRequest{}, false
}

func (r *Registry) serveCustomCargo(w http.ResponseWriter, req *http.Request, m mount) {
	r.serveCargoAs(w, req, m, strings.TrimPrefix(req.URL.Path, m.basePath))
}

// serveCargoAs answers path as the custom Cargo mount m.
func (r *Registry) serveCargoAs(w http.ResponseWriter, req *http.Request, m mount, path string) {
	r.mu.Lock()
	roles := r.cargoRoles[m]
	r.mu.Unlock()

	switch {
	case roles&CargoServesDownloads != 0 && isCargoDownloadPath(path):
		r.serveCargoDownload(w, req)
	case roles&CargoServesIndex != 0:
		r.serveCargoIndex(w, path)
	default:
		http.NotFound(w, req)
	}
}

// serveCargoUpstream answers the out-of-band index fetch at
// /<endpoint host><base path>/<index path>, as that endpoint would.
func (r *Registry) serveCargoUpstream(w http.ResponseWriter, req *http.Request) {
	host, path, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
	path = "/" + path

	r.mu.Lock()
	m, ok := matchMount(r.cargoMounts, host, path)
	r.mu.Unlock()

	switch {
	case ok:
		r.serveCargoAs(w, req, m, strings.TrimPrefix(path, m.basePath))
	case host == "index.crates.io":
		r.serveCargoIndex(w, path)
	default:
		http.NotFound(w, req)
	}
}

// isCargoDownloadPath reports whether path ends in a download layout. A
// version segment tells the download of a crate apart from the index file of
// a crate named download.
func isCargoDownloadPath(path string) bool {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	last := segments[len(segments)-1]
	if last == "download" {
		return len(segments) >= 3 && cargo.IsExactVersion(segments[len(segments)-2])
	}
	return strings.HasSuffix(last, ".crate")
}

// serveCargoIndex implements a minimal sparse index: config.json, and NDJSON
// per registered crate with the optional pubtime field at the sparse-index
// path of the crate.
func (r *Registry) serveCargoIndex(w http.ResponseWriter, path string) {
	if path == "/config.json" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"dl":"https://static.crates.io/crates","api":"https://crates.io"}`)
		return
	}

	trimmed := strings.Trim(path, "/")
	name := trimmed[strings.LastIndex(trimmed, "/")+1:]

	r.mu.Lock()
	crate, ok := r.cargo[strings.ToLower(name)]
	r.mu.Unlock()
	if !ok || cargoTestIndexPath(name) != trimmed {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("ETag", `"e2e-cargo-index"`)
	_, _ = w.Write(buildCargoIndex(crate))
}

func (r *Registry) serveCargoDownload(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte("e2e-crate"))
}

func buildCargoIndex(crate CargoCrate) []byte {
	var b strings.Builder
	for _, v := range crate.Versions {
		line := map[string]any{
			"name":   crate.Name,
			"vers":   v.Version,
			"deps":   []any{},
			"cksum":  "0000000000000000000000000000000000000000000000000000000000000000",
			"yanked": false,
		}
		if !v.NoPubTime {
			line["pubtime"] = v.PublishedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		body, _ := json.Marshal(line)
		b.Write(body)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func (r *Registry) serveNpm(w http.ResponseWriter, req *http.Request) {
	path := strings.Trim(req.URL.Path, "/")

	if strings.Contains(path, "/-/") {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("e2e-tarball"))
		return
	}

	r.mu.Lock()
	pkg, ok := r.npm[path]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(buildPackument(pkg, "https://registry.npmjs.org"))
}

// serveCustomNpm serves a request under a custom npm mount, mirroring
// serveNpm relative to the mount's basePath: a canonical "/-/name-version.tgz"
// path always returns tarball bytes; anything else is a packument lookup.
func (r *Registry) serveCustomNpm(w http.ResponseWriter, req *http.Request, m mount) {
	relative := strings.Trim(strings.TrimPrefix(req.URL.Path, m.basePath), "/")

	if strings.Contains(relative, "/-/") {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("e2e-tarball"))
		return
	}

	r.mu.Lock()
	pkg, ok := r.npm[relative]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(buildPackument(pkg, "https://"+m.host+m.basePath))
}

func (r *Registry) servePypiSimple(w http.ResponseWriter, req *http.Request) {
	name := strings.Trim(strings.TrimPrefix(req.URL.Path, "/simple/"), "/")

	r.mu.Lock()
	pkg, ok := r.pypi[normalizePypiName(name)]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}

	w.Header().Set("Content-Type", pypiSimpleContentType)
	_, _ = w.Write(buildPypiSimple(pkg, pypiFilesBase))
}

// serveCustomPypi serves a request under a custom PyPI Simple API mount,
// mirroring pypiCustomParser's filename-at-any-depth rule: a last segment
// shaped like a distribution filename always returns file bytes; otherwise
// the first segment is a project's Simple API index.
func (r *Registry) serveCustomPypi(w http.ResponseWriter, req *http.Request, m mount) {
	relative := strings.Trim(strings.TrimPrefix(req.URL.Path, m.basePath), "/")
	segments := strings.Split(relative, "/")
	lastSegment := segments[len(segments)-1]

	if isPypiDistFilename(lastSegment) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("e2e-wheel"))
		return
	}

	r.mu.Lock()
	pkg, ok := r.pypi[normalizePypiName(segments[0])]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}

	filesBase := "https://" + m.host + m.basePath
	if wantsHTML(req) {
		w.Header().Set("Content-Type", pypiSimpleHTMLContentType)
		_, _ = w.Write(buildPypiSimpleHTML(pkg, filesBase))
		return
	}

	w.Header().Set("Content-Type", pypiSimpleContentType)
	_, _ = w.Write(buildPypiSimple(pkg, filesBase))
}

func (r *Registry) servePypiFile(w http.ResponseWriter, req *http.Request) {
	if strings.HasSuffix(req.URL.Path, ".metadata") {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, pkg := range r.pypi {
			for _, v := range pkg.Versions {
				if v.CoreMetadata != nil && strings.HasSuffix(req.URL.Path, "/"+v.filename(normalizePypiName(pkg.Name))+".metadata") {
					w.Header().Set("Content-Type", "text/plain")
					if _, err := w.Write(v.CoreMetadata); err != nil {
						log.Warnf("Failed to write test core metadata: %v", err)
					}
					return
				}
			}
		}
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte("e2e-wheel"))
}

const pypiSimpleContentType = "application/vnd.pypi.simple.v1+json"

// pypiSimpleHTMLContentType is the PEP 691 HTML media type served for a
// custom PyPI mount's PEP 503 responses. Plain "text/html" is also treated as
// wanting HTML, since that is what most real Simple API servers send.
const pypiSimpleHTMLContentType = "application/vnd.pypi.simple.v1+html"

const pypiFilesBase = "https://files.pythonhosted.org/packages/source"

func wantsHTML(req *http.Request) bool {
	return strings.Contains(req.Header.Get("Accept"), "html")
}

func isPypiDistFilename(name string) bool {
	for _, ext := range []string{".whl", ".tar.gz", ".tar.bz2", ".tgz", ".zip", ".egg", ".exe"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func buildPackument(pkg NpmPackage, tarballBase string) []byte {
	versions := map[string]any{}
	times := map[string]string{}
	for _, v := range pkg.Versions {
		tarball := v.TarballURL
		if tarball == "" {
			tarball = fmt.Sprintf("%s/%s/-/%s-%s.tgz", tarballBase, pkg.Name, pkg.Name, v.Version)
		}
		versions[v.Version] = map[string]any{
			"name":    pkg.Name,
			"version": v.Version,
			"dist": map[string]any{
				"tarball": tarball,
			},
		}
		if !v.NoTime {
			times[v.Version] = v.PublishedAt.UTC().Format(time.RFC3339)
		}
	}

	latest := pkg.DistTagLatest
	if latest == "" && len(pkg.Versions) > 0 {
		latest = pkg.Versions[len(pkg.Versions)-1].Version
	}

	doc := map[string]any{
		"name":      pkg.Name,
		"dist-tags": map[string]string{"latest": latest},
		"versions":  versions,
		"time":      times,
	}

	body, _ := json.Marshal(doc)
	return body
}

func buildPypiSimple(pkg PypiPackage, filesBase string) []byte {
	norm := normalizePypiName(pkg.Name)
	files := []map[string]any{}
	for _, v := range pkg.Versions {
		filename := v.filename(norm)
		file := map[string]any{
			"filename": filename,
			"url":      pypiFileURL(v.FileURL, filesBase, norm, filename),
			"hashes":   map[string]string{},
		}
		if !v.NoUploadTime {
			file["upload-time"] = v.PublishedAt.UTC().Format(time.RFC3339Nano)
		}
		if v.CoreMetadata != nil {
			file["core-metadata"] = true
		}
		files = append(files, file)
	}

	doc := map[string]any{
		"meta":  map[string]any{"api-version": "1.0"},
		"name":  norm,
		"files": files,
	}

	body, _ := json.Marshal(doc)
	return body
}

// buildPypiSimpleHTML renders the same project index as buildPypiSimple in
// PEP 503 HTML shape: one anchor per version, whose href is the file's
// identity-bearing URL. The anchor text itself is only diagnostic.
func buildPypiSimpleHTML(pkg PypiPackage, filesBase string) []byte {
	norm := normalizePypiName(pkg.Name)
	body := []byte("<!DOCTYPE html><html><body>\n")
	for _, v := range pkg.Versions {
		filename := fmt.Sprintf("%s-%s.tar.gz", norm, v.Version)
		url := pypiFileURL(v.FileURL, filesBase, norm, filename)
		body = fmt.Appendf(body, "<a href=%q>%s</a><br/>\n", url, filename)
	}
	return append(body, "</body></html>"...)
}

// pypiFileURL returns override if set, otherwise the canonical hash-directory
// URL real PyPI uses for files.pythonhosted.org, rooted at filesBase.
func pypiFileURL(override, filesBase, norm, filename string) string {
	if override != "" {
		return override
	}
	return fmt.Sprintf("%s/%c/%s/%s", filesBase, norm[0], norm, filename)
}

func hostOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
