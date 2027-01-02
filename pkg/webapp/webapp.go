// Package webapp describes the web applications a persona runs: what
// answers on which port, the processes that show in ps and netstat, and the
// accounts and files they leave on disk.
//
// Applications answer both the real decoy listener, which records what
// visitors try and runs their commands in the persona's simulated shell, and
// commands run inside the persona, such as curl to localhost, which record
// and run nothing. Both views come from the same code, so they agree.
package webapp

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// MaxBody is the most request body bytes an application is shown.
const MaxBody = 64 << 10

// MaxReadBytes caps how many bytes a web application reads from a simulated
// VFS file in one HTTP response so large synthetic binaries cannot exhaust memory.
const MaxReadBytes = 256 << 10

// Response is an application's answer to one request. Header keys are sent
// as written, so an application can match its real server's casing.
type Response struct {
	Header http.Header
	Body   []byte
	// Raw, if set, is the whole response, status line and headers included,
	// written to a connection the application takes over and then closes,
	// as servers that hijack connections for streams do.
	Raw []byte
	// Stream, if set with Raw, runs after Raw has been written to the hijacked
	// connection (or appended to Raw when hijacking is unavailable) so callers
	// can flush upgrade headers immediately before streaming output.
	Stream func(w io.Writer)
	// Live, if set, writes the response itself, after the request has been
	// recorded, as for a watch that lasts or a protocol upgrade. Status and
	// Header then only describe it for the record.
	Live http.HandlerFunc
	// Packages are the package URLs of artifacts the request fetched, such
	// as a pulled container image, for Atomdrift to analyze.
	Packages []string
	Status   int
}

// Runner records a request as an intrusion session of the given method (such
// as "metabase-validate") for user, runs cmd in the persona's simulated shell
// as that user, and returns its output. cmd may be empty to only record.
// A nil Runner means the request came from inside the persona.
type Runner func(method, user, cmd string) (stdout, stderr string)

// Result includes the exit status of a command simulated by the sensor.
type Result struct {
	Stdout   string
	Stderr   string
	SID      string
	ExitCode int
}

// RequestRecord describes one HTTP or Docker API request independently of any
// intrusion session. SessionSID is set only when handling the request created
// an attack session.
type RequestRecord struct {
	TS              time.Time
	Headers         http.Header
	LocalAddr       string
	ResponseHeaders string
	RemoteAddr      string
	Method          string
	Target          string
	Host            string
	UserAgent       string
	Protocol        string
	SessionSID      string
	Disposition     string
	ResponsePreview string
	Body            []byte
	Port            int
	ResponseBytes   int64
	Status          int
	BodyBytes       int64
	BodyComplete    bool
}

// RequestRecorder persists all handled requests, including probes that do not
// create attack sessions.
type RequestRecorder interface {
	RecordRequest(ctx context.Context, rec *RequestRecord)
}

// ProtocolNamer lets an application distinguish a protocol carried over HTTP,
// such as the Docker Engine API, from ordinary HTTP traffic.
type ProtocolNamer interface {
	RequestProtocol() string
}

type (
	resultRunnerKey       struct{}
	containerRunnerKey    struct{}
	submissionRecorderKey struct{}
	observedRunnerKey     struct{}
	artifactRecorderKey   struct{}
	jsSimulatorKey        struct{}
	fileReaderKey         struct{}
	fileWriterKey         struct{}
	laterKey              struct{}
	terminalKey           struct{}
)

// FileReader is an optional capability implemented by runners (such as
// *holodeck.Holodeck) that read files from the visitor's simulated OS VFS
// overlay as user. It never touches the host filesystem.
type FileReader interface {
	ReadOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string) ([]byte, error)
}

// LimitedFileReader is an optional bounded variant of FileReader.
type LimitedFileReader interface {
	ReadOverlayFileLimit(ctx context.Context, remoteAddr, user, vfsPath string, maxBytes int64) ([]byte, error)
}

// FileWriter is an optional capability implemented by runners (such as
// *holodeck.Holodeck) that write files into the visitor's simulated OS VFS
// overlay as user. It never touches the host filesystem.
type FileWriter interface {
	WriteOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode) error
}

// InternalFileWriter writes simulated service state into the visitor's VFS
// overlay without emitting duplicate malware sample captures.
type InternalFileWriter interface {
	WriteOverlayFileInternal(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode) error
}

// WithFileReader attaches a simulated-VFS file reader to r.
func WithFileReader(r *http.Request, read func(user, p string) ([]byte, error)) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), fileReaderKey{}, read))
}

// ReadFile reads p from the simulated OS VFS as user, respecting the active
// persona's base tree, the visitor's per-IP overlay, and Unix permissions.
// The final return value is false when no VFS reader is attached to r.
func ReadFile(r *http.Request, user, p string) ([]byte, error, bool) {
	if r == nil {
		return nil, nil, false
	}
	read, ok := r.Context().Value(fileReaderKey{}).(func(string, string) ([]byte, error))
	if !ok || read == nil {
		return nil, nil, false
	}
	data, err := read(user, p)
	return data, err, true
}

// WithFileWriter attaches a simulated-VFS file writer to r.
func WithFileWriter(r *http.Request, write func(user, p string, data []byte, mode fs.FileMode) error) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), fileWriterKey{}, write))
}

// WriteFile writes data to p inside the visitor's simulated OS VFS overlay as
// user. The second return value is false when no VFS writer is attached to r.
func WriteFile(r *http.Request, user, p string, data []byte, mode fs.FileMode) (error, bool) {
	if r == nil {
		return nil, false
	}
	write, ok := r.Context().Value(fileWriterKey{}).(func(string, string, []byte, fs.FileMode) error)
	if !ok || write == nil {
		return nil, false
	}
	return write(user, p, data, mode), true
}

// Artifact is decoded request evidence (such as a decompressed backdoor
// script) stored alongside raw HTTP uploads for session logging and analysis.
type Artifact struct {
	Name string
	Data []byte
}

// WithArtifactRecorder attaches a hook so an application can contribute
// decoded artifacts to the request's recorded uploads before running commands.
func WithArtifactRecorder(r *http.Request, add func(Artifact)) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), artifactRecorderKey{}, add))
}

// RecordArtifact attaches a decoded artifact to r's session, if a recorder is present.
func RecordArtifact(r *http.Request, name string, data []byte) {
	if len(data) == 0 {
		return
	}
	if add, ok := r.Context().Value(artifactRecorderKey{}).(func(Artifact)); ok {
		add(Artifact{Name: name, Data: data})
	}
}

// JSEvalRequest describes a Node.js snippet (such as Function(code)() in a
// grafted backdoor) whose return value could not be resolved statically and
// should be simulated by the sensor's LLM in the persona's context. Code is
// treated strictly as untrusted data and never executed. With Language
// LanguageVB, Code is instead VB.NET compiled into an ASP.NET page, and the
// simulated output is the response body it writes.
type JSEvalRequest struct {
	Language    string
	SessionSID  string
	RemoteAddr  string
	Method      string
	User        string
	Hostname    string
	Platform    string
	Arch        string
	NodeVersion string
	Dir         string
	Code        string
	Env         []string
	UID         int
}

// LanguageVB marks a JSEvalRequest whose code is VB.NET in an ASP.NET page.
const LanguageVB = "vbnet"

// JSEvalResult is the simulated return value of Function(code)().
type JSEvalResult struct {
	Output string
	OK     bool
}

// JSSimulator is an optional capability implemented by runners (such as
// *holodeck.Holodeck) that simulate complex Node.js payloads via an LLM
// without executing them.
type JSSimulator interface {
	SimulateJS(ctx context.Context, req *JSEvalRequest) JSEvalResult
}

// WithJSSimulator attaches a Node.js LLM fallback simulator to r.
func WithJSSimulator(r *http.Request, sim func(context.Context, *JSEvalRequest) JSEvalResult) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), jsSimulatorKey{}, sim))
}

// SimulateJS invokes the request's Node.js LLM simulator if one is attached.
func SimulateJS(r *http.Request, req *JSEvalRequest) JSEvalResult {
	if sim, ok := r.Context().Value(jsSimulatorKey{}).(func(context.Context, *JSEvalRequest) JSEvalResult); ok {
		return sim(r.Context(), req)
	}
	return JSEvalResult{}
}

// WithObservedRunner attaches an execution recorder that can keep inert
// evidence alongside the simulated command in a single request session.
func WithObservedRunner(r *http.Request, run func(method, user, cmd, evidence string) Result) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), observedRunnerKey{}, run))
}

// RunObserved passes evidence only to the recorder, never to the shell.
func RunObserved(r *http.Request, fallback Runner, method, user, cmd, evidence string) Result {
	if run, ok := r.Context().Value(observedRunnerKey{}).(func(string, string, string, string) Result); ok {
		return run(method, user, cmd, evidence)
	}
	return RunResult(r, fallback, method, user, cmd)
}

// WithResultRunner lets handlers that report exit status use the same
// recording path as handlers that only consume stdout and stderr.
func WithResultRunner(r *http.Request, run func(string, string, string) Result) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), resultRunnerKey{}, run))
}

// RunResult runs cmd through the request's result runner, or through fallback
// when the request carries none, which yields no exit status.
func RunResult(r *http.Request, fallback Runner, method, user, cmd string) Result {
	if run, ok := r.Context().Value(resultRunnerKey{}).(func(string, string, string) Result); ok {
		return run(method, user, cmd)
	}
	if fallback == nil {
		return Result{}
	}
	stdout, stderr := fallback(method, user, cmd)
	return Result{Stdout: stdout, Stderr: stderr}
}

// A ContainerRunner runs cmd for user in a container, or on the host if cfg
// is nil. It is passed the context of the request given to RunContainer.
type ContainerRunner func(ctx context.Context, method, user, cmd string, cfg *env.ContainerConfig) Result

// WithContainerRunner lets the listener run commands in a simulated container view.
func WithContainerRunner(r *http.Request, run ContainerRunner) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), containerRunnerKey{}, run))
}

// RunContainer uses the container view when the listener supports it.
func RunContainer(r *http.Request, fallback Runner, method, user, cmd string, cfg *env.ContainerConfig) Result {
	if run, ok := r.Context().Value(containerRunnerKey{}).(ContainerRunner); ok {
		return run(r.Context(), method, user, cmd, cfg)
	}
	return RunResult(r, fallback, method, user, cmd)
}

// WithSubmissionRecorder lets handlers record a staged command without
// running it; see RecordSubmission.
func WithSubmissionRecorder(r *http.Request, record func(string, string, string)) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), submissionRecorderKey{}, record))
}

// RecordSubmission records a staged command without starting the runner.
func RecordSubmission(r *http.Request, fallback Runner, method, user, cmd string) {
	if record, ok := r.Context().Value(submissionRecorderKey{}).(func(string, string, string)); ok {
		record(method, user, cmd)
	} else if fallback != nil {
		fallback(method, user, "")
	}
}

// WithLater lets the listener run what an application puts off.
func WithLater(r *http.Request, run func(func(*http.Request))) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), laterKey{}, run))
}

// Later has f called in the background once r has been handled, with a
// request like r whose commands are recorded as sessions of their own. It
// reports whether the listener does so; otherwise f is never called.
func Later(r *http.Request, f func(r *http.Request)) bool {
	run, ok := r.Context().Value(laterKey{}).(func(func(*http.Request)))
	if ok {
		run(f)
	}
	return ok
}

// Terminal is an interactive shell a client opened through an application.
type Terminal struct {
	RW        io.ReadWriter
	Container *env.ContainerConfig
	// Resize delivers the sizes the client's window takes, if not nil.
	Resize <-chan [2]int // columns, rows
	Method string
	User   string
	Cmd    string // what the client asked to run, for the record
}

// WithTerminal lets the listener run interactive shells.
func WithTerminal(r *http.Request, run func(*http.Request, *Terminal) int) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), terminalKey{}, run))
}

// RunTerminal runs an interactive shell on t until it ends and returns its
// exit status; false if the listener has none to offer.
func RunTerminal(r *http.Request, t *Terminal) (int, bool) {
	run, ok := r.Context().Value(terminalKey{}).(func(*http.Request, *Terminal) int)
	if !ok {
		return 0, false
	}
	return run(r, t), true
}

// App is a web application.
type App interface {
	// Respond answers r, whose body has been read into body.
	Respond(r *http.Request, body []byte, run Runner) Response
}

// ProcServer is implemented by applications that can run what a program of
// the simulation asks for, such as a container, as part of its session.
type ProcServer interface {
	App
	// ForProc returns r, which p sent, as one to respond to, and a function
	// that runs what the application puts off, for once r is answered.
	ForProc(p *shell.Proc, r *http.Request) (*http.Request, func())
}

// TLSServer is implemented by applications that stand for a server written
// in Go and reached over TLS, so that net/http's behavior, HTTP/2 included,
// is their own. The listener serves them as they are: no other application's
// exploits are answered on their ports.
type TLSServer interface {
	App
	// TLSConfig returns how the server on port negotiates TLS.
	TLSConfig(port int) *tls.Config
}

// Site is an application listening on a TCP port.
type Site struct {
	App  App
	Addr string // the address it binds, if not every one
	Port int
	TLS  bool
}

// Host is implemented by personas that run web applications.
type Host interface {
	WebSites() []Site
}

// SiteAt returns the site of host listening on port to the network. Sites
// bound to loopback, such as an application behind the front door, are only
// reached from inside the persona.
func SiteAt(host Host, port int) (Site, bool) {
	for _, s := range host.WebSites() {
		if s.Port == port && !Loopback(s.Addr) {
			return s, true
		}
	}
	return Site{}, false
}

// requestedRange returns the part of resp that r asks for with one byte range
// and its Content-Range, if the server advertises ranges. A server may send
// the whole instead, which is the answer to any other range.
func requestedRange(r *http.Request, status int, resp Response) (part []byte, contentRange string) {
	spec, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=")
	first, last, dash := strings.Cut(strings.TrimSpace(spec), "-")
	if !ok || !dash || status != http.StatusOK || r.Method != http.MethodGet && r.Method != http.MethodHead ||
		r.Header.Get("If-Range") != "" || resp.Header.Get("Accept-Ranges") != "bytes" {
		return nil, ""
	}
	size := len(resp.Body)
	from, err := strconv.ParseUint(first, 10, 31)
	to, toErr := strconv.ParseUint(last, 10, 31)
	start, end := int(from), min(int(to), size-1)
	switch {
	case first == "" && toErr == nil: // the last bytes
		start, end = max(size-int(to), 0), size-1
	case err != nil || last != "" && toErr != nil:
		return nil, ""
	case last == "":
		end = size - 1
	default:
	}
	if start > end {
		return nil, ""
	}
	return resp.Body[start : end+1], fmt.Sprintf("bytes %d-%d/%d", start, end, size)
}

// Loopback reports whether addr is a loopback address.
func Loopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// Local adapts app to requests made from inside the persona: nothing is
// recorded or run.
func Local(app App) http.Handler {
	return LocalFS(app, nil)
}

// LocalFS adapts app to requests made from inside the persona against fsys:
// nothing is recorded as an external intrusion, and simulated VFS reads and
// writes see the caller's per-IP overlay under the web service's identity.
func LocalFS(app App, fsys *vfs.FS) http.Handler {
	return LocalProc(app, fsys, nil)
}

// LocalProc is LocalFS for requests of the program p, if not nil. What those
// have app fetch or run is part of p's session.
func LocalProc(app App, fsys *vfs.FS, p *shell.Proc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, MaxBody)) //nolint:errcheck // a short body is answered as sent
		}
		if fsys != nil {
			r = WithFileReader(r, func(user, p string) ([]byte, error) {
				u, g := localIdentity(fsys, user)
				view := &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: u, Group: g}
				return view.ReadFileLimit(path.Clean("/"+VFSPath(p)), MaxReadBytes)
			})
			r = WithFileWriter(r, func(user, p string, data []byte, mode fs.FileMode) error {
				u, g := localIdentity(fsys, user)
				view := &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: u, Group: g, SkipSampleHooks: true}
				return view.WriteFile(path.Clean("/"+VFSPath(p)), data, mode, false)
			})
		}
		var run Runner
		finish := func() {}
		if host, ok := app.(ProcServer); ok && p != nil {
			r, finish = host.ForProc(p, r)
			run = func(string, string, string) (stdout, stderr string) { return "", "" } // p's session has what it asks for
		}
		resp := app.Respond(r, body, run)
		if p != nil && p.Sh.FS.OnPackage != nil {
			for _, purl := range resp.Packages {
				p.Sh.FS.OnPackage(purl)
			}
		}
		Write(w, r, resp)
		finish()
	})
}

// localIdentity resolves user's primary group from fsys's /etc/passwd and
// /etc/group when available so local web requests enforce the same Unix
// permissions as external Holodeck requests.
func localIdentity(fsys *vfs.FS, user string) (name, group string) {
	if user == "" {
		user = fsys.User
	}
	if user == "" {
		user = "www-data"
	}
	if user == fsys.User && fsys.Group != "" {
		return user, fsys.Group
	}
	root := &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: "root", Group: "root", SkipSampleHooks: true}
	if passwd, err := root.ReadFile("/etc/passwd"); err == nil {
		grp, _ := root.ReadFile("/etc/group") //nolint:errcheck // group file is optional
		for _, u := range env.ParsePasswdUsers(string(passwd), string(grp)) {
			if u.Name == user {
				if u.Group != "" {
					return u.Name, u.Group
				}
				return u.Name, u.Name
			}
		}
	}
	return user, user
}

// Write sends resp, keeping its header keys as written. A key the
// application spells in lower case, as Netty-based servers do, replaces the
// header net/http would otherwise add itself. Content-Length is net/http's to
// send, since it frames the body.
//
// A Raw response takes over the connection. Where that is impossible, as
// for requests from inside the persona, Raw is sent as an ordinary body.
// Write returns the response body bytes accepted by the writer.
func Write(w http.ResponseWriter, r *http.Request, resp Response) int64 {
	if resp.Live != nil {
		resp.Live(w, r)
		return 0
	}
	var rawHeaderBytes int
	if resp.Raw != nil {
		if head, _, ok := bytes.Cut(resp.Raw, []byte("\r\n\r\n")); ok {
			rawHeaderBytes = len(head) + 4
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				n, writeErr := conn.Write(resp.Raw)
				written := int64(max(0, n-rawHeaderBytes))
				if writeErr == nil && resp.Stream != nil {
					stream := &countingWriter{Writer: patientWriter{conn}}
					resp.Stream(stream)
					written += stream.written
				}
				_ = conn.Close() //nolint:errcheck // best-effort close
				return written
			}
		}
		if resp.Stream != nil {
			var buf bytes.Buffer
			buf.Write(resp.Raw)
			resp.Stream(&buf)
			resp.Body = buf.Bytes()
		} else {
			resp.Body = resp.Raw
		}
	}
	h := w.Header()
	maps.Copy(h, resp.Header)
	for k := range resp.Header {
		if c := http.CanonicalHeaderKey(k); c != k && c != "Content-Length" {
			h[c] = nil // suppresses net/http's own Date and Content-Type
		}
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	if part, contentRange := requestedRange(r, status, resp); contentRange != "" {
		status, resp.Body = http.StatusPartialContent, part
		h["Content-Range"] = []string{contentRange}
		h["Content-Length"] = []string{strconv.Itoa(len(part))}
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return 0
	}
	n, _ := w.Write(resp.Body) //nolint:errcheck // best-effort response
	return int64(max(0, n-rawHeaderBytes))
}

// A patientWriter bounds each write to a connection, but not the time
// between them, in which a stream may wait for what comes next.
type patientWriter struct{ net.Conn }

func (w patientWriter) Write(p []byte) (int, error) {
	_ = w.SetDeadline(time.Now().Add(30 * time.Second)) //nolint:errcheck // best-effort stream bound
	return w.Conn.Write(p)                              //nolint:wrapcheck // as the net.Conn it stands for
}

type countingWriter struct {
	io.Writer
	written int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.written += int64(n)
	return n, err
}

// Daemon is a process a persona shows running.
type Daemon struct {
	Started time.Time
	App     string // optional logical trap/service name (e.g. "kestra", "geoserver")
	User    string
	Comm    string // process name, as ps -o comm and ss show it
	Args    string // full command line
	Ports   []int  // TCP ports it listens on
	CPU     time.Duration
	PID     int
	PPID    int
	RSSKB   int
	VSZKB   int
}

// EntryApp maps a Holodeck authMethod / intrusion vector (such as
// "http/geoserver-exploit" or "http/kestra-flow") to its logical daemon app
// name, or "" for non-web / unrelated channels (e.g. SSH, Telnet).
func EntryApp(authMethod string) string {
	m := strings.ToLower(authMethod)
	switch {
	case strings.Contains(m, "geoserver"):
		return "geoserver"
	case strings.Contains(m, "kestra"):
		return "kestra"
	case strings.Contains(m, "metabase"):
		return "metabase"
	case strings.Contains(m, "nextjs"), strings.Contains(m, "next-"):
		return "nextjs"
	case strings.Contains(m, "movabletype"), strings.Contains(m, "mt-"):
		return "movabletype"
	case strings.Contains(m, "laravel"):
		return "laravel"
	case strings.Contains(m, "screenconnect"):
		return "screenconnect"
	case strings.Contains(m, "vite"):
		return "vite"
	case strings.Contains(m, "openwebui"):
		return "openwebui"
	case strings.Contains(m, "langflow"):
		return "langflow"
	case strings.Contains(m, "netweaver"):
		return "netweaver"
	case strings.Contains(m, "iis"), strings.Contains(m, "aspnet"):
		return "iis"
	case strings.Contains(m, "aiapi"), strings.Contains(m, "ollama"), strings.Contains(m, "vllm"), strings.Contains(m, "code-runner"):
		return "aiapi"
	case strings.Contains(m, "docker"):
		return "docker"
	case strings.Contains(m, "k8s-"):
		return "kubernetes"
	case strings.Contains(m, "redis"):
		return "redis"
	case strings.Contains(m, "pgsql"), strings.Contains(m, "postgres"):
		return "postgres"
	default:
		return ""
	}
}

func daemonApp(d *Daemon) string {
	if d.App != "" {
		return d.App
	}
	s := strings.ToLower(d.Args + " " + d.Comm)
	switch {
	case strings.Contains(s, "geoserver"):
		return "geoserver"
	case strings.Contains(s, "kestra"):
		return "kestra"
	case strings.Contains(s, "metabase"):
		return "metabase"
	case strings.Contains(s, "next-server"):
		return "nextjs"
	case strings.Contains(s, "screenconnect"):
		return "screenconnect"
	case strings.Contains(s, "vite"):
		return "vite"
	case strings.Contains(s, "k3s"):
		return "kubernetes"
	case strings.Contains(s, "dockerd"), strings.Contains(s, "containerd"):
		return "docker"
	case strings.Contains(s, "redis"):
		return "redis"
	case strings.Contains(s, "postgres"):
		return "postgres"
	case strings.Contains(s, "traefik"):
		return "traefik"
	case strings.Contains(s, "w3wp"), strings.Contains(s, "inetinfo"):
		return "iis"
	case strings.Contains(s, "httpd"), strings.Contains(s, "apache"):
		return "movabletype"
	case strings.Contains(s, "nginx"), strings.Contains(s, "php-fpm"):
		return "laravel"
	default:
		return ""
	}
}

// SelectDaemons resolves port-sharing web traps in ds so that at most one
// daemon owns each listening TCP port. When multiple daemons claim the same
// port, the one matching fsys's recorded entry app (env.MetaEntryApp) wins;
// otherwise the persona's primary (earliest) daemon for that port wins and the
// competing daemon(s) and their child processes are omitted.
func SelectDaemons(ds []Daemon, fsys *vfs.FS) []Daemon {
	if len(ds) <= 1 {
		return ds
	}
	preferred := ""
	if fsys != nil {
		preferred, _ = fsys.Meta(env.MetaEntryApp)
	}
	portOwners := make(map[int][]int)
	for i := range ds {
		for _, port := range ds[i].Ports {
			portOwners[port] = append(portOwners[port], i)
		}
	}
	dropped := make(map[int]bool)
	droppedPIDs := make(map[int]bool)
	for _, owners := range portOwners {
		if len(owners) < 2 {
			continue
		}
		winner := owners[0]
		if preferred != "" {
			for _, idx := range owners {
				if daemonApp(&ds[idx]) == preferred {
					winner = idx
					break
				}
			}
		}
		for _, idx := range owners {
			if idx != winner {
				dropped[idx] = true
				if ds[idx].PID > 0 {
					droppedPIDs[ds[idx].PID] = true
				}
			}
		}
	}
	if len(dropped) == 0 {
		return ds
	}
	// Propagate drops to child processes whose parent daemon was hidden.
	changed := true
	for changed {
		changed = false
		for i := range ds {
			if dropped[i] {
				continue
			}
			if ds[i].PPID > 1 && droppedPIDs[ds[i].PPID] {
				dropped[i] = true
				if ds[i].PID > 0 {
					droppedPIDs[ds[i].PID] = true
				}
				changed = true
			}
		}
	}
	out := make([]Daemon, 0, len(ds)-len(dropped))
	for i := range ds {
		if !dropped[i] {
			out = append(out, ds[i])
		}
	}
	return out
}

// HiddenDaemonPIDs returns the set of PIDs from ds that SelectDaemons omits
// for fsys, for personas that maintain a prebuilt process table.
func HiddenDaemonPIDs(ds []Daemon, fsys *vfs.FS) map[int]bool {
	kept := SelectDaemons(ds, fsys)
	if len(kept) == len(ds) {
		return nil
	}
	keptPIDs := make(map[int]bool, len(kept))
	for i := range kept {
		keptPIDs[kept[i].PID] = true
	}
	hidden := make(map[int]bool, len(ds)-len(kept))
	for i := range ds {
		if ds[i].PID > 0 && !keptPIDs[ds[i].PID] {
			hidden[ds[i].PID] = true
		}
	}
	return hidden
}

// Listeners returns the daemons' listening ports in daemon order, each with
// the daemon holding it.
func Listeners(ds []Daemon) []Listener {
	var out []Listener
	for i := range ds {
		for _, p := range ds[i].Ports {
			out = append(out, Listener{Daemon: ds[i], Port: p})
		}
	}
	return out
}

// Listener is one listening TCP port and its owner.
type Listener struct {
	Daemon Daemon
	Port   int
}

// FormValue returns the first non-empty value among keys, looking in a
// URL-encoded request body before the query string. Pairs are split on "&"
// alone, as CGI programs split them, so a value keeps any ";" in it, which
// net/url's parser would drop along with the whole pair.
func FormValue(r *http.Request, body []byte, keys ...string) string {
	kind, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type")) //nolint:errcheck // an unparsable type reads as URL-encoded
	if kind == "multipart/form-data" {
		values := map[string]string{}
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for part, err := reader.NextPart(); err == nil; part, err = reader.NextPart() {
			name := part.FormName()
			if part.FileName() != "" || values[name] != "" {
				continue
			}
			if data, readErr := io.ReadAll(io.LimitReader(part, MaxBody+1)); readErr == nil && len(data) <= MaxBody {
				values[name] = strings.TrimSpace(string(data))
			}
		}
		for _, key := range keys {
			if values[key] != "" {
				return values[key]
			}
		}
		body = nil
	}
	for _, src := range []string{string(body), r.URL.RawQuery} {
		for _, k := range keys {
			for pair := range strings.SplitSeq(src, "&") {
				name, val, _ := strings.Cut(pair, "=")
				if n, err := url.QueryUnescape(name); err == nil {
					name = n
				}
				if name != k {
					continue
				}
				if v, err := url.QueryUnescape(val); err == nil {
					val = v
				}
				if val = strings.TrimSpace(val); val != "" {
					return val
				}
			}
		}
	}
	return ""
}
