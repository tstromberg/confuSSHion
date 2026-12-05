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
	"io"
	"maps"
	"net/http"
	"time"
)

// MaxBody is the most request body bytes an application is shown.
const MaxBody = 64 << 10

// Response is an application's answer to one request. Header keys are sent
// as written, so an application can match its real server's casing.
type Response struct {
	Header http.Header
	Body   []byte
	Status int
}

// Runner records a request as an intrusion session of the given method (such
// as "metabase-validate") for user, runs cmd in the persona's simulated shell
// as that user, and returns its output. cmd may be empty to only record.
// A nil Runner means the request came from inside the persona.
type Runner func(method, user, cmd string) (stdout, stderr string)

// App is a web application.
type App interface {
	// Respond answers r, whose body has been read into body.
	Respond(r *http.Request, body []byte, run Runner) Response
}

// Site is an application listening on a TCP port.
type Site struct {
	App  App
	Port int
	TLS  bool
}

// Host is implemented by personas that run web applications.
type Host interface {
	WebSites() []Site
}

// SiteAt returns the site of host listening on port.
func SiteAt(host Host, port int) (Site, bool) {
	for _, s := range host.WebSites() {
		if s.Port == port {
			return s, true
		}
	}
	return Site{}, false
}

// Local adapts app to requests made from inside the persona: nothing is
// recorded or run.
func Local(app App) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(r.Body, MaxBody)) //nolint:errcheck // a short body is answered as sent
		}
		Write(w, r, app.Respond(r, body, nil))
	})
}

// Write sends resp, keeping its header keys as written.
func Write(w http.ResponseWriter, r *http.Request, resp Response) {
	maps.Copy(w.Header(), resp.Header)
	if _, ok := resp.Header["Date"]; !ok {
		w.Header()["Date"] = []string{time.Now().UTC().Format(http.TimeFormat)}
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp.Body) //nolint:errcheck // best-effort response
	}
}

// Daemon is a process a persona shows running.
type Daemon struct {
	Started time.Time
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

// Listeners returns the daemons' listening ports in daemon order, each with
// the daemon holding it.
func Listeners(ds []Daemon) []Listener {
	var out []Listener
	for _, d := range ds {
		for _, p := range d.Ports {
			out = append(out, Listener{Daemon: d, Port: p})
		}
	}
	return out
}

// Listener is one listening TCP port and its owner.
type Listener struct {
	Daemon Daemon
	Port   int
}
