package kubeapi

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Respond implements webapp.App, as the kubelet's own server.
func (k kubelet) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	rq := k.request(r, body, run)
	user, ok := rq.authenticate()
	if !ok {
		return text(http.StatusUnauthorized, "text/plain; charset=utf-8", "Unauthorized")
	}
	rq.user = user
	if resp, no := rq.kubeletForbids(); no {
		return resp
	}
	resp := rq.kubelet()
	resp.Packages = rq.packages
	return resp
}

const plainText = "text/plain; charset=utf-8"

// nosniff answers as http.Error does, newline or not.
func nosniff(code int, body string) webapp.Response {
	resp := text(code, plainText, body)
	resp.Header["X-Content-Type-Options"] = []string{"nosniff"}
	return resp
}

// kubelet answers what the kubelet serves, from the paths below its root.
func (rq *request) kubelet() webapp.Response {
	p := rq.r.URL.Path
	parts := strings.Split(strings.Trim(p, "/"), "/")
	get := rq.r.Method == http.MethodGet || rq.r.Method == http.MethodHead
	noGet := func(allow string) webapp.Response {
		resp := text(http.StatusMethodNotAllowed, plainText, "405: Method Not Allowed")
		resp.Header["Allow"] = []string{allow}
		return resp
	}
	switch parts[0] {
	case "healthz":
		if len(parts) == 1 || slices.Contains([]string{"ping", "log", "syncloop"}, parts[1]) {
			return nosniff(http.StatusOK, "ok")
		}
	case "pods", "runningpods":
		if len(parts) > 1 {
			break
		}
		if !get {
			return noGet("GET")
		}
		if parts[0] == "runningpods" && !strings.HasSuffix(p, "/") {
			return moved(p + "/")
		}
		return rq.nodePods(parts[0] == "runningpods")
	case "configz":
		resp := nosniff(http.StatusOK, rq.a.personalize(string(rq.a.rel.read("kubelet/configz.json"))))
		resp.Header["Content-Type"] = []string{"application/json"}
		return resp
	case "stats":
		if len(parts) == 2 && parts[1] == "summary" {
			return rq.summary()
		}
	case "metrics":
		if resp, ok := rq.kubeletMetrics(strings.Join(parts[1:], "/")); ok {
			return resp
		}
	case "logs":
		if !strings.HasSuffix(p, "/") && len(parts) == 1 {
			return moved("/logs/")
		}
		return rq.hostLog(strings.Join(parts[1:], "/"))
	case "checkpoint":
		if len(parts) == 1 && !strings.HasSuffix(p, "/") {
			return moved("/checkpoint/")
		}
		return text(http.StatusNotFound, plainText, "404: Page Not Found")
	case "debug":
		return text(http.StatusNotFound, plainText, "404: Page Not Found")
	case "containerLogs":
		if len(parts) != 4 {
			return text(http.StatusNotFound, plainText, "404: Page Not Found")
		}
		if !get {
			return noGet("GET")
		}
		return rq.containerLog(parts[1], parts[2], parts[3])
	case "run", "exec", "attach", "portForward":
		want := 4
		if parts[0] == "portForward" {
			want = 3
		}
		if len(parts) != want && len(parts) != want+1 { // a UID may come before the container
			return text(http.StatusNotFound, plainText, "404: Page Not Found")
		}
		if parts[0] == "run" && rq.r.Method != http.MethodPost {
			return noGet("POST")
		}
		if parts[0] == "portForward" {
			return nosniff(http.StatusInternalServerError, "Upgrade request required")
		}
		return rq.kubeletRun(parts[0], parts[1], parts[2], parts[len(parts)-1])
	default:
	}
	return nosniff(http.StatusNotFound, "404 page not found\n")
}

func moved(to string) webapp.Response {
	resp := text(http.StatusMovedPermanently, "text/html; charset=utf-8", "<a href=\""+to+"\">Moved Permanently</a>.\n")
	resp.Header["Location"] = []string{to}
	return resp
}

// find returns the pod at ns and name, and its container.
func (rq *request) pod(ns, name, container string) (pod object, ct any) {
	_ = rq.with(false, func(v view) *status { // a failure leaves pod nil
		pod = v.get(key{"pods", ns, name})
		return nil
	})
	all, _ := containers(sub(pod, "spec"))
	for _, c := range all {
		if str(c, "name") == container {
			ct = c
		}
	}
	return pod, ct
}

func (rq *request) kubeletRun(what, ns, name, container string) webapp.Response {
	pod, ct := rq.pod(ns, name, container)
	q := rq.r.URL.Query()
	argv := q["command"]
	if what == "run" {
		// A v1.34 kubelet takes the command from the URL alone and fails on
		// one sent in the body, as most tools do: record what was meant.
		argv = strings.Fields(q.Get("cmd"))
		if len(argv) == 0 {
			if form := webapp.FormValue(rq.r, rq.body, "cmd"); form != "" {
				webapp.RecordSubmission(rq.r, rq.run, "k8s-exec", daemonUser, form)
			}
		}
	}
	if pod == nil {
		rq.refused(argv)
		return text(http.StatusNotFound, plainText, "pod does not exist")
	}
	if what != "run" {
		if !rq.upgrades() {
			rq.refused(argv)
			return nosniff(http.StatusInternalServerError, "Upgrade request required")
		}
		if ct == nil {
			return text(http.StatusInternalServerError, plainText, `container not found ("`+container+`")`)
		}
		opts := execOptions{
			argv: argv, stdin: truthy(q.Get("input")), stdout: truthy(q.Get("output")), stderr: truthy(q.Get("error")),
			tty: truthy(q.Get("tty")),
		}
		if !opts.stdin && !opts.stdout && !opts.stderr {
			return text(http.StatusBadRequest, plainText, "you must specify at least 1 of stdin, stdout, stderr")
		}
		return rq.stream(pod, ct, &opts, what)
	}
	if ct == nil {
		rq.refused(argv)
		return text(http.StatusInternalServerError, plainText, `container not found ("`+container+`")`)
	}
	refuse := func(prog string) webapp.Response {
		return text(http.StatusInternalServerError, plainText,
			`rpc error: code = Unknown desc = failed to exec in container: failed to start exec "`+newContainerID()+
				`": OCI runtime exec failed: exec failed: unable to start container process: `+notFoundBy(prog)+"\n")
	}
	if len(argv) == 0 {
		return refuse("")
	}
	if shellless(str(ct, "image")) {
		rq.refused(argv)
		return refuse(argv[0])
	}
	var out bytesRemote
	o := rq.remote(rq.r, out.remote(), pod, ct, &execOptions{argv: argv, stdout: true, stderr: true}, "exec")
	switch {
	case o.failure != "":
		return text(http.StatusInternalServerError, plainText, "rpc error: code = Unknown desc = "+o.failure+"\n")
	case o.code != 0:
		out.b.WriteString("command '" + strings.Join(argv, " ") + "' exited with " + strconv.Itoa(o.code) + ": " + out.errs.String())
		return text(http.StatusInternalServerError, plainText, out.b.String())
	default:
		return text(http.StatusOK, "application/json", out.b.String()+out.errs.String())
	}
}

// bytesRemote keeps a command's output.
type bytesRemote struct{ b, errs strings.Builder }

func (b *bytesRemote) remote() *remote {
	return &remote{in: newPipe(), write: func(ch int, p []byte) error {
		if ch == chStderr {
			b.errs.Write(p)
		} else {
			b.b.Write(p)
		}
		return nil
	}, close: func() {}}
}

func (rq *request) containerLog(ns, name, container string) webapp.Response {
	pod, ct := rq.pod(ns, name, container)
	if pod == nil {
		return text(http.StatusNotFound, plainText, `pod "`+name+`" does not exist`+"\n")
	}
	if ct == nil {
		return text(http.StatusNotFound, plainText, `container "`+container+`" not found in pod "`+name+`"`)
	}
	o, st := logQuery(rq.r.URL.Query())
	if st != nil {
		return text(st.code, plainText, st.message)
	}
	var lines []logLine
	if st := rq.with(false, func(v view) *status {
		var st *status
		lines, st = v.logs(pod, ct, o)
		return st
	}); st != nil {
		return text(st.code, plainText, st.message)
	}
	return rq.logs(pod, ct, o, lines, http.Header{"Content-Type": {"text/plain"}})
}

// hostLog serves the node's /var/log.
func (rq *request) hostLog(p string) webapp.Response {
	if p == "" {
		return webapp.Response{
			Status: http.StatusOK,
			Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}, "Last-Modified": {rq.a.Started.UTC().Format(http.TimeFormat)}},
			Body:   []byte(rq.a.logIndex()),
		}
	}
	p, err := url.PathUnescape(p)
	if err != nil || slices.Contains(strings.Split(p, "/"), "..") {
		return text(http.StatusBadRequest, plainText, "invalid URL path")
	}
	data, err, ok := webapp.ReadFile(rq.r, daemonUser, "/var/log/"+p)
	if err != nil || !ok {
		return nosniff(http.StatusNotFound, "404 page not found\n")
	}
	return text(http.StatusOK, http.DetectContentType(data), string(data))
}

// logIndex lists /var/log as Go's file server does.
func (a *App) logIndex() string {
	a.mu.Lock()
	names := slices.Clone(a.logNames)
	a.mu.Unlock()
	var b strings.Builder
	b.WriteString("<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n")
	for _, name := range names {
		b.WriteString("<a href=\"" + (&url.URL{Path: name}).String() + "\">" + name + "</a>\n")
	}
	b.WriteString("</pre>\n")
	return b.String()
}

// nodePods lists the node's pods as the kubelet knows them.
func (rq *request) nodePods(running bool) webapp.Response {
	pods := rq.a.rel.lookup("v1", "pods")
	var list []object
	if st := rq.with(false, func(v view) *status {
		list = v.list("pods", "")
		return nil
	}); st != nil {
		return text(st.code, plainText, st.message)
	}
	out := make([]object, 0, len(list))
	for _, o := range list {
		meta := sub(o, "metadata")
		if !running {
			// The kubelet notes where it got a pod from and when.
			made := str(meta, "creationTimestamp")
			o = clone(o)
			notes := ensure(o, "metadata", "annotations")
			notes["kubernetes.io/config.seen"], notes["kubernetes.io/config.source"] = localStamp(made), "api"
			out = append(out, o)
			continue
		}
		var cts []any
		for _, cs := range items(o, "status", "containerStatuses") {
			if at(cs, "state", "running") != nil {
				cts = append(cts, object{"name": str(cs, "name"), "image": rq.a.resolve(str(cs, "image")).id, "resources": object{}})
			}
		}
		if cts != nil {
			out = append(out, object{
				"metadata": object{"name": str(meta, "name"), "namespace": str(meta, "namespace"), "uid": str(meta, "uid")},
				"spec":     object{"containers": cts}, "status": object{},
			})
		}
	}
	return webapp.Response{
		Status: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: rq.a.listJSON(pods, out, asObject, "", "", 0),
	}
}

// localStamp formats when the kubelet saw something created at text.
func localStamp(text string) string {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return text
	}
	return t.Add(412_837_119 * time.Nanosecond).Format("2006-01-02T15:04:05.000000000Z07:00")
}
