package dockerapi

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// waitLimit bounds how long an attach or wait request waits for its
// container's command, unless that sleeps.
const waitLimit = 20 * time.Second

// maxLifetime is how long a container may sleep and still be seen to end.
const maxLifetime = 30 * 24 * time.Hour

// Stream media types.
const (
	rawStream         = "application/vnd.docker.raw-stream"
	multiplexedStream = "application/vnd.docker.multiplexed-stream"
)

// request is one API request being answered.
type request struct {
	a       *App
	r       *http.Request
	run     webapp.Runner
	key     string // the client's address
	version string // the API version the client asked for
	body    []byte
}

// RequestProtocol distinguishes Docker Engine API requests from generic HTTP.
func (*App) RequestProtocol() string { return "docker" }

// Respond answers r as dockerd does, running the commands of containers
// started and execs run through run.
//
// Every request is logged at the default level, so scanners that look and
// leave show in the journal. Enumeration that precedes an attack (/info,
// /containers/json, /images/json) is also recorded as a docker-recon session.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	resp := a.route(r, body, run)
	klog.Infof("dockerapi: %s %.256q from=%s status=%d ua=%.128q", r.Method, r.URL.RequestURI(), r.RemoteAddr, resp.Status, r.UserAgent())
	return resp
}

// route answers r as dockerd would.
func (a *App) route(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	rq := &request{a: a, r: r, run: run, key: clientKey(r.RemoteAddr), version: a.Engine.APIVersion, body: body}
	if v, rest, ok := splitVersion(p); ok {
		// Accept older and newer client API prefixes so hardcoded botnets and
		// newer Docker CLIs are not turned away at the version check.
		if compareVersions(v, a.Engine.MinAPIVersion) < 0 {
			v = a.Engine.MinAPIVersion
		} else if compareVersions(v, a.Engine.APIVersion) > 0 {
			v = a.Engine.APIVersion
		}
		rq.version, p = v, rest
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	post := r.Method == http.MethodPost
	switch {
	case p == "/_ping" && get:
		return a.ping()
	case p == "/version" && get:
		return a.json(http.StatusOK, a.version())
	case p == "/info" && get:
		rq.record("docker-recon")
		return a.json(http.StatusOK, a.info(rq.key))
	case p == "/events" && get:
		return rq.events()
	case p == "/containers/json" && get:
		rq.record("docker-recon")
		return rq.listContainers()
	case p == "/containers/create" && post:
		return rq.create()
	case len(parts) == 3 && parts[0] == "containers" && get:
		return rq.containerRead(parts[1], parts[2])
	case len(parts) == 3 && parts[0] == "containers" && post:
		return rq.containerAction(parts[1], parts[2])
	case len(parts) == 3 && parts[0] == "containers" && parts[2] == "archive" && r.Method == http.MethodPut:
		return rq.uploadArchive(parts[1])
	case len(parts) == 2 && parts[0] == "containers" && r.Method == http.MethodDelete:
		return rq.remove(parts[1])
	case len(parts) == 3 && parts[0] == "exec" && parts[2] == "start" && post:
		return rq.execStart(parts[1])
	case len(parts) == 3 && parts[0] == "exec" && parts[2] == "json" && get:
		return rq.execInspect(parts[1])
	case p == "/images/json" && get:
		rq.record("docker-recon")
		return rq.listImages()
	case p == "/images/create" && post:
		return rq.pull()
	case p == "/networks" && get:
		return a.json(http.StatusOK, a.networks())
	case p == "/volumes" && get:
		return a.json(http.StatusOK, map[string]any{"Volumes": []any{}, "Warnings": nil})
	case get && (p == "/swarm" || p == "/nodes" || p == "/services" || p == "/tasks" || p == "/secrets" || p == "/configs"):
		return a.errorf(http.StatusServiceUnavailable,
			"This node is not a swarm manager. Use \"docker swarm init\" or \"docker swarm join\" to connect this node to swarm and try again.")
	default:
		return a.errorf(http.StatusNotFound, "page not found")
	}
}

// containerRead answers GET /containers/{id}/{op}.
func (rq *request) containerRead(id, op string) webapp.Response {
	switch op {
	case "json":
		return rq.inspect(id)
	case "logs":
		return rq.logs(id)
	default:
		return rq.a.errorf(http.StatusNotFound, "page not found")
	}
}

// containerAction answers POST /containers/{id}/{op}.
func (rq *request) containerAction(id, op string) webapp.Response {
	switch op {
	case "start":
		return rq.start(id, false)
	case "restart":
		return rq.start(id, true)
	case "stop", "kill":
		return rq.stop(id, op)
	case "wait":
		return rq.wait(id)
	case "attach":
		return rq.attach(id)
	case "exec":
		return rq.execCreate(id)
	default:
		return rq.a.errorf(http.StatusNotFound, "page not found")
	}
}

// record records the request as an intrusion of the given kind.
func (rq *request) record(method string) {
	if rq.run != nil {
		rq.run(method, rq.a.daemonUser(), "")
	}
}

// uploadArchive acknowledges receipt. The listener stores an inert sample
// of the original body without unpacking the archive into a container.
func (rq *request) uploadArchive(id string) webapp.Response {
	a := rq.a
	a.mu.Lock()
	_, ok := a.lookup(a.peek(rq.key), id)
	a.mu.Unlock()
	if !ok {
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	if rq.r.URL.Query().Get("path") == "" || len(rq.body) == 0 {
		return a.errorf(http.StatusBadRequest, "A destination path and archive body are required")
	}
	rq.record("docker-archive")
	return webapp.Response{Status: http.StatusOK, Header: a.header("")}
}

func (a *App) ping() webapp.Response {
	h := a.header("text/plain; charset=utf-8")
	h["Builder-Version"] = []string{"2"}
	h["Cache-Control"] = []string{"no-cache, no-store, must-revalidate"}
	h["Pragma"] = []string{"no-cache"}
	h["Swarm"] = []string{"inactive"}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: []byte("OK")}
}

func (rq *request) listContainers() webapp.Response {
	a := rq.a
	all := boolValue(rq.r.URL.Query().Get("all"))
	a.mu.Lock()
	defer a.mu.Unlock()
	cl := a.peek(rq.key)
	out := []containerSummary{}
	for _, c := range a.containers(cl) {
		if all || c.state == stateRunning {
			out = append(out, a.summary(c))
		}
	}
	return a.json(http.StatusOK, out)
}

func (rq *request) create() webapp.Response {
	a := rq.a
	if len(bytes.TrimSpace(rq.body)) == 0 {
		return a.errorf(http.StatusBadRequest, "config cannot be empty in order to create a container")
	}
	var cfg createConfig
	if err := json.Unmarshal(rq.body, &cfg); err != nil {
		return a.errorf(http.StatusBadRequest, "%v", err)
	}
	name := strings.TrimPrefix(rq.r.URL.Query().Get("name"), "/")
	if name != "" && !validName(name) {
		return a.errorf(http.StatusBadRequest, "Invalid container name (%s), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", name)
	}
	now := time.Now()
	a.mu.Lock()
	cl := a.client(rq.key, now)
	if name == "" {
		name = randomName()
	} else if id, ok := a.nameInUse(cl, name); ok {
		a.mu.Unlock()
		return a.errorf(http.StatusConflict, "Conflict. The container name \"/%s\" is already in use by container \"%s\". "+
			"You have to remove (or rename) that container to be able to reuse that name.", name, id)
	}
	argv := slices.Concat(cfg.Entrypoint, cfg.Cmd) // an Entrypoint drops the image's Cmd
	im, ok := a.hasImage(cl, cfg.Image)
	if !ok {
		a.mu.Unlock()
		// Keep the command a client meant to run, though it never starts.
		submitted, _ := json.Marshal(argv) //nolint:errcheck,errchkjson // argv contains only strings
		webapp.RecordSubmission(rq.r, rq.run, "docker-create", a.daemonUser(), string(submitted))
		return a.errorf(http.StatusNotFound, "No such image: %s", NormalizeRef(cfg.Image))
	}
	if len(argv) == 0 {
		argv = im.Cmd
	}
	network := cmp.Or(cfg.HostConfig.NetworkMode, "default")
	if network == "default" {
		network = a.defaultNetwork()
	}
	c := &container{
		run:     &containerRun{done: make(chan struct{})},
		created: now, id: newID(), name: name, image: cfg.Image,
		state: stateCreated, network: network, cfg: cfg, argv: argv, privileged: cfg.HostConfig.Privileged,
	}
	if network == a.defaultNetwork() {
		c.ip = a.bridgeIP(cl.nextIP)
		cl.nextIP++
	}
	a.makeRoom(rq.key)
	if len(cl.containers) >= maxContainers {
		oldest := ""
		for id, o := range cl.containers {
			if oldest == "" || o.created.Before(cl.containers[oldest].created) {
				oldest = id
			}
		}
		delete(cl.containers, oldest)
	}
	cl.containers[c.id] = c
	a.mu.Unlock()

	klog.Infof("dockerapi: create from=%s id=%.12s name=%s image=%q privileged=%v network=%s pid=%q binds=%q argv=%q",
		rq.key, c.id, name, cfg.Image, cfg.HostConfig.Privileged, network, cfg.HostConfig.PidMode, cfg.HostConfig.Binds, argv)
	submitted, _ := json.Marshal(argv) //nolint:errcheck,errchkjson // argv contains only strings
	webapp.RecordSubmission(rq.r, rq.run, "docker-create", a.daemonUser(), string(submitted))
	return a.json(http.StatusCreated, map[string]any{"Id": c.id, "Warnings": []string{}})
}

// start runs a container's command. A restart runs it again.
func (rq *request) start(id string, restart bool) webapp.Response {
	a := rq.a
	now := time.Now()
	a.mu.Lock()
	cl := a.client(rq.key, now)
	c, ok := a.lookup(cl, id)
	switch {
	case !ok:
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	case c.persona:
		_, stopped := cl.stopped[c.id]
		delete(cl.stopped, c.id)
		a.mu.Unlock()
		if !stopped && !restart {
			return webapp.Response{Status: http.StatusNotModified, Header: a.header("")}
		}
		klog.Infof("dockerapi: start from=%s persona container %s", rq.key, c.name)
		rq.record("docker-start")
		return webapp.Response{Status: http.StatusNoContent, Header: a.header("")}
	case a.deviceError(c.cfg.HostConfig.DeviceRequests) != "":
		// Without the NVIDIA container toolkit, dockerd refuses to start a
		// container that asks for GPUs, and it stays created.
		msg, cmd := a.deviceError(c.cfg.HostConfig.DeviceRequests), shellCommandForOS(c.argv, c.cfg.Env, a.isWindows())
		a.mu.Unlock()
		klog.Infof("dockerapi: start from=%s id=%.12s refused: %s cmd=%q", rq.key, c.id, msg, cmd)
		webapp.RecordSubmission(rq.r, rq.run, "docker-start", a.daemonUser(), cmd)
		return a.errorf(http.StatusInternalServerError, "%s", msg)
	case c.state == stateRunning && !restart:
		a.mu.Unlock()
		return webapp.Response{Status: http.StatusNotModified, Header: a.header("")}
	case c.state == stateRunning:
		c.finishRun(now, 137)
		c.run = &containerRun{done: make(chan struct{})}
	case c.state != stateCreated:
		c.run = &containerRun{done: make(chan struct{})}
	default:
	}
	c.state, c.run.started = stateRunning, now
	cmd := shellCommandForOS(c.argv, c.cfg.Env, a.isWindows())
	run := c.run
	a.mu.Unlock()

	klog.Infof("dockerapi: start from=%s id=%.12s image=%q cmd=%q", rq.key, c.id, c.image, cmd)
	ctx, slept := clock.Detached(rq.r.Context())
	result := webapp.RunContainer(rq.r.WithContext(ctx), rq.run, "docker-start", a.daemonUser(), cmd, a.executionConfig(c, c.argv, c.cfg.WorkingDir))

	a.mu.Lock()
	if c.run == run && c.state == stateRunning {
		run.stdout, run.stderr = truncate(result.Stdout), truncate(result.Stderr)
		if run.sleeps = slept.Skipped(); run.sleeps == 0 {
			c.finishRun(time.Now(), result.ExitCode)
		} else if run.sleeps <= maxLifetime {
			time.AfterFunc(run.sleeps, func() {
				a.mu.Lock()
				defer a.mu.Unlock()
				if c.run == run && c.state == stateRunning {
					c.finishRun(time.Now(), result.ExitCode)
				}
			})
		}
	}
	a.mu.Unlock()
	return webapp.Response{Status: http.StatusNoContent, Header: a.header("")}
}

func (a *App) executionConfig(c *container, argv []string, dir string) *env.ContainerConfig {
	// Leading namespace wrappers already select the simulated daemon's view.
	if c.persona || len(StripEscapes(argv)) != len(argv) {
		return nil
	}
	cfg := &env.ContainerConfig{
		Image: NormalizeRef(c.image), Hostname: cmp.Or(c.cfg.Hostname, c.id[:12]),
		WorkDir: cmp.Or(dir, c.cfg.WorkingDir), Argv: c.argv,
		HostPID: c.cfg.HostConfig.PidMode == "host", HostNetwork: c.network == "host", Privileged: c.privileged,
		IP: c.ip, MAC: a.macOf(c.id, c.ip), Env: c.cfg.Env,
	}
	for _, m := range mounts(c) {
		if m.Type == "bind" {
			cfg.Mounts = append(cfg.Mounts, env.ContainerMount{Source: m.Source, Target: m.Destination, ReadOnly: !m.RW})
		}
	}
	return cfg
}

func (rq *request) stop(id, op string) webapp.Response {
	a := rq.a
	now := time.Now()
	a.mu.Lock()
	cl := a.client(rq.key, now)
	c, ok := a.lookup(cl, id)
	if !ok {
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	if c.state != stateRunning {
		a.mu.Unlock()
		if op == "kill" {
			rq.record("docker-kill")
			return a.errorf(http.StatusConflict, "Cannot kill container: %s: container %s is not running", id, c.id)
		}
		return webapp.Response{Status: http.StatusNotModified, Header: a.header("")}
	}
	if c.persona {
		cl.stopped[c.id] = now
	} else {
		c.finishRun(now, 137)
	}
	a.mu.Unlock()
	klog.Infof("dockerapi: %s from=%s id=%.12s name=%s", op, rq.key, c.id, c.name)
	rq.record("docker-" + op)
	return webapp.Response{Status: http.StatusNoContent, Header: a.header("")}
}

func (rq *request) remove(id string) webapp.Response {
	a := rq.a
	force := boolValue(rq.r.URL.Query().Get("force"))
	a.mu.Lock()
	cl := a.client(rq.key, time.Now())
	c, ok := a.lookup(cl, id)
	if !ok {
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	if c.state == stateRunning && !force {
		a.mu.Unlock()
		return a.errorf(http.StatusConflict,
			"cannot remove container \"/%s\": container is running: stop the container before removing or force remove", c.name)
	}
	if c.persona {
		cl.removed[c.id] = true
	} else {
		if c.state != stateExited {
			c.finishRun(time.Now(), 137)
		}
		delete(cl.containers, c.id)
	}
	a.mu.Unlock()
	klog.Infof("dockerapi: remove from=%s id=%.12s name=%s", rq.key, c.id, c.name)
	rq.record("docker-remove")
	return webapp.Response{Status: http.StatusNoContent, Header: a.header("")}
}

// await waits for this particular run to finish, even if a restart follows
// it. It waits longer for a container that sleeps.
func (rq *request) await(run *containerRun) bool {
	if hold, ok := rq.r.Context().Value(clock.HoldKey{}).(func(time.Duration)); ok {
		hold(clock.MaxSession)
	}
	t := time.NewTimer(waitLimit)
	defer t.Stop()
	for waited := false; ; waited = true {
		select {
		case <-run.done:
			return true
		case <-t.C:
			rq.a.mu.Lock()
			sleeps := run.sleeps
			rq.a.mu.Unlock()
			if waited || sleeps == 0 {
				return false
			}
			t.Reset(clock.MaxSession)
		case <-rq.r.Context().Done():
			return false
		}
	}
}

// wait answers when the container's command has ended.
func (rq *request) wait(id string) webapp.Response {
	a := rq.a
	a.mu.Lock()
	c, ok := a.lookup(a.client(rq.key, time.Now()), id)
	if !ok {
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	run, exited := c.run, c.state == stateExited
	a.mu.Unlock()
	if !exited && !rq.await(run) {
		panic(http.ErrAbortHandler) // as a container still running when a proxy gives up
	}
	a.mu.Lock()
	code := run.exitCode
	a.mu.Unlock()
	return a.json(http.StatusOK, map[string]int{"StatusCode": code})
}

// attach upgrades the connection immediately (as dockerd must before a
// client will send POST /start), then streams the container's output once
// its command has run.
func (rq *request) attach(id string) webapp.Response {
	a := rq.a
	a.mu.Lock()
	c, ok := a.lookup(a.client(rq.key, time.Now()), id)
	if !ok {
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	run, exited := c.run, c.state == stateExited
	a.mu.Unlock()
	q := rq.r.URL.Query()
	wantStream := boolValue(q.Get("stream")) || !boolValue(q.Get("logs"))
	wantOut := boolValue(q.Get("stdout"))
	wantErr := boolValue(q.Get("stderr"))
	return rq.hijackedStream(c.cfg.Tty, func(w io.Writer) {
		if wantStream && !exited && !rq.await(run) {
			return
		}
		a.mu.Lock()
		stdout, stderr := run.stdout, run.stderr
		a.mu.Unlock()
		if !wantOut {
			stdout = ""
		}
		if !wantErr {
			stderr = ""
		}
		if payload := frames(stdout, stderr, c.cfg.Tty); len(payload) > 0 {
			_, _ = w.Write(payload) //nolint:errcheck // best-effort stream write
		}
	})
}

func (rq *request) events() webapp.Response {
	a := rq.a
	if rq.r.Method == http.MethodHead {
		return webapp.Response{Status: http.StatusOK, Header: a.header("application/json")}
	}
	targetID := eventContainerFilter(rq.r.URL.Query().Get("filters"))
	if targetID == "" {
		return webapp.Response{Status: http.StatusOK, Header: a.header("application/json")}
	}
	a.mu.Lock()
	c, ok := a.lookup(a.client(rq.key, time.Now()), targetID)
	if !ok {
		a.mu.Unlock()
		return webapp.Response{Status: http.StatusOK, Header: a.header("application/json")}
	}
	run, exited := c.run, c.state == stateExited
	a.mu.Unlock()

	var head bytes.Buffer
	head.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n")
	_ = a.header("").WriteSubset(&head, nil) //nolint:errcheck // a bytes.Buffer does not fail
	head.WriteString("\r\n")

	return webapp.Response{
		Status: http.StatusOK,
		Header: a.header("application/json"),
		Raw:    head.Bytes(),
		Stream: func(w io.Writer) {
			if !exited && !rq.await(run) {
				_, _ = io.WriteString(w, "0\r\n\r\n") //nolint:errcheck // best-effort chunk end
				return
			}
			a.mu.Lock()
			id, img, name := c.id, c.image, strings.TrimPrefix(c.name, "/")
			code := run.exitCode
			started, finished := run.started, run.finished
			a.mu.Unlock()
			if started.IsZero() {
				started = time.Now().UTC()
			}
			if finished.IsZero() {
				finished = time.Now().UTC()
			}
			writeChunkedEvent(w, dockerEvent("start", id, img, name, -1, started))
			writeChunkedEvent(w, dockerEvent("die", id, img, name, code, finished))
			_, _ = io.WriteString(w, "0\r\n\r\n") //nolint:errcheck // best-effort chunk end
		},
	}
}

func eventContainerFilter(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return ""
	}
	field, ok := obj["container"]
	if !ok {
		return ""
	}
	var set map[string]bool
	if err := json.Unmarshal(field, &set); err == nil {
		for id, enabled := range set {
			if enabled && id != "" {
				return id
			}
		}
	}
	var list []string
	if err := json.Unmarshal(field, &list); err == nil && len(list) > 0 {
		return list[0]
	}
	return ""
}

func dockerEvent(action, id, image, name string, exitCode int, ts time.Time) map[string]any {
	attrs := map[string]string{"image": image, "name": name}
	if exitCode >= 0 {
		attrs["exitCode"] = strconv.Itoa(exitCode)
	}
	return map[string]any{
		"status": action,
		"id":     id,
		"from":   image,
		"Type":   "container",
		"Action": action,
		"Actor": map[string]any{
			"ID":         id,
			"Attributes": attrs,
		},
		"scope":    "local",
		"time":     ts.Unix(),
		"timeNano": ts.UnixNano(),
	}
}

func writeChunkedEvent(w io.Writer, ev map[string]any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "%x\r\n%s\r\n", b.Len(), b.Bytes()) //nolint:errcheck // best-effort stream write
}

func (rq *request) logs(id string) webapp.Response {
	a := rq.a
	q := rq.r.URL.Query()
	wantOut, wantErr := boolValue(q.Get("stdout")), boolValue(q.Get("stderr"))
	if !wantOut && !wantErr {
		return a.errorf(http.StatusBadRequest, "Bad parameters: you must choose at least one stream")
	}
	a.mu.Lock()
	c, ok := a.lookup(a.peek(rq.key), id)
	var stdout, stderr string
	if ok {
		stdout, stderr = c.run.stdout, c.run.stderr
	}
	a.mu.Unlock()
	if !ok {
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	if !wantOut {
		stdout = ""
	}
	if !wantErr {
		stderr = ""
	}
	ct := rawStream
	if !c.cfg.Tty && compareVersions(rq.version, "1.42") >= 0 {
		ct = multiplexedStream
	}
	return webapp.Response{Status: http.StatusOK, Header: a.header(ct), Body: frames(stdout, stderr, c.cfg.Tty)}
}

func (rq *request) execCreate(id string) webapp.Response {
	a := rq.a
	var cfg execConfig
	if err := json.Unmarshal(rq.body, &cfg); err != nil {
		return a.errorf(http.StatusBadRequest, "%v", err)
	}
	if len(cfg.Cmd) == 0 {
		return a.errorf(http.StatusBadRequest, "No exec command specified")
	}
	a.mu.Lock()
	cl := a.client(rq.key, time.Now())
	c, ok := a.lookup(cl, id)
	switch {
	case !ok:
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	case c.state != stateRunning:
		a.mu.Unlock()
		return a.errorf(http.StatusConflict, "container %s is not running", c.id)
	default:
	}
	if len(cl.execs) >= maxExecs {
		clear(cl.execs)
	}
	ex := &execInst{id: newID(), containerID: c.id, cfg: cfg}
	cl.execs[ex.id] = ex
	a.mu.Unlock()
	klog.Infof("dockerapi: exec create from=%s container=%.12s exec=%.12s argv=%q", rq.key, c.id, ex.id, []string(cfg.Cmd))
	submitted, _ := json.Marshal(cfg.Cmd) //nolint:errcheck,errchkjson // argv contains only strings
	webapp.RecordSubmission(rq.r, rq.run, "docker-exec-create", a.daemonUser(), string(submitted))
	return a.json(http.StatusCreated, map[string]string{"Id": ex.id})
}

func (rq *request) execStart(id string) webapp.Response {
	a := rq.a
	var opts struct{ Detach, Tty bool }
	if len(bytes.TrimSpace(rq.body)) != 0 {
		if err := json.Unmarshal(rq.body, &opts); err != nil {
			return a.errorf(http.StatusBadRequest, "%v", err)
		}
	}
	a.mu.Lock()
	cl := a.client(rq.key, time.Now())
	ex, ok := cl.execs[id]
	switch {
	case !ok:
		a.mu.Unlock()
		return a.errorf(http.StatusNotFound, "No such exec instance: %s", id)
	case ex.ran:
		a.mu.Unlock()
		return a.errorf(http.StatusConflict, "Error: Exec command %s has already run", id)
	default:
	}
	c, ok := a.lookup(cl, ex.containerID)
	if !ok || c.state != stateRunning {
		a.mu.Unlock()
		return a.errorf(http.StatusConflict, "container %s is not running", ex.containerID)
	}
	ex.ran = true
	cmd := shellCommandForOS(ex.cfg.Cmd, ex.cfg.Env, a.isWindows())
	a.mu.Unlock()

	klog.Infof("dockerapi: exec start from=%s container=%.12s exec=%.12s detach=%v cmd=%q", rq.key, ex.containerID, id, opts.Detach, cmd)
	r := rq.r
	if opts.Detach {
		ctx, _ := clock.Detached(r.Context())
		r = r.WithContext(ctx)
	}
	result := webapp.RunContainer(r, rq.run, "docker-exec", a.daemonUser(), cmd, a.executionConfig(c, ex.cfg.Cmd, ex.cfg.WorkingDir))
	code := result.ExitCode
	a.mu.Lock()
	ex.exitCode = &code
	a.mu.Unlock()
	if opts.Detach {
		return webapp.Response{Status: http.StatusOK, Header: a.header("")}
	}
	return rq.hijacked(opts.Tty, frames(result.Stdout, result.Stderr, opts.Tty))
}

func (rq *request) execInspect(id string) webapp.Response {
	a := rq.a
	a.mu.Lock()
	defer a.mu.Unlock()
	ex, ok := a.peek(rq.key).execs[id]
	if !ok {
		return a.errorf(http.StatusNotFound, "No such exec instance: %s", id)
	}
	cmd := ex.cfg.Cmd
	return a.json(http.StatusOK, execInspect{
		ID: ex.id, ExitCode: ex.exitCode,
		ProcessConfig: processConfig{Arguments: cmd[1:], Entrypoint: cmd[0], Privileged: ex.cfg.Privileged, Tty: ex.cfg.Tty, User: ex.cfg.User},
		OpenStderr:    ex.cfg.AttachStderr, OpenStdout: ex.cfg.AttachStdout, OpenStdin: ex.cfg.AttachStdin, ContainerID: ex.containerID,
	})
}

func (rq *request) inspect(id string) webapp.Response {
	a := rq.a
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.lookup(a.peek(rq.key), id)
	if !ok {
		return a.errorf(http.StatusNotFound, "No such container: %s", id)
	}
	return a.json(http.StatusOK, a.inspectJSON(c))
}

func (rq *request) listImages() webapp.Response {
	a := rq.a
	a.mu.Lock()
	cl := a.peek(rq.key)
	images := a.images(cl)
	counts := map[string]int{}
	for _, c := range a.containers(cl) {
		counts[NormalizeRef(c.image)]++
	}
	a.mu.Unlock()
	out := make([]imageSummary, 0, len(images))
	for _, im := range images {
		ref := NormalizeRef(im.Ref)
		repo, _, _ := strings.Cut(ref, ":")
		out = append(out, imageSummary{
			Containers: -1, Created: im.Created.Unix(), ID: a.imageID(ref),
			RepoDigests: []string{repo + "@sha256:" + a.hash("digest|"+ref)}, RepoTags: []string{ref}, SharedSize: -1, Size: im.Size,
		})
	}
	return a.json(http.StatusOK, out)
}

// pull answers an image pull with the daemon's progress messages. Nothing
// is fetched: the image is listed as pulled for this client.
func (rq *request) pull() webapp.Response {
	a := rq.a
	q := rq.r.URL.Query()
	from, tag := q.Get("fromImage"), q.Get("tag")
	if from == "" {
		return a.errorf(http.StatusBadRequest, "Bad parameters: fromImage or fromSrc is required")
	}
	ref := from
	switch {
	case tag == "" || strings.Contains(path.Base(from), ":") || strings.Contains(from, "@"):
	case strings.HasPrefix(tag, "sha256:"):
		ref += "@" + tag
	default:
		ref += ":" + tag
	}
	ref = NormalizeRef(ref)
	if !ValidRef(ref) {
		return a.errorf(http.StatusBadRequest, "invalid reference format")
	}
	remote, tagOrDigest := splitRemote(ref)
	type progress struct {
		ErrorDetail    *errorDetail `json:"errorDetail,omitempty"`
		Status         string       `json:"status,omitempty"`
		ProgressDetail *struct{}    `json:"progressDetail,omitempty"`
		ID             string       `json:"id,omitempty"`
		Error          string       `json:"error,omitempty"`
	}
	msgs := []progress{{Status: "Pulling from " + remote, ID: tagOrDigest}}

	now := time.Now()
	a.mu.Lock()
	cl := a.client(rq.key, now)
	_, have := a.hasImage(cl, ref)
	pullable := have || a.pullable(ref)
	if !have && pullable {
		h := sha256.Sum256([]byte("pull|" + ref + "|" + a.Hostname))
		age := time.Duration(binary.BigEndian.Uint16(h[:2])%400+3) * 24 * time.Hour
		size := 3_000_000 + int64(binary.BigEndian.Uint32(h[2:6])%200_000_000)
		cl.pulled[ref] = Image{Ref: ref, Created: now.Add(-age), Size: size, Cmd: defaultCmd(remote)}
	}
	a.mu.Unlock()

	klog.Infof("dockerapi: pull from=%s image=%q present=%v platform=%s pullable=%v", rq.key, ref, have, a.platform(), pullable)
	rq.record("docker-pull")
	switch {
	case !pullable:
		// dockerd reports a missing platform after it has begun streaming.
		msg := a.noManifest()
		msgs = append(msgs, progress{ErrorDetail: &errorDetail{Message: msg}, Error: msg})
	case have:
		msgs = append(msgs, progress{Status: "Digest: sha256:" + a.hash("digest|"+ref)},
			progress{Status: "Status: Image is up to date for " + ref})
	default:
		for i := range a.layers(ref) {
			for _, s := range []string{"Pulling fs layer", "Verifying Checksum", "Download complete", "Pull complete"} {
				msgs = append(msgs, progress{Status: s, ProgressDetail: &struct{}{}, ID: a.layerID(ref, i)})
			}
		}
		msgs = append(msgs, progress{Status: "Digest: sha256:" + a.hash("digest|"+ref)},
			progress{Status: "Status: Downloaded newer image for " + ref})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, m := range msgs {
		if err := enc.Encode(m); err != nil {
			return a.errorf(http.StatusInternalServerError, "%v", err)
		}
	}
	resp := webapp.Response{Status: http.StatusOK, Header: a.header("application/json"), Body: b.Bytes()}
	if purl := ImagePURL(ref); purl != "" {
		resp.Packages = []string{purl}
	}
	return resp
}

// layers returns how many layers the image ref has.
func (a *App) layers(ref string) int { return 1 + int(a.hash("layers|" + ref)[0]%3) }

// layerID returns the short ID of the i'th layer of the image ref.
func (a *App) layerID(ref string, i int) string { return a.hash("layer|" + ref + strconv.Itoa(i))[:12] }

// splitRemote splits a normalized reference into its repository's path on
// its registry, such as library/alpine, and its tag or digest.
func splitRemote(ref string) (remote, tagOrDigest string) {
	repo, tagOrDigest, ok := strings.Cut(ref, "@")
	if !ok {
		i := strings.LastIndexByte(ref, ':')
		repo, tagOrDigest = ref[:i], ref[i+1:]
	}
	switch host, rest, ok := strings.Cut(repo, "/"); {
	case !ok:
		return "library/" + repo, tagOrDigest
	case strings.ContainsAny(host, ".:"):
		return rest, tagOrDigest
	default:
		return repo, tagOrDigest
	}
}

// defaultCmd returns the default command of a well-known base image, given
// its repository, or nil for an image whose command is unknown here.
func defaultCmd(repo string) []string {
	base := path.Base(repo)
	switch {
	case base == "alpine" || base == "busybox":
		return []string{"/bin/sh"}
	case base == "ubuntu" || base == "debian" || base == "centos" || base == "fedora" || base == "rockylinux" || base == "almalinux":
		return []string{"/bin/bash"}
	case strings.Contains(base, "nanoserver") || strings.Contains(base, "servercore") || strings.Contains(base, "windows"):
		return []string{"cmd.exe"}
	default:
		return nil
	}
}

func (rq *request) hijackedHead(tty bool) (head []byte, status int) {
	var b bytes.Buffer
	status = http.StatusOK
	if _, upgrade := rq.r.Header["Upgrade"]; upgrade {
		status = http.StatusSwitchingProtocols
		ct := rawStream
		if !tty && compareVersions(rq.version, "1.42") >= 0 {
			ct = multiplexedStream
		}
		b.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: " + ct + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n")
	} else {
		b.WriteString("HTTP/1.1 200 OK\r\nContent-Type: " + rawStream + "\r\n")
	}
	_ = rq.a.header("").WriteSubset(&b, nil) //nolint:errcheck // a bytes.Buffer does not fail
	b.WriteString("\r\n")
	return b.Bytes(), status
}

// hijacked returns payload sent as dockerd sends a stream over a
// connection it takes over: upgraded to a raw TCP stream if the client
// asked, else as an HTTP response without a length.
func (rq *request) hijacked(tty bool, payload []byte) webapp.Response {
	head, status := rq.hijackedHead(tty)
	return webapp.Response{Status: status, Raw: append(head, payload...)}
}

// hijackedStream writes the upgrade headers immediately and invokes stream
// against the hijacked connection to emit output once ready.
func (rq *request) hijackedStream(tty bool, stream func(w io.Writer)) webapp.Response {
	head, status := rq.hijackedHead(tty)
	return webapp.Response{Status: status, Raw: head, Stream: stream}
}

// header returns the headers dockerd sets on every response.
func (a *App) header(contentType string) http.Header {
	osType := a.osType()
	h := http.Header{
		"Api-Version":         {a.Engine.APIVersion},
		"Docker-Experimental": {"false"},
		"Ostype":              {osType},
		"Server":              {"Docker/" + a.Engine.Version + " (" + osType + ")"},
	}
	if contentType != "" {
		h["Content-Type"] = []string{contentType}
	}
	return h
}

// json returns v encoded as dockerd encodes it: without HTML escaping, and
// ending in a newline.
func (a *App) json(status int, v any) webapp.Response {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		klog.Errorf("dockerapi: encode %T: %v", v, err)
		return a.errorf(http.StatusInternalServerError, "%v", err)
	}
	return webapp.Response{Status: status, Header: a.header("application/json"), Body: b.Bytes()}
}

// errorf returns an error response in dockerd's form.
func (a *App) errorf(status int, format string, args ...any) webapp.Response {
	return a.json(status, map[string]string{"message": fmt.Sprintf(format, args...)})
}

// splitVersion splits a /vX.Y API version prefix from p.
func splitVersion(p string) (version, rest string, ok bool) {
	if !strings.HasPrefix(p, "/v") {
		return "", p, false
	}
	seg, rest, _ := strings.Cut(p[2:], "/")
	if seg == "" || strings.Trim(seg, "0123456789.") != "" {
		return "", p, false
	}
	return seg, "/" + rest, true
}

// compareVersions compares dotted version numbers field by field.
func compareVersions(x, y string) int {
	xs, ys := strings.Split(x, "."), strings.Split(y, ".")
	for i := range max(len(xs), len(ys)) {
		var xi, yi int
		if i < len(xs) {
			xi, _ = strconv.Atoi(xs[i]) //nolint:errcheck // a malformed field counts as 0
		}
		if i < len(ys) {
			yi, _ = strconv.Atoi(ys[i]) //nolint:errcheck // see above
		}
		if xi != yi {
			return xi - yi
		}
	}
	return 0
}

// boolValue parses a query flag as dockerd does: anything but empty, 0,
// no, false, and none is true.
func boolValue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "0", "no", "false", "none":
		return false
	default:
		return true
	}
}

// validName reports whether name is a valid container name.
func validName(name string) bool {
	for i, r := range name {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && (i == 0 || (r != '_' && r != '.' && r != '-')) {
			return false
		}
	}
	return len(name) >= 2
}
