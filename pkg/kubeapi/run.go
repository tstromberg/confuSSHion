package kubeapi

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	tokenDir  = "/var/run/secrets/kubernetes.io/serviceaccount"
	podsLimit = 110
	maxPause  = 5 * time.Minute // between restarts of a failing container
	forever   = time.Duration(-1)
)

// podRun is what the kubelet does for a pod a client's request created.
type podRun struct {
	started time.Time // when the first container starts
	pull    time.Duration
	ip      string // its address once its sandbox exists
	bad     string // why the image cannot be pulled, if it cannot
	cts     []*ctRun
	inits   int            // how many of cts are init containers
	said    map[string]key // its events so far
	had     bool           // the node held the images already
}

// ctRun is one of its containers.
type ctRun struct {
	res   *result // nil for a container that runs none of the client's commands
	name  string
	image string
	life  time.Duration // how long it runs once its command has ended
}

// lasting reports whether an image's default command keeps running, which a
// base image's shell does not without input.
func lasting(ref string) bool {
	switch base, _, _ := strings.Cut(path.Base(fullRef(ref)), ":"); base {
	case "alpine", "busybox", "ubuntu", "debian", "centos", "fedora", "rockylinux", "almalinux", "bash", "python", "node", "golang",
		"amazon-k8s-cni-init", "amazonlinux", "oraclelinux", "archlinux", "kali-rolling", "hello-world", "curl", "git", "wolfi-base", "netshoot":
		return false
	default:
		return true
	}
}

var (
	// sleeps finds the commands that idle a container. Nobody waits
	// for them, so the persona's shell runs them in no time.
	sleeps   = regexp.MustCompile(`\bsleep\s+(infinity|inf|[0-9.]+[smhd]?)`)
	idles    = regexp.MustCompile(`\btail\s+(-[a-zA-Z]*[fF]|--follow)|\bwhile\s+(true|:|\[\s*1\s*\])|\bfor\s*\(\(\s*;\s*;|/bin/pause\b|\bxmrig\b`)
	unitSecs = map[byte]float64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400}
)

// lifetime returns how long argv keeps a container running, beyond the
// moment the persona's shell takes for it, or forever.
func lifetime(argv []string) time.Duration {
	text := strings.Join(argv, " ")
	if idles.MatchString(text) {
		return forever
	}
	var total float64
	for _, m := range sleeps.FindAllStringSubmatch(text, -1) {
		n, unit := m[1], 1.0
		if u, ok := unitSecs[n[len(n)-1]]; ok {
			n, unit = n[:len(n)-1], u
		}
		secs, err := strconv.ParseFloat(n, 64)
		if err != nil || secs*unit > 1e7 {
			return forever
		}
		total += secs * unit
	}
	return time.Duration(min(total, 1e7) * float64(time.Second))
}

// texts returns the strings of a JSON array.
func texts(list []any) []string {
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// command returns what container ct runs in place of its image's own
// command: nil if the image's command decides.
func command(ct any) []string {
	argv := append(texts(items(ct, "command")), texts(items(ct, "args"))...)
	// Without an entrypoint, which known base images lack, args are a command.
	if at(ct, "command") == nil && (len(argv) == 0 || lasting(str(ct, "image"))) {
		return nil
	}
	return expand(argv, ct)
}

// expand replaces $(NAME) in argv by the container's variables.
func expand(argv []string, ct any) []string {
	var pairs []string
	for _, e := range items(ct, "env") {
		if at(e, "valueFrom") == nil {
			pairs = append(pairs, "$("+str(e, "name")+")", str(e, "value"))
		}
	}
	r := strings.NewReplacer(pairs...)
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = r.Replace(a)
	}
	return out
}

// containers returns a pod spec's init containers, then its others.
func containers(spec object) (all []any, inits int) {
	in := items(spec, "initContainers")
	return append(slices.Clone(in), items(spec, "containers")...), len(in)
}

// run starts pod, whose containers run their commands the first time the
// controller identified by origin, or a pod of its own, has one.
func (v view) run(pod object, origin string) {
	meta, spec := sub(pod, "metadata"), sub(pod, "spec")
	r := &podRun{had: true, said: map[string]key{}, ip: v.a.IP}
	if !truth(spec, "hostNetwork") {
		r.ip = v.newPodIP(str(meta, "namespace"), str(meta, "name"))
	}
	all, inits := containers(spec)
	r.inits = inits
	for _, ct := range all {
		ref := str(ct, "image")
		why := v.a.unpullable(ref)
		if why != "" {
			r.bad = cmp.Or(r.bad, why)
		} else if !v.hasImage(ref) {
			r.had = false
			full := fullRef(ref)
			if _, pulling := v.cl.pulled[full]; !pulling {
				took := min(20*time.Second, 1400*time.Millisecond+time.Duration(v.a.resolve(ref).size/18_000)*time.Millisecond)
				v.cl.pulled[full] = v.now.Add(r.pull + took)
			}
			r.pull = max(r.pull, v.cl.pulled[full].Sub(v.now)) // or what is left of another pod's pull
		}
		c := &ctRun{name: str(ct, "name"), image: ref, life: forever}
		if argv := command(ct); argv != nil {
			c.life = lifetime(argv)
			label := origin + "/" + c.name
			if c.res = v.cl.results[label]; c.res == nil {
				c.res = &result{}
				if why == "" {
					v.cl.results[label] = c.res // or it has yet to run
				}
				cfg := v.config(pod, ct, argv)
				cfg.IP = r.ip
				*v.launches = append(*v.launches, launch{
					res: c.res, cmd: commandLine(argv), cfg: cfg, stuck: why != "",
					where: str(meta, "namespace") + "/" + str(meta, "name") + "/" + c.name,
				})
			}
		} else if !lasting(ref) {
			c.life = 0
		}
		r.cts = append(r.cts, c)
	}
	r.started = v.now.Add(1100*time.Millisecond + r.pull)
	v.cl.runs[str(meta, "uid")] = r
}

// newPodIP returns the address a new pod gets, which no other has: in an EKS
// cluster, one of its node's network's.
func (v view) newPodIP(ns, name string) string {
	if c := v.a.EKS; c != nil && ns == c.Namespace && name == c.Pod {
		return c.PodIP
	}
	used := map[string]bool{}
	for _, p := range v.list("pods", "") {
		used[str(p, "status", "podIP")] = true
	}
	for _, r := range v.cl.runs {
		used[r.ip] = true
	}
	for {
		v.cl.pods++
		ip := "10.42.0." + strconv.Itoa(20+v.cl.pods%230)
		if v.a.EKS != nil {
			ip = v.a.IP[:strings.LastIndexByte(v.a.IP, '.')+1] + strconv.Itoa(120+v.cl.pods*71%130)
		}
		if !used[ip] || v.cl.pods > 2*maxObjects {
			return ip
		}
	}
}

// commandLine returns the shell command that runs argv in a container, whose
// own chroot and nsenter lead to the host if the container can get there.
func commandLine(argv []string) string {
	if len(dockerapi.StripEscapes(argv)) == len(argv) {
		if cmd := dockerapi.ShellCommand(argv, nil); cmd != "" {
			return cmd
		}
	}
	words := make([]string, len(argv))
	for i, arg := range argv {
		words[i] = dockerapi.Quote(arg)
	}
	return strings.Join(words, " ")
}

// unpullable returns the error containerd gets for an image on a host that
// cannot exist, or one not made for the node's architecture, or "".
func (a *App) unpullable(ref string) string {
	full := fullRef(ref)
	host, rest, _ := strings.Cut(full, "/")
	name := host
	if h, _, ok := strings.Cut(host, ":"); ok {
		name = h
	}
	switch tld := name[strings.LastIndexByte(name, '.')+1:]; tld {
	case "invalid", "test", "example", "localdomain":
	default:
		if dockerapi.ValidRef(dockerapi.NormalizeRef(ref)) {
			if a.bundled(ref) || a.published(full) {
				return ""
			}
			return fmt.Sprintf("failed to pull and unpack image %q: no match for platform in manifest: not found", full)
		}
		return fmt.Sprintf("failed to pull and unpack image %q: failed to resolve reference %q: invalid reference format", full, full)
	}
	repo, tag, _ := strings.Cut(rest, ":")
	return fmt.Sprintf("failed to pull and unpack image %q: failed to resolve reference %q: failed to do request: Head \"https://%s/v2/%s/manifests/%s\": dial tcp: lookup %s: no such host",
		full, full, host, repo, tag, name)
}

// Limits of the files containers have written that are kept.
const (
	maxLayers       = 256
	maxClientLayers = 4
)

// layer is what one container of a client's has written.
type layer struct {
	cl   *client
	id   string
	over *vfs.Overlay
}

// layer returns the writable layer of container name of the pod uid, dropping
// those least recently used if there are too many.
func (v view) layer(uid, name string) *vfs.Overlay {
	l, id := layer{cl: v.cl, id: uid + "/" + name}, uid+"/"+name
	rest, own := make([]layer, 1, maxLayers), 1
	for _, old := range v.a.layers {
		switch {
		case old.cl == v.cl && old.id == id:
			l.over = old.over
		case len(rest) == maxLayers, old.cl == v.cl && own == maxClientLayers:
		default:
			if old.cl == v.cl {
				own++
			}
			rest = append(rest, old)
		}
	}
	if l.over == nil {
		l.over = vfs.NewOverlay(nil)
	}
	rest[0], v.a.layers = l, rest
	return l.over
}

// links returns the variables that name the services pod can use.
func (v view) links(pod object) map[string]string {
	ns, out := str(pod, "metadata", "namespace"), map[string]string{}
	enabled := at(pod, "spec", "enableServiceLinks") != false
	for _, svc := range v.list("services", "") {
		name, ip := str(svc, "metadata", "name"), str(svc, "spec", "clusterIP")
		api := name == "kubernetes" && str(svc, "metadata", "namespace") == "default"
		ports := items(svc, "spec", "ports")
		if ip == "" || ip == "None" || len(ports) == 0 || !api && (!enabled || str(svc, "metadata", "namespace") != ns ||
			str(svc, "metadata", "creationTimestamp") > str(pod, "metadata", "creationTimestamp")) {
			continue
		}
		upper := func(s string) string { return strings.ToUpper(strings.ReplaceAll(s, "-", "_")) }
		prefix := upper(name)
		out[prefix+"_SERVICE_HOST"] = ip
		for i, p := range ports {
			port, proto := fmt.Sprint(at(p, "port")), cmp.Or(str(p, "protocol"), "TCP")
			addr := strings.ToLower(proto) + "://" + ip + ":" + port
			if i == 0 {
				out[prefix+"_SERVICE_PORT"], out[prefix+"_PORT"] = port, addr
			}
			if n := str(p, "name"); n != "" {
				out[prefix+"_SERVICE_PORT_"+upper(n)] = port
			}
			one := prefix + "_PORT_" + port + "_" + proto
			out[one], out[one+"_PROTO"], out[one+"_PORT"], out[one+"_ADDR"] = addr, strings.ToLower(proto), port, ip
		}
	}
	return out
}

// config describes container ct of pod, whose main command is argv, to the
// persona's command runner.
func (v view) config(pod object, ct any, argv []string) *env.ContainerConfig {
	meta, spec := sub(pod, "metadata"), sub(pod, "spec")
	ns := str(meta, "namespace")
	cfg := &env.ContainerConfig{
		Image: dockerapi.NormalizeRef(str(ct, "image")), Hostname: cmp.Or(str(spec, "hostname"), str(meta, "name")), WorkDir: str(ct, "workingDir"),
		Argv: argv, HostPID: truth(spec, "hostPID"), HostNetwork: truth(spec, "hostNetwork"), Files: map[string]string{},
		Pod: true, IP: str(pod, "status", "podIP"), Privileged: truth(ct, "securityContext", "privileged"),
		Layer: v.layer(str(meta, "uid"), str(ct, "name")),
	}
	if cfg.HostNetwork {
		cfg.Hostname = v.a.Hostname
	}
	sources := map[string]any{}
	for _, vol := range items(spec, "volumes") {
		sources[str(vol, "name")] = vol
	}
	for _, m := range items(ct, "volumeMounts") {
		vol, dir := sources[str(m, "name")], str(m, "mountPath")
		if p := str(vol, "hostPath", "path"); p != "" {
			cfg.Mounts = append(cfg.Mounts, env.ContainerMount{
				Source: path.Join(p, path.Join("/", str(m, "subPath"))), Target: dir, ReadOnly: truth(m, "readOnly"),
			})
			continue
		}
		for name, data := range v.volume(ns, vol) {
			if p := str(m, "subPath"); p == "" {
				cfg.Files[path.Join(dir, path.Join("/", name))] = data
			} else if p == name {
				cfg.Files[dir] = data
			}
		}
		if dir == tokenDir {
			token, err := v.token(ns, str(spec, "serviceAccountName"), pod, 3607, nil)
			if err == nil {
				cfg.Files[tokenDir+"/token"] = token
			}
			cfg.Files[tokenDir+"/ca.crt"] = v.a.keys.serverCA.pem()
			cfg.Files[tokenDir+"/namespace"] = ns
		}
	}
	vars := v.links(pod)
	for _, from := range items(ct, "envFrom") {
		for _, kind := range []struct{ field, store string }{{"configMapRef", "configmaps"}, {"secretRef", "secrets"}} {
			for name, data := range v.data(key{kind.store, ns, str(from, kind.field, "name")}) {
				vars[str(from, "prefix")+name] = data
			}
		}
	}
	for _, e := range items(ct, "env") {
		val := str(e, "value")
		switch {
		case at(e, "valueFrom", "configMapKeyRef") != nil:
			ref := sub(e, "valueFrom", "configMapKeyRef")
			val = v.data(key{"configmaps", ns, str(ref, "name")})[str(ref, "key")]
		case at(e, "valueFrom", "secretKeyRef") != nil:
			ref := sub(e, "valueFrom", "secretKeyRef")
			val = v.data(key{"secrets", ns, str(ref, "name")})[str(ref, "key")]
		case at(e, "valueFrom", "fieldRef") != nil:
			val = v.podField(pod, str(e, "valueFrom", "fieldRef", "fieldPath"))
		default:
		}
		vars[str(e, "name")] = val
	}
	cfg.Env = append(cfg.Env, "HOSTNAME="+cfg.Hostname)
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		cfg.Env = append(cfg.Env, name+"="+vars[name])
	}
	return cfg
}

func (v view) podField(pod object, field string) string {
	switch field {
	case "spec.nodeName", "metadata.name", "metadata.namespace", "metadata.uid", "spec.serviceAccountName":
		return str(pod, strings.Split(field, ".")...)
	case "status.hostIP":
		return v.a.IP
	case "status.podIP":
		return str(pod, "status", "podIP")
	default:
		return ""
	}
}

// volume returns the files a ConfigMap, Secret or projected volume holds.
func (v view) volume(ns string, vol any) map[string]string {
	out := map[string]string{}
	add := func(src any, store, field string) {
		data := v.data(key{store, ns, str(src, field)})
		if want := items(src, "items"); want != nil {
			for _, it := range want {
				if s, ok := data[str(it, "key")]; ok {
					out[str(it, "path")] = s
				}
			}
			return
		}
		maps.Copy(out, data)
	}
	if at(vol, "configMap") != nil {
		add(at(vol, "configMap"), "configmaps", "name")
	}
	if at(vol, "secret") != nil {
		add(at(vol, "secret"), "secrets", "secretName")
	}
	for _, src := range items(vol, "projected", "sources") {
		if at(src, "configMap") != nil {
			add(at(src, "configMap"), "configmaps", "name")
		}
		if at(src, "secret") != nil {
			add(at(src, "secret"), "secrets", "name")
		}
	}
	return out
}

// life is the state of a container.
type life struct {
	began, ended time.Time // of the current or last run
	// of the run before; zero for the first
	lastBegan, lastEnded time.Time
	again                time.Time // when it first restarted
	restarts             int
	code                 int
	pause                time.Duration // before the next run
	running              bool
	done                 bool // never to run again
}

// pause returns how long the kubelet waits before each restart, including what
// it takes to notice, and what it says it waits.
func pause(restarts int) (shown, actual time.Duration) {
	if restarts == 0 {
		return 0, time.Second
	}
	shown = min(10*time.Second<<min(restarts-1, 8), maxPause)
	return shown, shown + 5*time.Second
}

// pulls returns how often the kubelet has tried to pull an image that cannot
// be had, from first on, and when it last did.
func pulls(first, now time.Time) (n int64, last time.Time) {
	n, last = 1, first
	for wait := 10 * time.Second; ; wait = min(2*wait, maxPause) {
		next := last.Add(wait + 2*time.Second)
		if next.After(now) {
			return n, last
		}
		n, last = n+1, next
	}
}

// syncEvery is about how often the kubelet looks at a pod it waits on.
const syncEvery = 13 * time.Second

// state returns how container c, first started at start, is at now under
// the pod's restart policy.
func (c *ctRun) state(start, now time.Time, policy string, initial bool) life {
	l := life{began: start, running: true}
	if c.life == forever && c.res == nil || c.res != nil && !c.res.done {
		return l
	}
	if c.res != nil {
		l.code = c.res.ExitCode
	}
	if c.life == forever && l.code == 0 {
		return l
	}
	span := max(c.life, 0)
	if l.code != 0 && c.life > 0 && c.life < time.Minute || c.life == forever {
		span = 0 // it failed before it came to idling
	}
	for {
		end := l.began.Add(span)
		if c.res != nil && l.restarts == 0 && end.Before(c.res.at) {
			end = c.res.at
		}
		if end.After(now) {
			return l
		}
		l.ended, l.running = end, false
		if policy == "Never" || (policy == "OnFailure" || initial) && l.code == 0 {
			l.done = true
			return l
		}
		shown, actual := pause(l.restarts)
		next := end.Add(actual)
		if next.After(now) || l.restarts > 5000 {
			l.pause = shown
			return l
		}
		l.lastBegan, l.lastEnded = l.began, end
		l.began, l.restarts, l.running = next, l.restarts+1, true
		if l.restarts == 1 {
			l.again = next
		}
	}
}

// advance brings pod, stored at k, to what its containers have come to.
func (v view) advance(k key, pod object, r *podRun) object {
	meta, spec := sub(pod, "metadata"), sub(pod, "spec")
	if str(meta, "deletionTimestamp") != "" {
		if v.gone(pod) {
			v.remove(k)
			return nil
		}
		return pod
	}
	made, err := time.Parse(time.RFC3339, str(meta, "creationTimestamp"))
	if err != nil {
		made = r.started
	}
	gen := number(integer(meta, 1, "generation"))
	policy := str(spec, "restartPolicy")
	pulled := !v.now.Before(r.started)
	sandbox := made.Add(time.Second)

	var initStatus, status []any
	var unready, uninit []any
	ready, finished, failed, running := true, pulled && r.bad == "", false, false
	changed := r.started // when readiness last changed
	began := r.started
	blocked := false // by an init container still to finish
	all, _ := containers(spec)
	for i, c := range r.cts {
		initial := i < r.inits
		cs := object{
			"name": c.name, "lastState": object{}, "ready": false, "restartCount": number(0), "image": c.image, "imageID": "", "started": false,
		}
		if mounts := mountStatuses(all[i]); mounts != nil {
			cs["volumeMounts"] = mounts
		}
		switch {
		case blocked:
			cs["state"] = object{"waiting": object{"reason": "PodInitializing"}}
			ready, finished = false, false
			unready = append(unready, c.name)
		case r.bad != "":
			reason, msg := "ErrImagePull", r.bad
			if _, last := pulls(sandbox, v.now); v.now.Sub(last) >= time.Second {
				reason, msg = "ImagePullBackOff", fmt.Sprintf("Back-off pulling image %q: ErrImagePull: %s", c.image, r.bad)
			}
			if v.now.Before(sandbox) {
				cs["state"] = object{"waiting": object{"reason": "ContainerCreating"}}
			} else {
				cs["state"] = object{"waiting": object{"reason": reason, "message": msg}}
			}
			ready = false
			unready = append(unready, c.name)
		case !pulled:
			reason := "ContainerCreating"
			if r.inits > 0 {
				reason = "PodInitializing"
			}
			cs["state"] = object{"waiting": object{"reason": reason}}
			ready = false
			unready = append(unready, c.name)
		default:
			l := c.state(began, v.now, policy, initial)
			id := "containerd://" + hashText(str(meta, "uid")+c.name+strconv.Itoa(l.restarts))
			im := v.a.resolve(c.image)
			cs["image"], cs["imageID"], cs["containerID"] = im.repo+":"+cmp.Or(im.tag, "latest"), im.repo+"@"+im.digest, id
			cs["restartCount"], cs["resources"] = number(int64(l.restarts)), object{}
			if res := sub(all[i], "resources"); len(res) > 0 {
				cs["resources"] = res
			}
			cs["user"] = object{"linux": object{"uid": number(uidOf(spec, all[i])), "gid": number(0), "supplementalGroups": groupsOf(c.image)}}
			if l.restarts > 0 {
				cs["lastState"] = object{"terminated": c.ended(l.lastBegan, l.lastEnded, l.code,
					"containerd://"+hashText(str(meta, "uid")+c.name+strconv.Itoa(l.restarts-1)))}
			}
			term := c.ended(l.began, l.ended, l.code, id)
			switch {
			case l.running:
				cs["state"] = object{"running": object{"startedAt": stamp(l.began)}}
				cs["ready"], cs["started"] = !initial, true
				running = true
				changed = later(changed, l.began)
			case c.refused() != "" && !l.done && v.now.Sub(l.ended) < time.Second:
				cs["state"] = object{"waiting": object{"reason": "RunContainerError", "message": c.refused()}}
				cs["lastState"] = object{"terminated": term}
				running = true
				changed = r.started
			case l.done || v.now.Sub(l.ended) < 2*time.Second && l.pause == 0:
				cs["state"] = object{"terminated": term}
				cs["ready"] = initial && l.done && l.code == 0
				changed = later(changed, l.ended)
			default:
				cs["state"] = object{"waiting": object{"reason": "CrashLoopBackOff", "message": fmt.Sprintf(
					"back-off %s restarting failed container=%s pod=%s_%s(%s)", l.pause, c.name, k.name, k.ns, str(meta, "uid"))}}
				cs["lastState"] = object{"terminated": term}
				running = true
				changed = later(changed, l.ended)
			}
			switch {
			case initial && !truth(cs, "ready"):
				blocked, finished = true, l.done
				failed = failed || l.done
				uninit = append(uninit, c.name)
			case initial:
				began = l.ended.Add(time.Second)
			default:
				if !l.running {
					ready = false
					unready = append(unready, c.name)
				}
				finished = finished && l.done
				failed = failed || l.done && l.code != 0
			}
		}
		if initial {
			initStatus = append(initStatus, cs)
		} else {
			status = append(status, cs)
		}
	}

	phase, reason, message := "Pending", "ContainersNotReady", "containers with unready status: ["+joinAny(unready)+"]"
	switch {
	case finished && failed:
		phase, reason, message = "Failed", "PodFailed", ""
	case finished:
		phase, reason, message = "Succeeded", "PodCompleted", ""
	case running && !blocked:
		phase = "Running"
	default:
	}
	cond := func(kind string, ok bool, at time.Time, why, msg string) object {
		c := object{"type": kind, "observedGeneration": gen, "status": "True", "lastTransitionTime": stamp(at)}
		if !ok {
			c["status"] = "False"
		}
		if why != "" {
			c["reason"] = why
		}
		if msg != "" {
			c["message"] = msg
		}
		return c
	}
	initReason, initMsg := "", ""
	switch {
	case phase == "Succeeded":
		initReason = reason
	case len(uninit) > 0:
		initReason, initMsg = "ContainersNotInitialized", "containers with incomplete status: ["+joinAny(uninit)+"]"
	default:
	}
	if ready {
		reason, message = "", ""
	}
	readyAt := changed
	if !pulled || r.bad != "" {
		readyAt = made
	}
	st := object{
		"observedGeneration": gen, "phase": phase, "qosClass": qos(spec), "startTime": stamp(made),
		"conditions": []any{
			cond("PodReadyToStartContainers", !finished && !v.now.Before(sandbox), sandbox, "", ""),
			cond("Initialized", len(uninit) == 0, made, initReason, initMsg),
			cond("Ready", ready, readyAt, reason, message),
			cond("ContainersReady", ready, readyAt, reason, message),
			cond("PodScheduled", true, made, "", ""),
		},
		"hostIP": v.a.IP, "hostIPs": []any{object{"ip": v.a.IP}}, "containerStatuses": status,
	}
	if initStatus != nil {
		st["initContainerStatuses"] = initStatus
	}
	if ip := str(pod, "status", "podIP"); ip != "" {
		st["podIP"], st["podIPs"] = ip, []any{object{"ip": ip}}
	} else if !v.now.Before(sandbox) {
		st["podIP"], st["podIPs"] = r.ip, []any{object{"ip": r.ip}}
	}
	if v.a.EKS != nil {
		asOlder(st)
	}
	pod = v.setStatus(k, pod, st)
	v.tell(pod, r, sandbox)
	return pod
}

// refused returns why c's command could not start, if it could not.
func (c *ctRun) refused() string {
	if c.res == nil || !c.res.done {
		return ""
	}
	return c.res.refused
}

// tell records the events of what has happened to pod, run as r, by now.
func (v view) tell(pod object, r *podRun, sandbox time.Time) {
	ns, name := str(pod, "metadata", "namespace"), str(pod, "metadata", "name")
	say := func(c *ctRun, level, reason, msg string, count int64, first, last time.Time) {
		if count < 1 || v.now.Before(first) {
			return
		}
		id := c.name + "/" + reason + "/" + msg
		k, ok := r.said[id]
		if !ok {
			k = v.event("v1", "Pod", pod, "spec.containers{"+c.name+"}", level, reason, msg, "kubelet", first)
			r.said[id] = k
		}
		v.recount(k, count, last)
	}
	if _, ok := r.said[""]; !ok {
		r.said[""] = v.event("v1", "Pod", pod, "", "Normal", "Scheduled",
			fmt.Sprintf("Successfully assigned %s/%s to %s", ns, name, v.a.Hostname), "default-scheduler", sandbox.Add(-time.Second))
	}
	policy := str(pod, "spec", "restartPolicy")
	for i, c := range r.cts {
		pulling := fmt.Sprintf("Pulling image %q", c.image)
		if r.bad != "" {
			n, last := pulls(sandbox, v.now)
			say(c, "Normal", "Pulling", pulling, n, sandbox, last)
			say(c, "Warning", "Failed", fmt.Sprintf("Failed to pull image %q: %s", c.image, r.bad), n, sandbox, last)
			say(c, "Warning", "Failed", "Error: ErrImagePull", n, sandbox, last)
			first := sandbox.Add(time.Second)
			waits := int64(v.now.Sub(first)/syncEvery) + 1
			say(c, "Normal", "BackOff", fmt.Sprintf("Back-off pulling image %q", c.image), waits, first, first.Add(time.Duration(waits-1)*syncEvery))
			say(c, "Warning", "Failed", "Error: ImagePullBackOff", waits, first, first.Add(time.Duration(waits-1)*syncEvery))
			continue
		}
		began := r.started
		if i >= r.inits && r.inits > 0 { // once the pod's status says the init containers are done
			if str(pod, "status", "phase") == "Pending" {
				continue
			}
			for _, cs := range items(pod, "status", "initContainerStatuses") {
				if t, err := time.Parse(time.RFC3339, str(cs, "state", "terminated", "finishedAt")); err == nil {
					began = later(began, t.Add(time.Second))
				}
			}
		}
		if began.After(v.now) {
			if !r.had {
				say(c, "Normal", "Pulling", pulling, 1, sandbox, sandbox)
			}
			continue
		}
		l := c.state(began, v.now, policy, i < r.inits)
		starts := int64(l.restarts) + 1
		present := fmt.Sprintf("Container image %q already present on machine", c.image)
		if r.had {
			say(c, "Normal", "Pulled", present, starts, began, l.began)
		} else {
			took := r.pull.Round(time.Millisecond)
			say(c, "Normal", "Pulling", pulling, 1, sandbox, sandbox)
			say(c, "Normal", "Pulled", fmt.Sprintf("Successfully pulled image %q in %s (%s including waiting). Image size: %d bytes.",
				c.image, took, took, v.a.resolve(c.image).size), 1, began, began)
			say(c, "Normal", "Pulled", present, starts-1, l.again, l.began)
		}
		say(c, "Normal", "Created", "Created container: "+c.name, starts, began, l.began)
		if why := c.refused(); why != "" {
			say(c, "Warning", "Failed", "Error: "+why, starts, began, l.began)
		} else {
			say(c, "Normal", "Started", "Started container "+c.name, starts, began, l.began)
		}
		if l.restarts > 0 && !l.done { // the kubelet says so for as long as it waits
			first := l.again.Add(time.Second)
			waits := int64(v.now.Sub(first)/syncEvery) + 1
			say(c, "Warning", "BackOff", fmt.Sprintf("Back-off restarting failed container %s in pod %s_%s(%s)",
				c.name, name, ns, str(pod, "metadata", "uid")), waits, first, first.Add(time.Duration(waits-1)*syncEvery))
		}
	}
}

func later(x, y time.Time) time.Time {
	if y.After(x) {
		return y
	}
	return x
}

func joinAny(list []any) string { return strings.Join(texts(list), " ") }

// ended describes a run of c that is over.
func (c *ctRun) ended(began, at time.Time, code int, id string) object {
	if why := c.refused(); why != "" {
		return object{
			"exitCode": number(128), "reason": "StartError", "message": why,
			"startedAt": "1970-01-01T00:00:00Z", "finishedAt": stamp(at), "containerID": id,
		}
	}
	reason := "Completed"
	if code != 0 {
		reason = "Error"
	}
	return object{
		"exitCode": number(int64(code)), "reason": reason, "startedAt": stamp(began), "finishedAt": stamp(at), "containerID": id,
	}
}

// uidOf returns the user a container runs as.
func uidOf(spec object, ct any) int64 {
	return integer(ct, integer(spec, 0, "securityContext", "runAsUser"), "securityContext", "runAsUser")
}

// groupsOf returns root's groups in an image.
func groupsOf(ref string) []any {
	if strings.Contains(ref, "alpine") {
		var out []any
		for _, g := range []int64{0, 1, 2, 3, 4, 6, 10, 11, 20, 26, 27} {
			out = append(out, number(g))
		}
		return out
	}
	return []any{number(0)}
}

func mountStatuses(ct any) []any {
	var out []any
	for _, m := range items(ct, "volumeMounts") {
		s := object{"name": str(m, "name"), "mountPath": str(m, "mountPath")}
		if truth(m, "readOnly") {
			s["readOnly"], s["recursiveReadOnly"] = true, "Disabled"
		}
		out = append(out, s)
	}
	return out
}

// qos returns the class a pod's resources put it in.
func qos(spec object) string {
	some, guaranteed := false, true
	all, _ := containers(spec)
	for _, ct := range all {
		for _, name := range []string{"cpu", "memory"} {
			req, lim := at(ct, "resources", "requests", name), at(ct, "resources", "limits", name)
			some = some || req != nil || lim != nil
			guaranteed = guaranteed && lim != nil && (req == nil || req == lim)
		}
	}
	switch {
	case !some:
		return "BestEffort"
	case guaranteed:
		return "Guaranteed"
	default:
		return "Burstable"
	}
}
