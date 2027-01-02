package kubeapi

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// newUUID returns a random UUID, for what is not part of the cluster.
func newUUID() string { return view{draw: randomBytes}.newUID() }

// decode parses the request's body as an object of r.
func (rq *request) decode(r *resource, in *info) (object, *status) {
	kind, _, err := mime.ParseMediaType(rq.r.Header.Get("Content-Type"))
	if err != nil && rq.r.Header.Get("Content-Type") == "" {
		kind = "application/json"
	}
	var v any
	switch kind {
	case "application/json":
		if v, err = decodeJSON(rq.body); err != nil {
			shown := "<empty>"
			if len(rq.body) > 0 {
				shown = hex.EncodeToString(rq.body[:min(len(rq.body), 1024)])
			}
			msg := err.Error()
			if len(bytes.TrimSpace(rq.body)) == 0 {
				msg = "unexpected end of JSON input"
			}
			return nil, badRequest("the object provided is unrecognized (must be of type %s): couldn't get version/kind; json parse error: %s (%s)",
				r.kind, msg, shown)
		}
	case "application/yaml":
		docs, err := decodeYAML(rq.body)
		if err != nil {
			return nil, badRequest("the object provided is unrecognized (must be of type %s): couldn't get version/kind; json parse error: %v",
				r.kind, err)
		}
		if len(docs) > 0 {
			v = docs[0]
		}
	case "application/vnd.kubernetes.protobuf":
		gv, have, msg, err := protoEnvelope(rq.body)
		if err != nil {
			shown := "<empty>"
			if len(rq.body) > 0 {
				shown = hex.EncodeToString(rq.body[:min(len(rq.body), 1024)])
			}
			return nil, badRequest("the object provided is unrecognized (must be of type %s): %v (%s)", r.kind, err, shown)
		}
		group, ver := path.Split(gv)
		t := rq.a.rel.schema.kinds[strings.TrimSuffix(group, "/")+"/"+ver+"/"+have]
		if t == nil {
			return nil, badRequest("%s in version %q cannot be handled as a %s: no kind %q is registered for version %q in scheme \"k8s.io/apimachinery@%s/pkg/runtime/scheme.go:110\"",
				have, ver, r.kind, have, gv, rq.a.dist.module())
		}
		o := object{}
		if err := rq.a.rel.schema.fromProto(o, msg, t, "", 0); err != nil {
			return nil, badRequest("%s in version %q cannot be handled as a %s: %v", have, ver, r.kind, err)
		}
		o["apiVersion"], o["kind"] = gv, have
		v = o
	default:
		return nil, &status{
			code: http.StatusUnsupportedMediaType, reason: "UnsupportedMediaType",
			message: "the body of the request was in an unknown format - accepted media types include: application/json, application/yaml, application/vnd.kubernetes.protobuf",
		}
	}
	o, _ := v.(object) //nolint:errcheck // nil is an empty object
	if o == nil {
		o = object{}
	}
	if have := str(o, "kind"); have != "" && have != r.kind {
		gv := cmp.Or(str(o, "apiVersion"), in.gv)
		ver := path.Base(gv)
		return nil, badRequest("%s in version %q cannot be handled as a %s: converting (%s.%s) to (core.%s): unknown conversion", have, ver, r.kind,
			ver, have, r.kind)
	}
	if gv := str(o, "apiVersion"); gv != "" && gv != in.gv && r.typ != nil && rq.a.rel.forKind(gv, r.kind) == nil && r.group != "autoscaling" {
		return nil, badRequest("no kind %q is registered for version %q in scheme \"pkg/api/legacyscheme/scheme.go:30\"", r.kind, gv)
	}
	return rq.convert(r, o)
}

// convert makes o one of r's type, reporting fields it does not have.
func (rq *request) convert(r *resource, o object) (object, *status) {
	if r.typ == nil {
		o = clone(o)
		delete(o, "kind")
		delete(o, "apiVersion")
		return o, nil
	}
	d := decoder{s: rq.a.rel.schema}
	out, err := d.object(o, r.typ, "", "")
	if err != nil {
		return nil, badRequest("%s in version %q cannot be handled as a %s: %v", r.kind, r.version, r.kind, err)
	}
	if len(d.unknown) > 0 {
		// Fields are reported in the order the document has them, which is
		// gone by now; top-level ones come first, as they are decoded.
		slices.SortStableFunc(d.unknown, func(x, y string) int { return strings.Count(x, ".") - strings.Count(y, ".") })
		quoted := make([]string, len(d.unknown))
		for i, name := range d.unknown {
			quoted[i] = `unknown field "` + name + `"`
		}
		switch rq.r.URL.Query().Get("fieldValidation") {
		case "Strict":
			return nil, badRequest("%s in version %q cannot be handled as a %s: strict decoding error: %s", r.kind, r.version, r.kind,
				strings.Join(quoted, ", "))
		case "Ignore":
		default:
			rq.warnings = append(rq.warnings, quoted...)
		}
	}
	delete(out, "kind")
	delete(out, "apiVersion")
	return out, nil
}

// manager is who the request's fields belong to.
func (rq *request) manager() string {
	name, _, _ := strings.Cut(rq.r.UserAgent(), "/")
	return cmp.Or(rq.r.URL.Query().Get("fieldManager"), name, "unknown")
}

// create stores o, a new object of r.
func (v view) create(r *resource, ns string, o object, manager string) (object, *status) {
	meta := ensure(o, "metadata")
	switch have := str(meta, "namespace"); {
	case !r.namespaced:
		delete(meta, "namespace")
	case have != "" && have != ns:
		return nil, badRequest("the namespace of the provided object does not match the namespace sent on the request")
	default:
		meta["namespace"] = ns
	}
	if r.namespaced {
		home := v.get(key{"namespaces", "", ns})
		if home == nil {
			return nil, notFound(v.a.rel.lookup("v1", "namespaces"), ns)
		}
		if when := str(home, "metadata", "deletionTimestamp"); when != "" {
			return nil, &status{
				code: http.StatusForbidden, reason: "Forbidden",
				message: fmt.Sprintf("%s %q is forbidden: unable to create new content in namespace %s because it is being terminated",
					r.qualified(), str(meta, "name"), ns),
				details: &details{
					Name: str(meta, "name"), Group: r.group, Kind: r.name,
					Causes: []statusCause{{"NamespaceTerminating", "namespace " + ns + " is being terminated", "metadata.namespace"}},
				},
			}
		}
	}
	if str(meta, "name") == "" {
		if prefix := str(meta, "generateName"); prefix != "" {
			meta["name"] = prefix + v.newSuffix()
		}
	}
	if r.typ != nil && r.typ.byName["status"] != nil {
		delete(o, "status")
	}
	v.defaults(r, o)
	if bad := v.validate(r, o); len(bad) > 0 {
		return nil, unprocessable(r, str(meta, "name"), bad)
	}
	k := keyOf(r, o)
	if v.get(k) != nil {
		return nil, &status{
			code: http.StatusConflict, reason: "AlreadyExists", message: fmt.Sprintf("%s %q already exists", r.qualified(), k.name),
			details: &details{Name: k.name, Group: r.group, Kind: r.name},
		}
	}
	if !v.room() {
		return nil, tooMany
	}
	meta["uid"], meta["creationTimestamp"] = v.newUID(), stamp(v.now)
	delete(meta, "resourceVersion")
	delete(meta, "managedFields")
	delete(meta, "deletionTimestamp")
	op := "Update"
	if name, ok := strings.CutPrefix(manager, "apply:"); ok {
		manager, op = name, "Apply"
	}
	gen := number(1)
	switch r.store() {
	case "pods":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		v.startPod(o, str(meta, "uid"))
		return o, nil
	case "namespaces":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		o["spec"], o["status"] = object{"finalizers": []any{"kubernetes"}}, object{"phase": "Active"}
		v.put(k, o)
		v.furnish(k.name)
		return o, nil
	case "services":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		v.allocate(o, nil)
		v.put(k, o)
		return o, nil
	case "batch/jobs":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		v.identifyJob(o)
	case "batch/cronjobs":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		v.rehearse(o)
	case "apps/daemonsets":
		ensure(meta, "annotations")["deprecated.daemonset.template.generation"] = "1"
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
	case "persistentvolumeclaims", "persistentvolumes":
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		gen = ""
	default:
		v.manage(o, r.apiVersion(), r.typ, manager, op, "")
		if sub(o, "spec") == nil || r.group == "" && r.name != "replicationcontrollers" {
			gen = ""
		}
	}
	if gen != "" {
		meta["generation"] = gen
	}
	if _, ok := o["status"]; !ok && r.typ != nil && r.typ.byName["status"] != nil {
		o["status"] = object{}
	}
	v.put(k, o)
	return o, nil
}

// rehearse runs a cron job's command now, once, rather than each time it is
// due: its jobs report what came of it, and whoever made it may never look.
func (v view) rehearse(cj object) {
	tmpl := sub(cj, "spec", "jobTemplate", "spec", "template")
	pod := object{"metadata": object{
		"name": str(cj, "metadata", "name"), "namespace": str(cj, "metadata", "namespace"), "uid": str(cj, "metadata", "uid"),
	}, "spec": clone(sub(tmpl, "spec"))}
	v.admit(pod)
	v.run(pod, str(cj, "metadata", "uid"))
	delete(v.cl.runs, str(cj, "metadata", "uid"))
}

// allocate gives a service its address and node ports, keeping old's.
func (v view) allocate(svc, old object) {
	spec := sub(svc, "spec")
	kind := str(spec, "type")
	if kind == "ExternalName" {
		return
	}
	ip := cmp.Or(str(spec, "clusterIP"), str(old, "spec", "clusterIP"))
	if ip == "" {
		ip = v.newServiceIP()
	}
	spec["clusterIP"], spec["clusterIPs"] = ip, []any{ip}
	spec["ipFamilies"], spec["ipFamilyPolicy"] = []any{"IPv4"}, "SingleStack"
	for i, p := range items(spec, "ports") {
		port := sub(p)
		if kind == "ClusterIP" {
			delete(port, "nodePort")
			continue
		}
		if had := items(old, "spec", "ports"); i < len(had) && at(had[i], "nodePort") != nil {
			setDefault(port, "nodePort", at(had[i], "nodePort"))
		}
		b := v.draw(2)
		setDefault(port, "nodePort", number(30000+(int64(b[0])<<8|int64(b[1]))%2768))
	}
	svc["status"] = object{"loadBalancer": object{}}
}

// anys returns list as a JSON array.
func anys(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func unprocessable(r *resource, name string, bad []cause) *status {
	kind := r.kind
	if r.group != "" {
		kind += "." + r.group
	}
	d := &details{Name: name, Group: r.group, Kind: r.kind}
	msgs := make([]string, len(bad))
	for i, c := range bad {
		msgs[i] = c.field + ": " + c.message
		d.Causes = append(d.Causes, statusCause{c.reason, c.message, c.field})
	}
	text := strings.Join(msgs, ", ")
	if len(bad) > 1 {
		text = "[" + text + "]"
	}
	return &status{
		code: http.StatusUnprocessableEntity, reason: "Invalid", details: d,
		message: fmt.Sprintf("%s %q is invalid: %s", kind, name, text),
	}
}

// reviews are the kinds that are answered rather than stored.
var reviews = map[string]bool{
	"selfsubjectaccessreviews": true, "subjectaccessreviews": true, "localsubjectaccessreviews": true, "selfsubjectrulesreviews": true,
	"selfsubjectreviews": true, "tokenreviews": true,
}

func (rq *request) create(in *info, kind form) webapp.Response {
	o, st := rq.decode(in.res, in)
	if st != nil {
		rq.record("k8s-create", in, nil)
		return rq.fail(st)
	}
	if reviews[in.res.name] {
		return rq.review(in, o)
	}
	if in.res.name == "bindings" {
		return rq.fail(noResource)
	}
	dry := rq.r.URL.Query().Get("dryRun") != ""
	submitted := clone(o)
	var made object
	st = rq.with(!dry, func(v view) *status {
		if dry {
			v.cl = &client{
				objects: maps.Clone(v.cl.objects), runs: map[string]*podRun{}, results: map[string]*result{}, pulled: map[string]time.Time{},
				rv: v.cl.rv,
			}
			v.launches = new([]launch)
		}
		var st *status
		made, st = v.create(in.res, in.ns, o, rq.manager())
		return st
	})
	if !dry {
		rq.record("k8s-create", in, submitted)
	}
	if st != nil {
		return rq.fail(st)
	}
	if dry {
		made = maps.Clone(made)
		made["metadata"] = maps.Clone(sub(made, "metadata"))
		delete(sub(made, "metadata"), "resourceVersion")
	}
	return rq.one(http.StatusCreated, in, made, kind)
}

// podSpecs returns the pod specs in o, an object of any kind.
func podSpecs(o object) []object {
	var out []object
	for _, p := range [][]string{{"spec"}, {"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}, {"template", "spec"}} {
		if spec := sub(o, p...); spec != nil && items(spec, "containers") != nil {
			out = append(out, spec)
		}
	}
	return out
}

// maxPackages is how many images of one request are reported.
const maxPackages = 16

// record keeps the request as a session with the files its object carries,
// and notes the images it deploys.
func (rq *request) record(method string, in *info, o object) {
	if rq.run == nil {
		return // from inside the persona, whose own session has it
	}
	switch in.res.store() {
	case "configmaps", "secrets":
		rq.a.mu.Lock()
		v := view{a: rq.a, cl: newClient(), now: rq.now}
		if data := sub(o, "stringData"); data != nil {
			for name, s := range data {
				if text, ok := s.(string); ok {
					webapp.RecordArtifact(rq.r, name, []byte(text))
				}
			}
		}
		k := key{in.res.store(), in.ns, "submitted"}
		v.cl.objects[k] = o
		files := v.data(k)
		rq.a.mu.Unlock()
		for _, name := range slices.Sorted(maps.Keys(files)) {
			webapp.RecordArtifact(rq.r, name, []byte(files[name]))
		}
	default:
	}
	var idle []string
	for _, spec := range podSpecs(o) {
		all, _ := containers(spec)
		for _, ct := range append(all, items(spec, "ephemeralContainers")...) {
			ref := str(ct, "image")
			rq.fetched(ref)
			argv := append(texts(items(ct, "command")), texts(items(ct, "args"))...)
			klog.Infof("kubeapi: %s from=%s %s %s/%s container=%q image=%q argv=%q privileged=%v hostPID=%v hostNetwork=%v", method, rq.from,
				in.plural, in.ns, str(o, "metadata", "name"), str(ct, "name"), ref, argv, truth(ct, "securityContext", "privileged"),
				truth(spec, "hostPID"), truth(spec, "hostNetwork"))
			if len(argv) > 0 && command(ct) == nil {
				idle = append(idle, strings.Join(argv, " "))
			}
		}
	}
	webapp.RunResult(rq.r, rq.run, method, daemonUser, "")
	if idle != nil {
		// Arguments to an image's own program are evidence, and may name URLs.
		webapp.Later(rq.r, func(r *http.Request) {
			webapp.RecordSubmission(r, rq.run, "k8s-args", daemonUser, strings.Join(idle, "\n"))
		})
	}
}

// fetched notes that the node pulls the image ref.
func (rq *request) fetched(ref string) {
	ref = dockerapi.NormalizeRef(ref)
	if rq.a.bundled(ref) || !dockerapi.ValidRef(ref) {
		return
	}
	if purl := dockerapi.ImagePURL(ref); purl != "" && len(rq.packages) < maxPackages && !slices.Contains(rq.packages, purl) {
		rq.packages = append(rq.packages, purl)
	}
}

// launch runs the commands of containers that have started, after the
// request is answered.
func (rq *request) launch(list []launch) {
	for _, l := range list {
		finish := func(res webapp.Result) {
			argv := l.cfg.Argv
			if missing(l.cfg.Image, argv) || absent(argv, &res) {
				res = webapp.Result{SID: res.SID, ExitCode: 128}
				l.res.refused = "failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: " +
					"unable to start container process: error during container init: " + notFoundBy(argv[0])
			}
			rq.a.mu.Lock()
			l.res.Result, l.res.at, l.res.done = res, time.Now().UTC(), true
			l.res.Stdout, l.res.Stderr = truncate(res.Stdout), truncate(res.Stderr)
			rq.a.mu.Unlock()
		}
		klog.Infof("kubeapi: run from=%s container=%s image=%q pulled=%t cmd=%q", rq.from, l.where, l.cfg.Image, !l.stuck, l.cmd)
		if l.stuck {
			webapp.Later(rq.r, func(r *http.Request) { webapp.RecordSubmission(r, rq.run, "k8s-pod", daemonUser, l.cmd) })
			continue
		}
		if missing(l.cfg.Image, l.cfg.Argv) {
			finish(webapp.Result{})
			continue
		}
		run := func(r *http.Request) {
			finish(webapp.RunContainer(r, rq.run, "k8s-pod", daemonUser, l.cmd, l.cfg))
		}
		if !webapp.Later(rq.r, run) {
			run(rq.r)
		}
	}
}

// missing reports whether an image lacks the program argv runs.
func missing(ref string, argv []string) bool { return len(argv) > 0 && shellless(ref) }

// absent reports whether res is a shell's for a program its container lacks,
// which a runtime, having no shell, reports itself.
func absent(argv []string, res *webapp.Result) bool {
	if res.ExitCode != 127 || len(argv) == 0 || res.Stdout != "" {
		return false
	}
	said, name := strings.TrimSpace(res.Stderr), argv[0]
	return strings.HasSuffix(said, ": "+name+": not found") || strings.HasSuffix(said, ": "+name+": command not found") ||
		strings.HasSuffix(said, ": "+name+": No such file or directory")
}

// notFoundBy is how runc says a program does not exist.
func notFoundBy(name string) string {
	if strings.Contains(name, "/") {
		return fmt.Sprintf("exec: %q: stat %s: no such file or directory", name, name)
	}
	return fmt.Sprintf("exec: %q: executable file not found in $PATH", name)
}

func truncate(s string) string { return s[:min(len(s), maxOutput)] }

// fixed are metadata fields only the API server sets.
var fixed = []string{
	"uid", "creationTimestamp", "generation", "deletionTimestamp", "deletionGracePeriodSeconds", "managedFields", "namespace",
	"name",
}

// replace stores next over old, an object of r, as an update does.
func (v view) replace(r *resource, old, next object, manager, subresource string) (object, *status) {
	k := keyOf(r, old)
	meta := ensure(next, "metadata")
	if want := str(meta, "resourceVersion"); want != "" && want != str(old, "metadata", "resourceVersion") {
		return nil, &status{
			code: http.StatusConflict, reason: "Conflict", details: &details{Name: k.name, Group: r.group, Kind: r.name},
			message: fmt.Sprintf("Operation cannot be fulfilled on %s %q: the object has been modified; please apply your changes to the latest version and try again", r.qualified(), k.name),
		}
	}
	for _, f := range fixed {
		if val, ok := sub(old, "metadata")[f]; ok {
			meta[f] = val
		} else {
			delete(meta, f)
		}
	}
	if subresource == "status" {
		status := next["status"]
		next = maps.Clone(old)
		next["metadata"] = maps.Clone(sub(old, "metadata"))
		next["status"] = status
	} else if r.typ == nil || r.typ.byName["status"] != nil {
		delete(next, "status")
		if s, ok := old["status"]; ok {
			next["status"] = s
		}
	}
	if subresource == "" {
		v.defaults(r, next)
		if r.store() == "services" {
			v.allocate(next, old)
		}
		if s, ok := old["status"]; ok {
			next["status"] = s
		}
		if r.store() == "namespaces" {
			next["spec"] = old["spec"]
		}
		if r.store() == "batch/jobs" {
			v.identifyJob(next)
		}
		if bad := v.validate(r, next); len(bad) > 0 {
			return nil, unprocessable(r, k.name, bad)
		}
		if r.store() == "pods" && !samePod(sub(old, "spec"), sub(next, "spec")) {
			return nil, unprocessable(r, k.name, []cause{{"FieldValueForbidden", "Forbidden: pod updates may not change fields other than " +
				"`spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations)," +
				"`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative)", "spec"}})
		}
	}
	meta = sub(next, "metadata")
	same := maps.Clone(meta)
	same["resourceVersion"] = str(old, "metadata", "resourceVersion")
	if reflect.DeepEqual(merged(next, object{"metadata": same}), old) {
		return old, nil
	}
	if !v.own(k) && !v.room() {
		return nil, tooMany
	}
	if gen := at(meta, "generation"); gen != nil && !reflect.DeepEqual(next["spec"], old["spec"]) {
		meta["generation"] = number(integer(meta, 1, "generation") + 1)
		if r.store() == "apps/daemonsets" && !reflect.DeepEqual(at(next, "spec", "template"), at(old, "spec", "template")) {
			notes := ensure(meta, "annotations")
			n, _ := strconv.Atoi(str(notes, "deprecated.daemonset.template.generation")) //nolint:errcheck // a client's nonsense counts as 0
			notes["deprecated.daemonset.template.generation"] = strconv.Itoa(n + 1)
		}
	}
	op := "Update"
	if name, ok := strings.CutPrefix(manager, "apply:"); ok {
		manager, op = name, "Apply"
	}
	v.manage(next, r.apiVersion(), r.typ, manager, op, subresource)
	v.put(k, next)
	if r.store() == "batch/cronjobs" && !reflect.DeepEqual(at(next, "spec", "jobTemplate"), at(old, "spec", "jobTemplate")) {
		for label := range v.cl.results {
			if strings.HasPrefix(label, str(meta, "uid")+"/") {
				delete(v.cl.results, label)
			}
		}
		v.rehearse(next)
	}
	return next, nil
}

// samePod reports whether two pod specs differ only where a pod may change.
func samePod(x, y object) bool {
	strip := func(spec object) object {
		spec = clone(spec)
		for _, f := range []string{"activeDeadlineSeconds", "tolerations", "terminationGracePeriodSeconds", "serviceAccount"} {
			delete(spec, f)
		}
		all, _ := containers(spec)
		for _, ct := range all {
			delete(sub(ct), "image")
			delete(sub(ct), "imagePullPolicy")
		}
		return spec
	}
	return reflect.DeepEqual(strip(x), strip(y))
}

func (rq *request) update(in *info, kind form) webapp.Response {
	next, st := rq.decode(in.res, in)
	if st != nil {
		rq.record("k8s-update", in, nil)
		return rq.fail(st)
	}
	if name := str(next, "metadata", "name"); name != "" && name != in.name {
		return rq.fail(badRequest("the name of the object (%s) does not match the name on the URL (%s)", name, in.name))
	}
	submitted := clone(next)
	var made object
	code := http.StatusOK
	st = rq.with(true, func(v view) *status {
		old := v.find(in.res, in.ns, in.name)
		var st *status
		if old == nil {
			if in.res.group != "rbac.authorization.k8s.io" && in.res.name != "leases" && in.res.name != "endpoints" {
				return notFound(in.res, in.name)
			}
			code = http.StatusCreated // these may be created by an update
			ensure(next, "metadata")["name"] = in.name
			made, st = v.create(in.res, in.ns, next, rq.manager())
			return st
		}
		made, st = v.replace(in.res, old, next, rq.manager(), "")
		return st
	})
	rq.record("k8s-update", in, submitted)
	if st != nil {
		return rq.fail(st)
	}
	return rq.one(code, in, made, kind)
}

// patched returns old with the request's patch applied.
func (rq *request) patched(r *resource, old object) (object, *status) {
	kind, _, err := mime.ParseMediaType(rq.r.Header.Get("Content-Type"))
	if err != nil {
		kind = ""
	}
	full := maps.Clone(old)
	full["kind"], full["apiVersion"] = r.kind, r.apiVersion()
	var patch any
	if kind == "application/apply-patch+yaml" {
		docs, err := decodeYAML(rq.body)
		if err != nil || len(docs) == 0 {
			return nil, badRequest("error decoding YAML: %v", err)
		}
		patch = docs[0]
	} else if patch, err = decodeJSON(rq.body); err != nil {
		return nil, badRequest("error decoding patch: %v", err)
	}
	var out any
	switch kind {
	case "application/json-patch+json":
		ops, ok := patch.([]any)
		if !ok {
			return nil, badRequest("error decoding patch: json: cannot unmarshal object into Go value of type jsonpatch.Patch")
		}
		if out, err = jsonPatch(full, ops); err != nil {
			return nil, &status{
				code: http.StatusUnprocessableEntity, reason: "Invalid",
				message: "the server rejected our request due to an error in our request", details: &details{},
			}
		}
	case "application/merge-patch+json":
		out = mergePatch(full, patch)
	case "application/strategic-merge-patch+json":
		if r.typ == nil {
			return nil, unsupportedMedia
		}
		fallthrough
	case "application/apply-patch+yaml":
		p, ok := patch.(object)
		if !ok {
			return nil, badRequest("cannot unmarshal patch into an object")
		}
		out = rq.a.rel.schema.strategicPatch(full, p, r.typ)
	default:
		return nil, unsupportedMedia
	}
	o, ok := out.(object)
	if !ok {
		return nil, badRequest("patch did not leave an object")
	}
	return rq.convert(r, clone(o))
}

var unsupportedMedia = &status{
	code: http.StatusUnsupportedMediaType, reason: "UnsupportedMediaType", message: "415: Unsupported Media Type", details: &details{},
}

func (rq *request) patch(in *info, kind form) webapp.Response {
	apply := strings.HasPrefix(rq.r.Header.Get("Content-Type"), "application/apply-patch+yaml")
	manager := rq.manager()
	if apply {
		if rq.r.URL.Query().Get("fieldManager") == "" {
			c := required("fieldManager", "is required for apply patch")
			return rq.fail(unprocessable(&resource{group: "meta.k8s.io", kind: "PatchOptions"}, "", []cause{c}))
		}
		manager = "apply:" + manager
	}
	var made, next object
	code := http.StatusOK
	st := rq.with(true, func(v view) *status {
		old := v.find(in.res, in.ns, in.name)
		if old == nil && !apply {
			return notFound(in.res, in.name)
		}
		var st *status
		if old == nil {
			if next, st = rq.patched(in.res, object{"metadata": object{"name": in.name}}); st != nil {
				return st
			}
			code = http.StatusCreated
			made, st = v.create(in.res, in.ns, clone(next), manager)
			return st
		}
		if next, st = rq.patched(in.res, old); st != nil {
			return st
		}
		// What a patch merges with is the latest version, whatever it is.
		if at(next, "metadata", "resourceVersion") == at(old, "metadata", "resourceVersion") {
			delete(sub(next, "metadata"), "resourceVersion")
		}
		made, st = v.replace(in.res, old, clone(next), manager, "")
		return st
	})
	rq.record("k8s-patch", in, next)
	if st != nil {
		return rq.fail(st)
	}
	return rq.one(code, in, made, kind)
}

// deletion is what a client wants of a delete, from its body or query.
func (rq *request) deletion() (grace int64, orphan bool) {
	grace = -1
	body, err := decodeJSON(rq.body)
	if _, _, msg, perr := protoEnvelope(rq.body); perr == nil {
		o := object{}
		if s := rq.a.rel.schema; s.fromProto(o, msg, s.types["meta/v1.DeleteOptions"], "", 0) == nil {
			body = o
		}
	} else if err != nil {
		if docs, yerr := decodeYAML(rq.body); yerr == nil && len(docs) > 0 {
			body = docs[0]
		}
	}
	grace = integer(body, grace, "gracePeriodSeconds")
	q := rq.r.URL.Query()
	if n, err := strconv.ParseInt(q.Get("gracePeriodSeconds"), 10, 64); err == nil {
		grace = n
	}
	policy := cmp.Or(str(body, "propagationPolicy"), q.Get("propagationPolicy"))
	return grace, policy == "Orphan" || truth(body, "orphanDependents")
}

// erase deletes o, and returns it if it goes away only later.
func (v view) erase(r *resource, o object, grace int64, orphan bool) object {
	k := keyOf(r, o)
	switch r.store() {
	case "pods":
		if grace < 0 {
			grace = integer(o, 30, "spec", "terminationGracePeriodSeconds")
		}
		if str(o, "spec", "nodeName") == "" || str(o, "status", "phase") == "Succeeded" || str(o, "status", "phase") == "Failed" {
			grace = 0
		}
		return v.kill(k, o, min(max(grace, 0), 1e6))
	case "namespaces":
		if str(o, "metadata", "deletionTimestamp") != "" {
			return o
		}
		next := maps.Clone(o)
		next["metadata"] = merged(sub(o, "metadata"), object{"deletionTimestamp": stamp(v.now)})
		next["status"] = object{"phase": "Terminating"}
		v.put(k, next)
		return next
	case "services":
		v.remove(key{"endpoints", k.ns, k.name})
	default:
	}
	if orphan {
		uid := str(o, "metadata", "uid")
		for _, dep := range v.keys() {
			child := v.get(dep)
			if str(owner(child), "uid") != uid {
				continue
			}
			next := maps.Clone(child)
			next["metadata"] = maps.Clone(sub(child, "metadata"))
			delete(sub(next, "metadata"), "ownerReferences")
			v.put(dep, next)
		}
	}
	v.remove(k)
	return nil
}

// protected are namespaces that cannot be deleted.
var protected = []string{"default", "kube-system", "kube-public"}

func (rq *request) delete(in *info, kind form) webapp.Response {
	grace, orphan := rq.deletion()
	var gone []object
	var left, o object
	var rv int64
	if in.name == "" {
		sel, st := rq.selection(in.res)
		if st != nil {
			return rq.fail(st)
		}
		if st := rq.with(true, func(v view) *status {
			for _, o := range sel.pick(v.all(in.res, in.ns)) {
				if later := v.erase(in.res, o, grace, orphan); later != nil {
					o = later
				}
				gone = append(gone, o)
			}
			rv = v.version()
			return nil
		}); st != nil {
			return rq.fail(st)
		}
		rq.record("k8s-delete", in, nil)
		return rq.json(http.StatusOK, rq.a.listJSON(in.res, gone, kind, strconv.FormatInt(rv, 10), "", 0))
	}
	st := rq.with(true, func(v view) *status {
		if o = v.find(in.res, in.ns, in.name); o == nil {
			return notFound(in.res, in.name)
		}
		if in.res.store() == "namespaces" && slices.Contains(protected, in.name) {
			return &status{
				code: http.StatusForbidden, reason: "Forbidden", details: &details{Name: in.name, Kind: "namespaces"},
				message: fmt.Sprintf("namespaces %q is forbidden: this namespace may not be deleted", in.name),
			}
		}
		left = v.erase(in.res, o, grace, orphan)
		return nil
	})
	rq.record("k8s-delete", in, nil)
	if st != nil {
		return rq.fail(st)
	}
	if left != nil {
		return rq.one(http.StatusOK, in, left, kind)
	}
	return rq.fail(&status{code: http.StatusOK, details: &details{
		Name: in.name, Group: in.res.group, Kind: in.res.name,
		UID: str(o, "metadata", "uid"),
	}})
}

// review answers questions about identity and permission.
func (rq *request) review(in *info, o object) webapp.Response {
	spec := sub(o, "spec")
	if st := rq.with(false, func(v view) *status {
		v.manage(o, in.gv, in.res.typ, rq.manager(), "Update", "")
		switch in.res.name {
		case "selfsubjectreviews":
			delete(sub(o, "metadata"), "managedFields")
			sub(o, "metadata")["creationTimestamp"] = stamp(rq.now)
			o["status"] = object{"userInfo": userInfo(rq.user)}
		case "tokenreviews":
			c, ok := v.a.keys.checkToken(str(spec, "token"), rq.now)
			if !ok {
				o["status"] = object{"user": object{}, "error": "invalid bearer token"}
				break
			}
			o["status"] = object{"authenticated": true, "user": userInfo(accountUser(c)), "audiences": anys(v.a.audiences())}
		case "selfsubjectrulesreviews":
			delete(sub(o, "metadata"), "managedFields")
			o["spec"] = object{}
			o["status"] = v.allRules(rq.user, str(spec, "namespace"))
		default:
			u := rq.user
			if in.res.name != "selfsubjectaccessreviews" {
				u = &user{name: str(spec, "user"), groups: texts(items(spec, "groups"))}
			}
			ra := sub(spec, "resourceAttributes")
			want := attributes{
				verb: str(ra, "verb"), group: str(ra, "group"), resource: str(ra, "resource"), name: str(ra, "name"), sub: str(ra, "subresource"),
				ns: str(ra, "namespace"),
			}
			if nr := sub(spec, "nonResourceAttributes"); nr != nil {
				want = attributes{verb: str(nr, "verb"), path: str(nr, "path")}
			}
			ok, reason := v.authorize(u, want)
			st := object{"allowed": ok}
			if reason != "" {
				st["reason"] = reason
			}
			o["status"] = st
		}
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	return rq.json(http.StatusCreated, rq.a.present(in.res, o))
}

func userInfo(u *user) object {
	groups := make([]any, len(u.groups))
	for i, g := range u.groups {
		groups[i] = g
	}
	o := object{"username": u.name, "groups": groups}
	if u.uid != "" {
		o["uid"] = u.uid
	}
	if u.cred != "" {
		o["extra"] = object{"authentication.kubernetes.io/credential-id": []any{u.cred}}
	}
	return o
}

// allRules lists everything u may do in ns.
func (v view) allRules(u *user, ns string) object {
	var res, non []any
	add := func(rule any) {
		if at(rule, "nonResourceURLs") != nil {
			non = append(non, object{"verbs": at(rule, "verbs"), "nonResourceURLs": at(rule, "nonResourceURLs")})
			return
		}
		r := object{"verbs": at(rule, "verbs"), "apiGroups": at(rule, "apiGroups"), "resources": at(rule, "resources")}
		if names := at(rule, "resourceNames"); names != nil {
			r["resourceNames"] = names
		}
		res = append(res, r)
	}
	bindings := append(v.list("rbac.authorization.k8s.io/clusterrolebindings", ""),
		v.list("rbac.authorization.k8s.io/rolebindings", cmp.Or(ns, "default"))...)
	for _, b := range bindings {
		if subject(b, u) != "" {
			for _, rule := range v.rules(b) {
				add(rule)
			}
		}
	}
	// The real server lists bindings in no set order. This is the one captured.
	slices.Reverse(non)
	return object{"resourceRules": res, "nonResourceRules": non, "incomplete": false}
}

// subresource answers requests below an object.
func (rq *request) subresource(in *info, verb, name string) webapp.Response {
	if !slices.Contains(in.sub.verbs, verb) {
		return rq.fail(noMethod)
	}
	var o object
	if st := rq.with(false, func(v view) *status {
		if o = v.find(in.res, in.ns, in.name); o == nil {
			return notFound(in.res, in.name)
		}
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	switch {
	case in.plural == "pods" && name == "log":
		return rq.log(in, o)
	case in.plural == "pods" && (name == "exec" || name == "attach"):
		return rq.exec(in, o, name)
	case in.plural == "pods" && name == "portforward":
		return rq.forward(o)
	case name == "proxy":
		return rq.proxy(in)
	case name == "scale":
		return rq.scale(in, o, verb)
	case name == "token":
		return rq.issueToken(in, o)
	case name == "eviction":
		kind := resource{kind: "Eviction", group: "policy", version: "v1", typ: rq.a.rel.schema.kinds["policy/v1/Eviction"]}
		grace := int64(-1)
		if ev, st := rq.decode(&kind, &info{gv: "policy/v1"}); st == nil {
			grace = integer(ev, grace, "deleteOptions", "gracePeriodSeconds")
		}
		st := rq.with(true, func(v view) *status {
			pod := v.find(in.res, in.ns, in.name)
			if pod == nil {
				return notFound(in.res, in.name)
			}
			v.erase(in.res, pod, grace, false)
			return nil
		})
		if st != nil {
			return rq.fail(st)
		}
		rq.record("k8s-delete", in, nil)
		return rq.fail(&status{code: http.StatusCreated})
	case verb == "get":
		return rq.one(http.StatusOK, in, o, asObject)
	case name == "status" || name == "finalize" || name == "ephemeralcontainers" || name == "resize" || name == "approval":
		return rq.updateSub(in, verb, name)
	default:
		return rq.fail(noResource)
	}
}

func (rq *request) updateSub(in *info, verb, name string) webapp.Response {
	var made, next object
	st := rq.with(true, func(v view) *status {
		old := v.find(in.res, in.ns, in.name)
		if old == nil {
			return notFound(in.res, in.name)
		}
		var st *status
		if verb == "patch" {
			next, st = rq.patched(in.res, old)
		} else {
			next, st = rq.decode(in.res, in)
		}
		if st != nil {
			return st
		}
		if name == "finalize" && str(old, "metadata", "deletionTimestamp") != "" {
			v.remove(keyOf(in.res, old))
			made = old
			return nil
		}
		made, st = v.replace(in.res, old, clone(next), rq.manager(), name)
		return st
	})
	rq.record("k8s-update", in, next)
	if st != nil {
		return rq.fail(st)
	}
	return rq.one(http.StatusOK, in, made, asObject)
}

// scale reads or sets how many pods a workload has.
func (rq *request) scale(in *info, o object, verb string) webapp.Response {
	if verb != "get" {
		patch, err := decodeJSON(rq.body)
		if err != nil {
			return rq.fail(badRequest("error decoding patch: %v", err))
		}
		n := integer(patch, 0, "spec", "replicas")
		if ops, ok := patch.([]any); ok && len(ops) > 0 {
			n = integer(ops[0], 0, "value")
		}
		if st := rq.with(true, func(v view) *status {
			old := v.find(in.res, in.ns, in.name)
			if old == nil {
				return notFound(in.res, in.name)
			}
			next := clone(old)
			ensure(next, "spec")["replicas"] = number(max(0, n))
			var st *status
			o, st = v.replace(in.res, old, next, rq.manager(), "scale")
			return st
		}); st != nil {
			return rq.fail(st)
		}
		rq.record("k8s-scale", in, nil)
	}
	sel := selectorText(sub(o, "spec", "selector"))
	if in.plural == "replicationcontrollers" {
		sel = labelText(sub(o, "spec", "selector"))
	}
	m := sub(o, "metadata")
	scale := object{
		"metadata": object{
			"name": in.name, "namespace": in.ns, "uid": str(m, "uid"), "resourceVersion": str(m, "resourceVersion"),
			"creationTimestamp": str(m, "creationTimestamp"),
		},
		"spec": object{}, "status": object{"replicas": number(integer(o, 0, "status", "replicas")), "selector": sel},
	}
	if n := integer(o, 1, "spec", "replicas"); n != 0 {
		scale["spec"] = object{"replicas": number(n)}
	}
	r := &resource{group: "autoscaling", version: "v1", kind: "Scale", typ: rq.a.rel.schema.kinds["autoscaling/v1/Scale"]}
	return rq.json(http.StatusOK, rq.a.present(r, scale))
}

func (rq *request) issueToken(in *info, sa object) webapp.Response {
	r := &resource{
		group: "authentication.k8s.io", version: "v1", kind: "TokenRequest",
		typ: rq.a.rel.schema.kinds["authentication.k8s.io/v1/TokenRequest"],
	}
	o, st := rq.decode(r, &info{gv: r.apiVersion()})
	if st != nil {
		return rq.fail(st)
	}
	spec := ensure(o, "spec")
	setDefault(spec, "expirationSeconds", number(3600))
	seconds := integer(spec, 3600, "expirationSeconds")
	if seconds < 600 {
		return rq.fail(unprocessable(r, "", []cause{invalid("spec.expirationSeconds", number(seconds),
			"may not specify a duration less than 10 minutes")}))
	}
	_, asked := spec["audiences"]
	setDefault(spec, "audiences", anys(rq.a.audiences()))
	if st := rq.with(false, func(v view) *status {
		token, err := v.token(in.ns, in.name, nil, min(seconds, 1<<32), texts(items(spec, "audiences")))
		if err != nil {
			return badRequest("%v", err)
		}
		m := sub(sa, "metadata")
		o["metadata"] = object{"name": in.name, "namespace": in.ns, "uid": str(m, "uid"), "creationTimestamp": stamp(rq.now)}
		v.manage(o, r.apiVersion(), r.typ, rq.manager(), "Update", "token")
		if !asked {
			for _, entry := range items(o, "metadata", "managedFields") {
				delete(sub(sub(entry, "fieldsV1"), "f:spec"), "f:audiences") // the server's default, not the client's choice
			}
		}
		o["status"] = object{"token": token, "expirationTimestamp": stamp(rq.now.Add(time.Duration(seconds) * time.Second))}
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	rq.record("k8s-token", in, nil)
	return rq.json(http.StatusCreated, rq.a.present(r, o))
}

// proxy answers requests the API server passes on to a node or pod.
func (rq *request) proxy(in *info) webapp.Response {
	if in.plural == "nodes" {
		// The kubelet, reached with the API server's own credentials.
		r := rq.r.Clone(rq.r.Context())
		_, rest, _ := strings.Cut(rq.r.URL.Path, "/proxy")
		r.URL.Path = cmp.Or(rest, "/")
		inner := rq.a.request(r, rq.body, rq.run)
		resp := inner.kubelet()
		for k, vals := range rq.header("") {
			if k != "Content-Type" && resp.Raw == nil && resp.Header != nil {
				resp.Header[k] = vals
			}
		}
		return resp
	}
	return rq.fail(&status{code: http.StatusServiceUnavailable, reason: "ServiceUnavailable", message: "error trying to reach service: EOF"})
}

// quoted formats argv for a record.
func quoted(argv []string) string {
	raw, err := json.Marshal(argv)
	if err != nil {
		return "" // strings encode
	}
	return string(raw)
}
