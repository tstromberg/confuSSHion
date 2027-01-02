package kubeapi

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// status is an API error, or the outcome of a deletion.
type status struct {
	details *details
	message string
	reason  string
	code    int
}

type details struct {
	Name   string        `json:"name,omitempty"`
	Group  string        `json:"group,omitempty"`
	Kind   string        `json:"kind,omitempty"`
	UID    string        `json:"uid,omitempty"`
	Causes []statusCause `json:"causes,omitempty"`
}

type statusCause struct {
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	Field   string `json:"field,omitempty"`
}

// json returns st as a Status object.
func (st *status) json() []byte {
	doc := struct {
		Kind       string   `json:"kind"`
		APIVersion string   `json:"apiVersion"`
		Metadata   struct{} `json:"metadata"`
		Status     string   `json:"status"`
		Message    string   `json:"message,omitempty"`
		Reason     string   `json:"reason,omitempty"`
		Details    *details `json:"details,omitempty"`
		Code       int      `json:"code,omitempty"`
	}{Kind: "Status", APIVersion: "v1", Status: "Failure", Message: st.message, Reason: st.reason, Details: st.details, Code: st.code}
	if st.code == http.StatusOK {
		doc.Status, doc.Code = "Success", 0
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil // strings and numbers encode
	}
	return raw
}

func badRequest(format string, args ...any) *status {
	return &status{code: http.StatusBadRequest, reason: "BadRequest", message: fmt.Sprintf(format, args...)}
}

func notFound(r *resource, name string) *status {
	return &status{
		code: http.StatusNotFound, reason: "NotFound", message: fmt.Sprintf("%s %q not found", r.qualified(), name),
		details: &details{Name: name, Group: r.group, Kind: r.name},
	}
}

var (
	noResource = &status{
		code: http.StatusNotFound, reason: "NotFound", message: "the server could not find the requested resource",
		details: &details{},
	}
	noMethod = &status{
		code: http.StatusMethodNotAllowed, reason: "MethodNotAllowed",
		message: "the server does not allow this method on the requested resource", details: &details{},
	}
	noAuth       = &status{code: http.StatusUnauthorized, reason: "Unauthorized", message: "Unauthorized"}
	needsUpgrade = badRequest("Upgrade request required")
	tooMany      = &status{
		code: http.StatusTooManyRequests, reason: "TooManyRequests",
		message: "the server has received too many requests and has asked us to try again later", details: &details{},
	}
)

// request is one request to the API server or kubelet.
type request struct {
	now  time.Time
	a    *App
	r    *http.Request
	run  webapp.Runner
	user *user
	from string // the client
	body []byte
	// packages are images the request deploys.
	packages []string
	warnings []string
}

func (a *App) request(r *http.Request, body []byte, run webapp.Runner) *request {
	return &request{now: time.Now().UTC(), a: a, r: r, run: run, body: body, from: clientKey(r.RemoteAddr), user: anonymous}
}

// with calls f with the client's view of the cluster, locked, and starts
// what it launched.
func (rq *request) with(change bool, f func(v view) *status) *status {
	rq.a.mu.Lock()
	v, err := rq.a.view(rq.from, rq.now, change)
	if err != nil {
		rq.a.mu.Unlock()
		klog.Errorf("kubeapi: %v", err)
		return &status{
			code: http.StatusInternalServerError, reason: "InternalError", message: "Internal error occurred: " + err.Error(),
			details: &details{},
		}
	}
	st := f(v)
	if change && len(v.cl.objects) > 0 {
		v.settle()
	}
	launches := *v.launches
	rq.a.mu.Unlock()
	rq.launch(launches)
	return st
}

// Respond implements webapp.App, as the API server.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	rq := a.request(r, body, run)
	resp := rq.serve()
	resp.Packages = rq.packages
	return resp
}

// supervisor answers what k3s serves ahead of the API server.
func (rq *request) supervisor(p string) (webapp.Response, bool) {
	switch {
	case p == "/ping":
		return text(http.StatusOK, "text/plain; charset=utf-8", "pong"), true
	case p == "/cacerts":
		return text(http.StatusOK, "text/plain", rq.a.keys.serverCA.pem()), true
	case p == "/static/":
		return text(http.StatusOK, "text/html; charset=utf-8",
			"<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n<a href=\"charts/\">charts/</a>\n</pre>\n"), true
	case p == "/db/info":
		return rq.k3sError(http.StatusBadRequest, "etcd datastore disabled", "BadRequest"), true
	case strings.HasPrefix(p, "/v1-k3s/"):
		return rq.k3sError(http.StatusForbidden, "forbidden", "Forbidden"), true
	default:
		return webapp.Response{}, false
	}
}

func (rq *request) serve() webapp.Response {
	p := rq.r.URL.Path
	if rq.a.EKS == nil {
		if resp, ok := rq.supervisor(p); ok {
			return resp
		}
	}
	who, ok := rq.authenticate()
	if !ok {
		return rq.fail(noAuth)
	}
	rq.user = who
	if as := rq.r.Header.Get("Impersonate-User"); as != "" {
		allowed := false
		if st := rq.with(false, func(v view) *status {
			allowed, _ = v.authorize(rq.user, attributes{verb: "impersonate", resource: "users", name: as})
			return nil
		}); st != nil {
			return rq.fail(st)
		}
		if !allowed {
			return rq.fail(&status{
				code: http.StatusForbidden, reason: "Forbidden", details: &details{Name: as, Kind: "users"},
				message: fmt.Sprintf("users %q is forbidden: User %q cannot impersonate resource \"users\" in API group \"\" at the cluster scope",
					as, rq.user.name),
			})
		}
		groups := slices.Clone(rq.r.Header["Impersonate-Group"])
		if as == anonymous.name {
			groups = append(groups, "system:unauthenticated")
		} else {
			groups = append(groups, "system:authenticated")
		}
		rq.user = &user{name: as, groups: groups}
	}
	if info := rq.parse(p); info != nil {
		if rq.r.Method == http.MethodHead || rq.r.Method == http.MethodOptions {
			return rq.fail(noMethod)
		}
		return rq.resource(info)
	}
	allowed := false
	verb := strings.ToLower(rq.r.Method)
	if st := rq.with(false, func(v view) *status {
		allowed, _ = v.authorize(rq.user, attributes{verb: verb, path: p})
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	if !allowed {
		return rq.fail(&status{
			code: http.StatusForbidden, reason: "Forbidden", details: &details{},
			message: fmt.Sprintf("forbidden: User %q cannot %s path %q", rq.user.name, verb, p),
		})
	}
	return rq.document(p)
}

// authenticate returns who sent the request; false if its credentials are bad.
func (rq *request) authenticate() (*user, bool) {
	rq.a.mu.Lock()
	keys := rq.a.keys
	rq.a.mu.Unlock()
	if tc := rq.r.TLS; tc != nil && len(tc.PeerCertificates) > 0 {
		if u, ok := keys.checkCert(tc.PeerCertificates, rq.now); ok {
			return u, true
		}
	}
	scheme, token, _ := strings.Cut(strings.TrimSpace(rq.r.Header.Get("Authorization")), " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return anonymous, true
	}
	c, ok := keys.checkToken(token, rq.now)
	if !ok {
		return nil, false
	}
	return accountUser(c), true
}

// accountUser is the identity of a service account's token.
func accountUser(c *claims) *user {
	ns := c.Kubernetes.Namespace
	return &user{
		name: c.Subject, uid: c.Kubernetes.Account.UID, cred: "JTI=" + c.ID,
		groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"},
	}
}

// attributes is what a request asks permission for.
type attributes struct {
	verb, path                 string // path for what is not a resource
	group, resource, name, sub string
	ns                         string
}

// authorize decides whether u may do at, as the RBAC authorizer does from
// the roles and bindings the client sees.
func (v view) authorize(u *user, at attributes) (ok bool, reason string) {
	if slices.Contains(u.groups, "system:masters") {
		return true, ""
	}
	bindings := v.list("rbac.authorization.k8s.io/clusterrolebindings", "")
	if at.ns != "" {
		bindings = append(bindings, v.list("rbac.authorization.k8s.io/rolebindings", at.ns)...)
	}
	for _, b := range bindings {
		who := subject(b, u)
		if who == "" {
			continue
		}
		ns := str(b, "metadata", "namespace")
		for _, rule := range v.rules(b) {
			if !allows(rule, at) {
				continue
			}
			kind := "ClusterRoleBinding"
			name := str(b, "metadata", "name")
			if ns != "" {
				kind, name = "RoleBinding", name+"/"+ns
			}
			return true, fmt.Sprintf("RBAC: allowed by %s %q of %s %q to %s", kind, name, str(b, "roleRef", "kind"), str(b, "roleRef", "name"), who)
		}
	}
	if slices.Contains(u.groups, "system:nodes") {
		// The node authorizer allows a kubelet about what this role says.
		for _, rule := range items(v.get(key{"rbac.authorization.k8s.io/clusterroles", "", "system:node"}), "rules") {
			if allows(rule, at) {
				return true, ""
			}
		}
	}
	return false, ""
}

// rules returns those of the role that b binds.
func (v view) rules(b object) []any {
	k := key{"rbac.authorization.k8s.io/clusterroles", "", str(b, "roleRef", "name")}
	if str(b, "roleRef", "kind") == "Role" {
		k.store, k.ns = "rbac.authorization.k8s.io/roles", str(b, "metadata", "namespace")
	}
	return items(v.get(k), "rules")
}

// subject returns how binding b names u, or "" if it does not.
func subject(b object, u *user) string {
	for _, s := range items(b, "subjects") {
		name := str(s, "name")
		switch str(s, "kind") {
		case "User":
			if name == u.name {
				return fmt.Sprintf("User %q", name)
			}
		case "Group":
			if slices.Contains(u.groups, name) {
				return fmt.Sprintf("Group %q", name)
			}
		case "ServiceAccount":
			ns := cmp.Or(str(s, "namespace"), str(b, "metadata", "namespace"))
			if "system:serviceaccount:"+ns+":"+name == u.name {
				return fmt.Sprintf("ServiceAccount %q", name+"/"+ns)
			}
		default:
		}
	}
	return ""
}

func allows(rule any, at attributes) bool {
	has := func(field, want string) bool {
		l := items(rule, field)
		return slices.Contains(l, any(want)) || slices.Contains(l, any("*"))
	}
	if !has("verbs", at.verb) {
		return false
	}
	if at.path != "" {
		return slices.ContainsFunc(items(rule, "nonResourceURLs"), func(x any) bool {
			s, _ := x.(string) //nolint:errcheck // the schema has strings
			prefix, wild := strings.CutSuffix(s, "*")
			return s == at.path || wild && strings.HasPrefix(at.path, prefix)
		})
	}
	name := at.resource
	if at.sub != "" {
		name += "/" + at.sub
	}
	if !has("apiGroups", at.group) || !has("resources", name) && (at.sub == "" || !slices.Contains(items(rule, "resources"), any("*/"+at.sub))) {
		return false
	}
	names := items(rule, "resourceNames")
	return len(names) == 0 || slices.Contains(names, any(at.name))
}

// info is the resource a path names.
type info struct {
	res               *resource // nil if the group has none of that name
	sub               *resource // the subresource, if the path names one that exists
	gv, plural        string
	ns, name, subpath string
	watch             bool
}

// parse returns what resource p names, or nil if it is not a path of one.
func (rq *request) parse(p string) *info {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	in := &info{}
	switch {
	case len(parts) > 2 && parts[0] == "api":
		in.gv, parts = parts[1], parts[2:]
	case len(parts) > 3 && parts[0] == "apis":
		in.gv, parts = parts[1]+"/"+parts[2], parts[3:]
		if rq.a.rel.read("disc/group__"+strings.Split(in.gv, "/")[0]+".json") == nil {
			return nil
		}
	default:
		return nil
	}
	if parts[0] == "watch" && len(parts) > 1 {
		in.watch, parts = true, parts[1:]
	}
	if parts[0] == "namespaces" && len(parts) > 2 && parts[2] != "status" && parts[2] != "finalize" {
		in.ns, parts = parts[1], parts[2:]
	}
	in.plural = parts[0]
	if len(parts) > 1 {
		in.name = parts[1]
	}
	if len(parts) > 2 {
		in.subpath = strings.Join(parts[2:], "/")
	}
	in.res = rq.a.rel.lookup(in.gv, in.plural)
	if in.res != nil && in.res.namespaced != (in.ns != "") && (in.ns != "" || in.name != "") {
		in.res = nil
	}
	if in.subpath != "" && in.res != nil {
		first, _, _ := strings.Cut(in.subpath, "/")
		in.sub = rq.a.rel.lookup(in.gv, in.plural+"/"+first)
	}
	return in
}

// resource answers a request for an object or a list of them.
func (rq *request) resource(in *info) webapp.Response {
	q := rq.r.URL.Query()
	watch := in.watch || truthy(q.Get("watch"))
	var verb string
	switch m := rq.r.Method; {
	case m == http.MethodPost:
		verb = "create"
	case m == http.MethodPut:
		verb = "update"
	case m == http.MethodPatch:
		verb = "patch"
	case m == http.MethodDelete && in.name == "":
		verb = "deletecollection"
	case m == http.MethodDelete:
		verb = "delete"
	case watch:
		verb = "watch"
	case in.name == "":
		verb = "list"
	default:
		verb = "get"
	}
	group, _, ok := strings.Cut(in.gv, "/")
	if !ok {
		group = ""
	}
	first, _, _ := strings.Cut(in.subpath, "/")
	attrs := attributes{verb: verb, group: group, resource: in.plural, name: in.name, sub: first, ns: in.ns}
	if in.plural == "namespaces" && in.name != "" {
		attrs.ns = in.name
	}
	allowed := false
	if st := rq.with(false, func(v view) *status {
		allowed, _ = v.authorize(rq.user, attrs)
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	if !allowed {
		return rq.fail(forbidden(rq.user, attrs))
	}
	if in.res == nil || in.subpath != "" && in.sub == nil {
		return rq.fail(noResource)
	}
	if in.subpath != "" {
		return rq.subresource(in, verb, first)
	}
	if in.gv == "v1" {
		switch in.res.name {
		case "componentstatuses":
			rq.warnings = append(rq.warnings, "v1 ComponentStatus is deprecated in v1.19+")
		case "endpoints":
			rq.warnings = append(rq.warnings, "v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice")
		default:
		}
	}
	if !slices.Contains(in.res.verbs, verb) || verb == "create" && in.name != "" || verb == "update" && in.name == "" || verb == "patch" &&
		in.name == "" {
		return rq.fail(noMethod)
	}
	kind, st := rq.negotiate(in.res)
	if st != nil {
		return rq.fail(st)
	}
	if in.ns != "" || in.res.namespaced {
		// Secrets are what credential thieves come for.
		if in.res.store() == "secrets" && (verb == "get" || verb == "list") {
			webapp.RunResult(rq.r, rq.run, "k8s-secrets", daemonUser, "")
		}
	}
	switch verb {
	case "get":
		return rq.get(in, kind)
	case "list":
		return rq.list(in, kind)
	case "watch":
		return rq.watch(in, kind)
	case "create":
		return rq.create(in, kind)
	case "update":
		return rq.update(in, kind)
	case "patch":
		return rq.patch(in, kind)
	default:
		return rq.delete(in, kind)
	}
}

// daemonUser is who k3s, and so everything it starts, runs as.
const daemonUser = "root"

func forbidden(u *user, at attributes) *status {
	what, name := at.resource, at.resource
	if at.group != "" {
		what += "." + at.group
	}
	if at.name != "" {
		what += " " + strconv.Quote(at.name)
	}
	if at.sub != "" {
		name += "/" + at.sub
	}
	where := "at the cluster scope"
	if at.ns != "" {
		where = fmt.Sprintf("in the namespace %q", at.ns)
	}
	return &status{
		code: http.StatusForbidden, reason: "Forbidden", details: &details{Name: at.name, Group: at.group, Kind: at.resource},
		message: fmt.Sprintf("%s is forbidden: User %q cannot %s resource %q in API group %q %s", what, u.name, at.verb, name, at.group, where),
	}
}

func truthy(s string) bool { return s == "1" || strings.EqualFold(s, "true") }

// form is how a client wants objects.
type form int

const (
	asObject form = iota
	asTable
	asMetadata // PartialObjectMetadata
)

// negotiate returns the form the Accept header asks for.
func (rq *request) negotiate(r *resource) (form, *status) {
	accept := rq.r.Header.Get("Accept")
	if accept == "" {
		return asObject, nil
	}
	for part := range strings.SplitSeq(accept, ",") {
		kind, params, _ := strings.Cut(strings.ReplaceAll(part, " ", ""), ";")
		switch kind {
		case "*/*", "application/*", "application/json", "application/yaml":
		case "application/vnd.kubernetes.protobuf":
			continue // JSON, which such clients accept too, is all that is spoken here
		default:
			continue
		}
		switch {
		case strings.Contains(params, "as=Table"):
			if r.columns == nil {
				continue
			}
			return asTable, nil
		case strings.Contains(params, "as=PartialObjectMetadata"):
			return asMetadata, nil
		default:
			return asObject, nil
		}
	}
	if strings.Contains(accept, "protobuf") {
		return asObject, nil
	}
	return asObject, &status{
		code: http.StatusNotAcceptable, reason: "NotAcceptable", details: &details{},
		message: "406: Not Acceptable\n\nAvailable representations: application/json, application/yaml, application/vnd.kubernetes.protobuf, " +
			"application/json;stream=watch, application/vnd.kubernetes.protobuf;stream=watch",
	}
}

// present encodes o, an object of r, with its kind.
func (a *App) present(r *resource, o object) []byte {
	e := encoder{s: a.rel.schema}
	full := maps.Clone(o)
	full["kind"], full["apiVersion"] = r.kind, r.apiVersion()
	e.object(full, r.typ)
	return e.buf.Bytes()
}

// partial encodes only o's metadata.
func (a *App) partial(o object) []byte {
	e := encoder{s: a.rel.schema}
	e.buf.WriteString(`{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":`)
	e.object(sub(o, "metadata"), a.rel.schema.types["meta/v1.ObjectMeta"])
	e.buf.WriteByte('}')
	return e.buf.Bytes()
}

// one answers with a single object.
func (rq *request) one(code int, in *info, o object, kind form) webapp.Response {
	switch kind {
	case asTable:
		return rq.json(code, rq.a.table(in.res, []object{o}, rq.now, str(o, "metadata", "resourceVersion"), "", 0, true,
			rq.r.URL.Query().Get("includeObject")))
	case asMetadata:
		return rq.json(code, rq.a.partial(o))
	default:
		return rq.json(code, rq.a.present(in.res, o))
	}
}

func (rq *request) get(in *info, kind form) webapp.Response {
	var o object
	if st := rq.with(false, func(v view) *status {
		if o = v.find(in.res, in.ns, in.name); o == nil {
			return notFound(in.res, in.name)
		}
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	return rq.one(http.StatusOK, in, o, kind)
}

// find returns the object of r named name, or nil.
func (v view) find(r *resource, ns, name string) object {
	if r.group == "metrics.k8s.io" || r.name == "componentstatuses" {
		for _, o := range v.all(r, ns) {
			if str(o, "metadata", "name") == name {
				return o
			}
		}
		return nil
	}
	return v.get(key{r.store(), ns, name})
}

// all returns the objects of r in ns, or everywhere.
func (v view) all(r *resource, ns string) []object {
	switch {
	case r.group == "metrics.k8s.io":
		return v.usage(r.name, ns)
	case r.name == "componentstatuses":
		var out []object
		for _, name := range []string{"etcd-0", "controller-manager", "scheduler"} {
			out = append(out, object{
				"metadata":   object{"name": name},
				"conditions": []any{object{"type": "Healthy", "status": "True", "message": "ok"}},
			})
		}
		return out
	default:
		return v.list(r.store(), ns)
	}
}

// selection is which objects of a list a client wants.
type selection struct {
	labels []requirement
	fields []requirement
}

type requirement struct {
	key    string
	op     string // =, !=, in, notin, exists, !exists
	values []string
}

func (rq *request) selection(r *resource) (*selection, *status) {
	q := rq.r.URL.Query()
	s := &selection{}
	var err error
	if s.labels, err = parseLabels(q.Get("labelSelector")); err != nil {
		return nil, badRequest("unable to parse requirement: %v", err)
	}
	for part := range strings.SplitSeq(q.Get("fieldSelector"), ",") {
		if part == "" {
			continue
		}
		req := requirement{op: "="}
		name, val, ok := strings.Cut(part, "!=")
		if ok {
			req.op = "!="
		} else if name, val, ok = strings.Cut(part, "="); !ok {
			return nil, badRequest("invalid selector: '%s'; can't understand '%s'", q.Get("fieldSelector"), part)
		}
		req.key, req.values = name, []string{strings.TrimPrefix(val, "=")}
		if !slices.Contains(selectable(r), name) {
			return nil, badRequest("field label not supported: %s", name)
		}
		s.fields = append(s.fields, req)
	}
	return s, nil
}

// selectable returns the fields r's objects can be selected by.
func selectable(r *resource) []string {
	out := []string{"metadata.name", "metadata.namespace"}
	switch r.store() {
	case "pods":
		out = append(out, "spec.nodeName", "spec.restartPolicy", "spec.schedulerName", "spec.serviceAccountName", "spec.hostNetwork",
			"status.phase", "status.podIP", "status.podIPs", "status.nominatedNodeName")
	case "nodes":
		out = append(out, "spec.unschedulable")
	case "secrets":
		out = append(out, "type")
	case "namespaces":
		out = append(out, "status.phase")
	case "services":
		out = append(out, "spec.clusterIP", "spec.type")
	case "replicationcontrollers", "apps/replicasets":
		out = append(out, "status.replicas")
	case "batch/jobs":
		out = append(out, "status.successful")
	case "events":
		out = append(out, "involvedObject.kind", "involvedObject.namespace", "involvedObject.name", "involvedObject.uid", "involvedObject.apiVersion",
			"involvedObject.resourceVersion", "involvedObject.fieldPath", "reason", "reportingComponent", "source", "type")
	default:
	}
	return out
}

func parseLabels(text string) ([]requirement, error) {
	var out []requirement
	rest := strings.TrimSpace(text)
	for rest != "" {
		// A comma inside parentheses does not end a requirement.
		end, depth := len(rest), 0
	scan:
		for i, c := range rest {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					end = i
					break scan
				}
			default:
			}
		}
		part := strings.TrimSpace(rest[:end])
		rest = strings.TrimSpace(strings.TrimPrefix(rest[end:], ","))
		var req requirement
		if name, ok := strings.CutPrefix(part, "!"); ok {
			req = requirement{key: strings.TrimSpace(name), op: "!exists"}
		} else if name, val, ok := strings.Cut(part, "!="); ok {
			req = requirement{key: strings.TrimSpace(name), op: "!=", values: []string{strings.TrimSpace(val)}}
		} else if name, val, ok := strings.Cut(part, "="); ok {
			req = requirement{key: strings.TrimSpace(name), op: "=", values: []string{strings.TrimSpace(strings.TrimPrefix(val, "="))}}
		} else if words := strings.Fields(strings.ReplaceAll(part, "(", " (")); len(words) > 2 && (words[1] == "in" || words[1] == "notin") {
			req = requirement{key: words[0], op: words[1]}
			for val := range strings.SplitSeq(strings.Trim(strings.Join(words[2:], ""), "()"), ",") {
				req.values = append(req.values, val)
			}
		} else {
			req = requirement{key: part, op: "exists"}
		}
		if req.key == "" || strings.ContainsAny(req.key, "!()=, ") {
			found := "!"
			if req.key == "" {
				found = ""
			}
			return nil, fmt.Errorf("found '%s', expected: identifier", found)
		}
		out = append(out, req)
	}
	return out, nil
}

func (req *requirement) match(have string, ok bool) bool {
	in := ok && slices.Contains(req.values, have)
	switch req.op {
	case "=", "in":
		return in
	case "!=", "notin":
		return !in
	case "!exists":
		return !ok
	default:
		return ok
	}
}

func (s *selection) match(o object) bool {
	for i := range s.labels {
		val, ok := at(o, "metadata", "labels", s.labels[i].key).(string)
		if !s.labels[i].match(val, ok) {
			return false
		}
	}
	for i := range s.fields {
		if s.fields[i].match(fieldText(o, s.fields[i].key), true) {
			continue
		}
		return false
	}
	return true
}

func fieldText(o object, name string) string {
	switch val := at(o, strings.Split(name, ".")...).(type) {
	case string:
		return val
	case json.Number:
		return string(val)
	case bool:
		return strconv.FormatBool(val)
	default:
		if name == "spec.unschedulable" || name == "spec.hostNetwork" {
			return "false"
		}
		return ""
	}
}

// pick returns what of the list s selects.
func (s *selection) pick(list []object) []object {
	return slices.DeleteFunc(list, func(o object) bool { return !s.match(o) })
}

// cursor is where a limited list goes on.
type cursor struct {
	V     string `json:"v"`
	RV    int64  `json:"rv"`
	Start string `json:"start"`
}

func (rq *request) list(in *info, kind form) webapp.Response {
	sel, st := rq.selection(in.res)
	if st != nil {
		return rq.fail(st)
	}
	var found []object
	var rv int64
	if st := rq.with(false, func(v view) *status {
		found, rv = sel.pick(v.all(in.res, in.ns)), v.version()
		return nil
	}); st != nil {
		return rq.fail(st)
	}
	q := rq.r.URL.Query()
	place := func(o object) string {
		if ns := str(o, "metadata", "namespace"); ns != "" && in.ns == "" {
			return "/" + ns + "/" + str(o, "metadata", "name") + "\x00"
		}
		return "/" + str(o, "metadata", "name") + "\x00"
	}
	if token := q.Get("continue"); token != "" {
		var c cursor
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || json.Unmarshal(raw, &c) != nil || c.V != "meta.k8s.io/v1" {
			return rq.fail(badRequest("continue key is not valid: %v", err))
		}
		rv = c.RV
		found = slices.DeleteFunc(found, func(o object) bool { return place(o) <= c.Start })
	}
	next, left := "", 0
	if limit, err := strconv.Atoi(q.Get("limit")); err == nil && limit > 0 && len(found) > limit {
		raw, err := json.Marshal(cursor{"meta.k8s.io/v1", rv, place(found[limit-1])})
		if err != nil {
			raw = nil // strings and numbers encode
		}
		next, left = base64.RawURLEncoding.EncodeToString(raw), len(found)-limit
		found = found[:limit]
	}
	version := strconv.FormatInt(rv, 10)
	if in.res.group == "metrics.k8s.io" || in.res.name == "componentstatuses" {
		version = ""
	}
	if kind == asTable {
		return rq.json(http.StatusOK, rq.a.table(in.res, found, rq.now, version, next, left, true, q.Get("includeObject")))
	}
	return rq.json(http.StatusOK, rq.a.listJSON(in.res, found, kind, version, next, left))
}

func listMeta(version, next string, left int) string {
	raw, err := json.Marshal(struct {
		ResourceVersion string `json:"resourceVersion,omitempty"`
		Continue        string `json:"continue,omitempty"`
		Remaining       int    `json:"remainingItemCount,omitempty"`
	}{version, next, left})
	if err != nil {
		return "{}" // strings and numbers encode
	}
	return string(raw)
}

func (a *App) listJSON(r *resource, found []object, kind form, version, next string, left int) []byte {
	e := encoder{s: a.rel.schema}
	name, gv := r.kind+"List", r.apiVersion()
	if kind == asMetadata {
		name, gv = "PartialObjectMetadataList", "meta.k8s.io/v1"
	}
	if r.typ == nil && r.group != "metrics.k8s.io" && kind != asMetadata {
		// Custom resources' fields are in alphabetical order.
		e.buf.WriteString(`{"apiVersion":"` + gv + `","items":[`)
	} else {
		e.buf.WriteString(`{"kind":"` + name + `","apiVersion":"` + gv + `","metadata":` + listMeta(version, next, left) + `,"items":[`)
	}
	for i, o := range found {
		if i > 0 {
			e.buf.WriteByte(',')
		}
		switch {
		case kind == asMetadata:
			e.buf.Write(a.partial(o))
		case r.typ == nil && r.group != "metrics.k8s.io":
			e.buf.Write(a.present(r, o))
		default:
			e.object(o, r.typ)
		}
	}
	e.buf.WriteString("]")
	if r.typ == nil && r.group != "metrics.k8s.io" && kind != asMetadata {
		e.buf.WriteString(`,"kind":"` + name + `","metadata":` + listMeta(version, next, left))
	}
	e.buf.WriteByte('}')
	return e.buf.Bytes()
}

// text returns a response without the API server's headers.
func text(code int, kind, body string) webapp.Response {
	return webapp.Response{Status: code, Header: http.Header{"Content-Type": {kind}}, Body: []byte(body)}
}

// pretty reports whether the client gets indented JSON, as browsers, curl
// and wget do unless they say otherwise.
func (rq *request) pretty() bool {
	if q := rq.r.URL.Query(); q.Has("pretty") {
		s := q.Get("pretty")
		return s != "0" && !strings.EqualFold(s, "false")
	}
	agent := rq.r.UserAgent()
	return strings.HasPrefix(agent, "curl") || strings.HasPrefix(agent, "Wget") || strings.HasPrefix(agent, "Mozilla/5.0")
}

// indent lays raw out as the client wants it.
func (rq *request) indent(raw []byte) []byte {
	if !rq.pretty() {
		return append(raw, '\n')
	}
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return raw
	}
	return b.Bytes()
}

// header returns what the API server puts on every answer.
func (rq *request) header(kind string) http.Header {
	h := http.Header{
		"Audit-Id": {newUUID()}, "Cache-Control": {"no-cache, private"}, "Content-Type": {kind},
	}
	schema, level := "global-default", "global-default"
	switch {
	case slices.Contains(rq.user.groups, "system:masters"):
		schema, level = "exempt", "exempt"
	case slices.Contains([]string{"/healthz", "/readyz", "/livez"}, rq.r.URL.Path) && rq.r.Method == http.MethodGet:
		schema, level = "probes", "exempt"
	case slices.Contains(rq.user.groups, "system:serviceaccounts:kube-system"):
		schema, level = "kube-system-service-accounts", "workload-high"
	case slices.Contains(rq.user.groups, "system:serviceaccounts"):
		schema, level = "service-accounts", "workload-low"
	case slices.Contains(rq.user.groups, "system:nodes"):
		schema, level = "system-nodes", "system"
	default:
	}
	rq.a.mu.Lock()
	defer rq.a.mu.Unlock()
	const group = "flowcontrol.apiserver.k8s.io/"
	h["X-Kubernetes-Pf-Flowschema-Uid"] = []string{str(rq.a.base[key{group + "flowschemas", "", schema}], "metadata", "uid")}
	h["X-Kubernetes-Pf-Prioritylevel-Uid"] = []string{str(rq.a.base[key{group + "prioritylevelconfigurations", "", level}], "metadata", "uid")}
	for _, w := range rq.warnings {
		h["Warning"] = append(h["Warning"], "299 - "+strconv.Quote(w))
	}
	return h
}

func (rq *request) json(code int, raw []byte) webapp.Response {
	accept := rq.r.Header.Get("Accept")
	if strings.HasPrefix(accept, "application/yaml") {
		if out, err := toYAML(raw); err == nil {
			return rq.zip(webapp.Response{Status: code, Header: rq.header("application/yaml"), Body: out})
		}
	}
	return rq.zip(webapp.Response{Status: code, Header: rq.header("application/json"), Body: rq.indent(raw)})
}

// zip compresses large answers for clients that take gzip.
func (rq *request) zip(resp webapp.Response) webapp.Response {
	if len(resp.Body) <= 128<<10 || !strings.Contains(rq.r.Header.Get("Accept-Encoding"), "gzip") {
		return resp
	}
	var b bytes.Buffer
	w, err := gzip.NewWriterLevel(&b, 1)
	if err != nil {
		return resp
	}
	if _, err := w.Write(resp.Body); err != nil || w.Close() != nil {
		return resp
	}
	resp.Body = b.Bytes()
	resp.Header["Content-Encoding"] = []string{"gzip"}
	resp.Header["Vary"] = append([]string{"Accept-Encoding"}, resp.Header["Vary"]...)
	return resp
}

func (rq *request) fail(st *status) webapp.Response {
	resp := webapp.Response{Status: st.code, Header: rq.header("application/json"), Body: rq.indent(st.json())}
	if st.code == http.StatusNotAcceptable { // encoded apart from the rest, always indented
		var b bytes.Buffer
		if json.Indent(&b, st.json(), "", "  ") == nil {
			resp.Body = b.Bytes()
		}
	}
	if st == noAuth {
		delete(resp.Header, "X-Kubernetes-Pf-Flowschema-Uid")
		delete(resp.Header, "X-Kubernetes-Pf-Prioritylevel-Uid")
	}
	return resp
}

// k3sError answers as k3s's supervisor does.
func (rq *request) k3sError(code int, message, reason string) webapp.Response {
	raw, err := json.Marshal(struct {
		Kind     string   `json:"kind"`
		Metadata struct{} `json:"metadata"`
		Status   string   `json:"status"`
		Message  string   `json:"message"`
		Reason   string   `json:"reason"`
		Code     int      `json:"code"`
	}{Kind: "Status", Status: "Failure", Message: message, Reason: reason, Code: code})
	if err != nil {
		raw = nil // strings and numbers encode
	}
	return webapp.Response{Status: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: rq.indent(raw)}
}

// healthChecks are the API server's checks, in order.
var healthChecks = []string{
	"ping", "log", "etcd", "poststarthook/start-apiserver-admission-initializer", "poststarthook/generic-apiserver-start-informers",
	"poststarthook/priority-and-fairness-config-consumer", "poststarthook/priority-and-fairness-filter",
	"poststarthook/storage-object-count-tracker-hook",
	"poststarthook/start-apiextensions-informers", "poststarthook/start-apiextensions-controllers", "poststarthook/crd-informer-synced",
	"poststarthook/start-system-namespaces-controller", "poststarthook/start-cluster-authentication-info-controller",
	"poststarthook/start-kube-apiserver-identity-lease-controller", "poststarthook/start-kube-apiserver-identity-lease-garbage-collector",
	"poststarthook/start-legacy-token-tracking-controller", "poststarthook/start-service-ip-repair-controllers", "poststarthook/rbac/bootstrap-roles",
	"poststarthook/scheduling/bootstrap-system-priority-classes", "poststarthook/priority-and-fairness-config-producer",
	"poststarthook/bootstrap-controller",
	"poststarthook/start-kubernetes-service-cidr-controller", "poststarthook/aggregator-reload-proxy-client-cert",
	"poststarthook/start-kube-aggregator-informers",
	"poststarthook/apiservice-status-local-available-controller", "poststarthook/apiservice-status-remote-available-controller",
	"poststarthook/apiservice-registration-controller", "poststarthook/apiservice-discovery-controller",
	"poststarthook/kube-apiserver-autoregistration",
	"autoregister-completion", "poststarthook/apiservice-openapi-controller", "poststarthook/apiservice-openapiv3-controller",
}

// health answers /healthz, /livez and /readyz and their single checks.
func (rq *request) health(p string) (webapp.Response, bool) {
	name, check, one := strings.Cut(strings.Trim(p, "/"), "/")
	checks := healthChecks
	switch name {
	case "healthz", "livez":
	case "readyz":
		checks = slices.Concat(checks[:3], []string{"etcd-readiness", "informer-sync"}, checks[3:], []string{"shutdown"})
	default:
		return webapp.Response{}, false
	}
	h := rq.header("text/plain; charset=utf-8")
	h["X-Content-Type-Options"] = []string{"nosniff"}
	body := "ok"
	switch {
	case one && !slices.Contains(checks, check):
		return webapp.Response{}, false
	case !one && rq.r.URL.Query().Has("verbose"):
		var b strings.Builder
		for _, c := range checks {
			b.WriteString("[+]" + c + " ok\n")
		}
		body = b.String() + name + " check passed\n"
	default:
	}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: []byte(body)}, true
}

// document answers a request for something other than a resource.
func (rq *request) document(p string) webapp.Response {
	if resp, ok := rq.health(p); ok {
		return resp
	}
	clean := strings.Trim(p, "/")
	if resp, ok := rq.discovery(clean); ok {
		if rq.r.Method != http.MethodGet {
			return rq.fail(noMethod)
		}
		return resp
	}
	switch {
	case clean == "version" && rq.r.Method != http.MethodGet:
		return rq.fail(noMethod)
	case clean == "version":
		raw, err := json.MarshalIndent(rq.a.versionInfo(), "", "  ")
		if err != nil {
			raw = nil // strings encode
		}
		return webapp.Response{Status: http.StatusOK, Header: rq.header("application/json"), Body: raw}
	case clean == "" || clean == "index.html":
		return rq.paths()
	case clean == "metrics" || clean == "metrics/slis":
		return rq.zip(webapp.Response{
			Status: http.StatusOK, Header: rq.header("text/plain; version=0.0.4; charset=utf-8; escaping=underscores"),
			Body: rq.a.metrics(),
		})
	case clean == ".well-known/openid-configuration":
		keys := "https://" + rq.a.IP + ":6443/openid/v1/jwks"
		if rq.a.EKS != nil {
			keys = "https://" + serverName(rq.a.hash("host "+eksServers[0])) + ":443/openid/v1/jwks"
		}
		raw := `{"issuer":"` + rq.a.issuer() + `","jwks_uri":"` + keys + `","response_types_supported":["id_token"],` +
			`"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`
		return webapp.Response{Status: http.StatusOK, Header: rq.header("application/json"), Body: []byte(raw)}
	case clean == "openid/v1/jwks":
		key, err := rq.a.keys.signing()
		if err != nil {
			break
		}
		kid, err := keyID(&key.PublicKey)
		if err != nil {
			break
		}
		b64 := base64.RawURLEncoding.EncodeToString
		raw := `{"keys":[{"use":"sig","kty":"RSA","kid":"` + kid + `","alg":"RS256","n":"` + b64(key.N.Bytes()) + `","e":"` +
			b64(big.NewInt(int64(key.E)).Bytes()) + `"}]}`
		return webapp.Response{Status: http.StatusOK, Header: rq.header("application/jwk-set+json"), Body: []byte(raw)}
	case strings.HasPrefix(clean, "openapi/v"):
		if resp, ok := rq.openAPI(clean); ok {
			return resp
		}
	default:
		// A version or resource of a group that exists is missing in JSON.
		parts := strings.Split(clean, "/")
		if len(parts) == 2 && parts[0] == "api" || len(parts) > 2 && parts[0] == "apis" && rq.a.rel.read("disc/group__"+parts[1]+".json") != nil {
			return rq.fail(noResource)
		}
	}
	h := rq.header("text/plain; charset=utf-8")
	h["X-Content-Type-Options"] = []string{"nosniff"}
	return webapp.Response{Status: http.StatusNotFound, Header: h, Body: []byte("404 page not found\n")}
}

type versionDoc struct {
	Major        string `json:"major"`
	Minor        string `json:"minor"`
	EmuMajor     string `json:"emulationMajor"`
	EmuMinor     string `json:"emulationMinor"`
	MinMajor     string `json:"minCompatibilityMajor"`
	MinMinor     string `json:"minCompatibilityMinor"`
	GitVersion   string `json:"gitVersion"`
	GitCommit    string `json:"gitCommit"`
	GitTreeState string `json:"gitTreeState"`
	BuildDate    string `json:"buildDate"`
	GoVersion    string `json:"goVersion"`
	Compiler     string `json:"compiler"`
	Platform     string `json:"platform"`
}

func (a *App) versionInfo() versionDoc {
	k := a.dist
	return versionDoc{"1", "34", "1", "34", "1", "33", k.version, k.commit, "clean", k.date, k.golang, "gc", "linux/" + a.Arch}
}

// discovery answers /api, /apis and what is below them down to a version.
func (rq *request) discovery(p string) (webapp.Response, bool) {
	parts := strings.Split(p, "/")
	var file string
	kind := "application/json"
	h := http.Header{}
	switch {
	case p == "api" || p == "apis":
		file = p
		if accept := rq.r.Header.Get("Accept"); strings.Contains(accept, "as=APIGroupDiscoveryList") && strings.Contains(accept, "v=v2;") {
			file, kind = "agg_"+p, "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
		}
		h["Vary"] = []string{"Accept"}
	case p == "api/v1":
		file = "api__v1"
	case len(parts) == 2 && parts[0] == "apis":
		file = "group__" + parts[1]
	case len(parts) == 3 && parts[0] == "apis":
		file = "apis__" + parts[1] + "_" + parts[2]
	default:
		return webapp.Response{}, false
	}
	raw := rq.a.rel.read("disc/" + file + ".json")
	if raw == nil {
		return webapp.Response{}, false
	}
	body := bytes.TrimSpace([]byte(rq.a.personalize(string(raw))))
	resp := webapp.Response{Status: http.StatusOK, Header: rq.header(kind), Body: rq.indent(body)}
	if strings.HasPrefix(file, "agg_") {
		tag := `"` + strings.ToUpper(hashText(string(body))+hashText(file)) + `"`
		h["Etag"] = []string{tag}
		if rq.r.Header.Get("If-None-Match") == tag {
			resp.Status, resp.Body = http.StatusNotModified, nil
		}
	}
	maps.Copy(resp.Header, h)
	return rq.zip(resp), true
}

// openAPI answers /openapi/v2 and /openapi/v3.
func (rq *request) openAPI(p string) (webapp.Response, bool) {
	name := strings.TrimPrefix(p, "openapi/")
	accept := rq.r.Header.Get("Accept")
	file, kind := strings.Replace(strings.ReplaceAll(name, "/", "__"), "__", "_", 1)+".json", "application/json"
	h := rq.header(kind)
	h["Accept-Ranges"] = []string{"bytes"}
	h["Vary"] = []string{"Accept-Encoding", "Accept"}
	switch name {
	case "v2":
		if strings.Contains(accept, "proto-openapi") {
			file = "v2.pb"
			h["Content-Type"] = []string{"application/com.github.proto-openapi.spec.v2.v1.0+protobuf"}
		}
	case "v3":
		h["Content-Type"] = []string{"text/plain; charset=utf-8"}
	default:
		if rq.r.URL.Query().Has("hash") {
			h["Cache-Control"] = []string{"public, immutable"}
			h["Expires"] = []string{rq.now.AddDate(1, 0, 0).Format(time.RFC1123)}
		}
		h["X-Varied-Accept"] = []string{"application/json"}
	}
	raw := rq.a.rel.read("oa/" + file)
	if raw == nil {
		return webapp.Response{}, false
	}
	h["Last-Modified"] = []string{rq.a.Started.UTC().Format(http.TimeFormat)}
	h["Etag"] = []string{`"` + strings.ToUpper(hashText(string(raw))+hashText(file)) + `"`}
	if hash := rq.r.URL.Query().Get("hash"); hash != "" {
		h["Etag"] = []string{`"` + hash + `"`}
	}
	if rq.r.Header.Get("If-None-Match") == h["Etag"][0] {
		return webapp.Response{Status: http.StatusNotModified, Header: h}, true
	}
	return rq.zip(webapp.Response{Status: http.StatusOK, Header: h, Body: raw}), true
}

// paths answers / with everything else the server answers.
func (rq *request) paths() webapp.Response {
	out := []string{
		"/.well-known/openid-configuration", "/api", "/api/v1", "/apis", "/apis/", "/metrics", "/metrics/slis", "/openapi/v2", "/openapi/v3",
		"/openapi/v3/",
		"/openid/v1/jwks", "/version",
	}
	for _, r := range rq.a.rel.resources {
		if r.group != "" {
			out = append(out, "/apis/"+r.group, "/apis/"+r.apiVersion())
		}
	}
	for _, name := range []string{"healthz", "livez", "readyz"} {
		out = append(out, "/"+name)
		for _, c := range healthChecks {
			out = append(out, path.Join("/", name, c))
		}
	}
	out = append(out, "/readyz/etcd-readiness", "/readyz/informer-sync", "/readyz/shutdown")
	slices.Sort(out)
	raw, err := json.MarshalIndent(struct {
		Paths []string `json:"paths"`
	}{slices.Compact(out)}, "", "  ")
	if err != nil {
		raw = nil // strings encode
	}
	return webapp.Response{Status: http.StatusOK, Header: rq.header("application/json"), Body: raw}
}
