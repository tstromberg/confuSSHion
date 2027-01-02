package kubeapi

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	appliedNote = "kubectl.kubernetes.io/last-applied-configuration"
	strategic   = "application/strategic-merge-patch+json"
	merging     = "application/merge-patch+json"
	maxManifest = 1 << 20
)

// manifest is an object read from a file.
type manifest struct {
	obj object
	res *resource
	src string
}

// manifests reads the objects in files, directories, URLs or, for "-",
// standard input.
func (c *cli) manifests(ctx context.Context, names []string) (found []manifest, errs []error) {
	fsys := c.p.Sh.FS
	for _, name := range names {
		var raw []byte
		var err error
		src := name
		switch {
		case name == "-":
			src = "STDIN"
			if c.p.Stdin != nil {
				raw, err = io.ReadAll(io.LimitReader(c.p.Stdin, maxManifest))
			}
		case strings.HasPrefix(name, "http://"), strings.HasPrefix(name, "https://"):
			if raw, err = c.download(ctx, name); err != nil {
				return nil, []error{err}
			}
		default:
			n, statErr := fsys.Stat(c.p.Abs(name))
			if statErr != nil {
				return nil, []error{fmt.Errorf("the path %q does not exist", name)}
			}
			if n.Mode.IsDir() {
				kids, err := fsys.ReadDir(c.p.Abs(name))
				if err != nil {
					return nil, []error{fmt.Errorf("open %s: permission denied", name)}
				}
				var inside []string
				for _, k := range kids {
					if ext := path.Ext(k); ext == ".json" || ext == ".yaml" || ext == ".yml" {
						inside = append(inside, path.Join(name, k))
					}
				}
				if len(inside) == 0 {
					return nil, []error{fmt.Errorf("error reading [%s]: recognized file extensions are [.json .yaml .yml]", name)}
				}
				more, bad := c.manifests(ctx, inside)
				found, errs = append(found, more...), append(errs, bad...)
				continue
			}
			raw, err = fsys.ReadFileLimit(c.p.Abs(name), maxManifest)
		}
		if err != nil {
			return nil, []error{fmt.Errorf("open %s: permission denied", name)}
		}
		docs, err := decodeYAML(raw)
		if err != nil {
			return found, append(errs, fmt.Errorf("error parsing %s: error converting YAML to JSON: %w", src, err))
		}
		if len(docs) == 0 {
			return found, append(errs, errors.New("no objects passed to "+strings.Fields(c.verb)[0]))
		}
		for _, d := range docs {
			o, _ := d.(object)
			list := []any{o}
			if str(o, "kind") == "List" {
				list = items(o, "items")
			}
			for _, x := range list {
				o, _ := x.(object)
				m, err := c.manifest(o, src)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				found = append(found, m)
			}
		}
	}
	return found, errs
}

func (c *cli) manifest(o object, src string) (manifest, error) {
	if o == nil {
		return manifest{}, fmt.Errorf("error validating %q: error validating data: invalid object to validate; if you choose to ignore these errors, turn validation off with --validate=false", src)
	}
	gv, kind := str(o, "apiVersion"), str(o, "kind")
	var unset []string
	if gv == "" {
		unset = append(unset, "apiVersion not set")
	}
	if kind == "" {
		unset = append(unset, "kind not set")
	}
	if len(unset) > 0 {
		why := unset[0]
		if len(unset) > 1 {
			why = "[" + strings.Join(unset, ", ") + "]"
		}
		return manifest{}, fmt.Errorf("error validating %q: error validating data: %s; if you choose to ignore these errors, turn validation off with --validate=false", src, why)
	}
	r := c.a.rel.forKind(gv, kind)
	if r == nil {
		return manifest{}, fmt.Errorf("resource mapping not found for name: %q namespace: %q from %q: no matches for kind %q in version %q\nensure CRDs are installed first",
			str(o, "metadata", "name"), str(o, "metadata", "namespace"), src, kind, gv)
	}
	if r.namespaced && str(o, "metadata", "namespace") == "" {
		ensure(o, "metadata")["namespace"] = c.ns
	}
	return manifest{o, r, src}, nil
}

// download fetches a manifest, which is a sample like any other download.
func (c *cli) download(ctx context.Context, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("the URL passed to filename %q is not valid: %w", raw, err)
	}
	if host := u.Hostname(); host == "127.0.0.1" || host == "localhost" || host == c.a.IP {
		port := cmp.Or(u.Port(), map[string]string{"http": "80"}[u.Scheme], "443")
		return nil, &apiError{object{"message": fmt.Sprintf("The connection to the server %s was refused - did you specify the right host or port?",
			net.JoinHostPort(host, port))}}
	}
	if c.a.Fetch == nil {
		c.pause(ctx, 5*time.Second)
		return nil, fmt.Errorf("unable to read URL %q, dial tcp: i/o timeout", raw)
	}
	code, body, err := c.a.Fetch(ctx, c.p.Sh.FS, u)
	switch {
	case err != nil:
		return nil, fmt.Errorf("Get %q: dial tcp: lookup %s: i/o timeout", raw, u.Hostname()) //nolint:staticcheck // as Go's client words it
	case code != http.StatusOK:
		return nil, fmt.Errorf("unable to read URL %q, server reported %d %s, status code=%d", raw, code, http.StatusText(code), code)
	default:
		c.p.Sh.FS.CaptureSample("/tmp/"+path.Base(u.Path), raw, body)
		return body, nil
	}
}

// dry reports whether only to show what would be done.
func (c *cli) dry() bool { return c.opts["dry-run"] != nil && c.opt("dry-run") != "none" }

// said reports what was done to an object, in the output format asked for.
func (c *cli) said(r *resource, o object, done string) {
	switch f := c.opt("output"); f {
	case "name":
		c.p.Printf("%s\n", nameOf(r, str(o, "metadata", "name")))
	case "yaml", "json":
		delete(sub(o, "metadata"), "managedFields")
		c.print(o, f)
	default:
		if c.dry() {
			done += " (dry run)"
			if c.opt("dry-run") == "server" {
				done = strings.TrimSuffix(done, " (dry run)") + " (server dry run)"
			}
		}
		c.p.Printf("%s %s\n", nameOf(r, str(o, "metadata", "name")), done)
	}
}

// written is the query string of a change.
func (c *cli) written(manager string) string {
	q := url.Values{"fieldManager": {cmp.Or(c.opt("field-manager"), manager)}, "fieldValidation": {"Strict"}}
	if c.opt("dry-run") == "server" {
		q.Set("dryRun", "All")
	}
	return "?" + q.Encode()
}

// make creates o and returns it as the server has it.
func (c *cli) make(ctx context.Context, r *resource, o object, manager string) (object, error) {
	if c.dry() && c.opt("dry-run") != "server" {
		return o, nil
	}
	doc, err := c.call(ctx, http.MethodPost, pathOf(r, cmp.Or(str(o, "metadata", "namespace"), c.ns), "")+c.written(manager), "", o)
	got, _ := doc.(object)
	return got, err
}

func (c *cli) createFiles(ctx context.Context) int {
	files := c.list("filename")
	switch {
	case len(c.args) > 0:
		return c.misuse("Unexpected args: %v", c.args)
	case len(files) == 0:
		return c.errorf("must specify one of -f and -k")
	default:
	}
	found, errs := c.manifests(ctx, files)
	var bad []error
	for _, m := range found {
		o, err := c.make(ctx, m.res, m.obj, "kubectl-create")
		if err != nil {
			bad = append(bad, within(err, fmt.Sprintf("error when creating %q", m.src)))
			continue
		}
		c.said(m.res, o, "created")
	}
	return c.fail(append(bad, errs...)...)
}

func (c *cli) apply(ctx context.Context) int {
	files := c.list("filename")
	if c.on("kustomize") {
		return c.p.Delegate(ctx)
	}
	if len(files) == 0 {
		return c.errorf("must specify one of -f and -k")
	}
	found, errs := c.manifests(ctx, files)
	var bad []error
	for _, m := range found {
		if err := c.applyOne(ctx, &m); err != nil {
			bad = append(bad, err)
		}
	}
	return c.fail(append(bad, errs...)...)
}

func (c *cli) applyOne(ctx context.Context, m *manifest) error {
	raw, err := json.Marshal(withAnnotations(m.obj))
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	next := clone(m.obj)
	ensure(next, "metadata", "annotations")[appliedNote] = string(raw) + "\n"
	c.ns = cmp.Or(str(m.obj, "metadata", "namespace"), c.ns)
	old, err := c.fetch(ctx, m.res, str(m.obj, "metadata", "name"))
	if isNotFound(err) {
		o, err := c.make(ctx, m.res, next, "kubectl-client-side-apply")
		if err != nil {
			return within(err, fmt.Sprintf("error when creating %q", m.src))
		}
		c.said(m.res, o, "created")
		return nil
	}
	if err != nil {
		return within(err, fmt.Sprintf("error when retrieving current configuration of:\nResource: %q, GroupVersionKind: %q\nName: %q, Namespace: %q\nfrom server for: %q",
			m.res.apiVersion()+", Resource="+m.res.name, m.res.apiVersion()+", Kind="+m.res.kind, str(m.obj, "metadata", "name"),
			str(m.obj, "metadata", "namespace"), m.src))
	}
	was := str(old, "metadata", "annotations", appliedNote)
	if was == "" {
		c.p.Errorf("Warning: resource %s/%s is missing the %s annotation which is required by %s apply. %[4]s apply should only be used on resources created "+
			"declaratively by either %[4]s create --save-config or %[4]s apply. The missing annotation will be patched automatically.",
			m.res.qualified(), str(m.obj, "metadata", "name"), appliedNote, "kubectl")
	}
	if was == string(raw)+"\n" {
		c.said(m.res, old, "unchanged")
		return nil
	}
	if before, err := decodeJSON([]byte(was)); err == nil {
		if prior, ok := before.(object); ok {
			unsetGone(prior, next)
		}
	}
	got, err := c.change(ctx, m.res, str(m.obj, "metadata", "name"), next, "kubectl-client-side-apply")
	if err != nil {
		return within(err, fmt.Sprintf("error when applying patch:\n%s\nto:\nResource: %q, GroupVersionKind: %q\nName: %q, Namespace: %q\nfor: %q: error when patching %q",
			raw, m.res.apiVersion()+", Resource="+m.res.name, m.res.apiVersion()+", Kind="+m.res.kind, str(m.obj, "metadata", "name"),
			str(m.obj, "metadata", "namespace"), m.src, m.src))
	}
	c.said(m.res, got, "configured")
	return nil
}

// withAnnotations returns o with the field kubectl always writes.
func withAnnotations(o object) object {
	o = clone(o)
	meta := ensure(o, "metadata")
	setDefault(meta, "annotations", object{})
	return o
}

// unsetGone has next remove what it no longer sets of what prior did.
func unsetGone(prior, next object) {
	for k, v := range prior {
		have, ok := next[k]
		if !ok {
			next[k] = nil
			continue
		}
		x, ok1 := v.(object)
		y, ok2 := have.(object)
		if ok1 && ok2 {
			unsetGone(x, y)
		}
	}
}

// change patches an object and returns it.
func (c *cli) change(ctx context.Context, r *resource, name string, patch any, manager string) (object, error) {
	kind := strategic
	if r.typ == nil {
		kind = merging
	}
	doc, err := c.call(ctx, http.MethodPatch, pathOf(r, c.ns, name)+c.written(manager), kind, patch)
	o, _ := doc.(object)
	return o, err
}

func (c *cli) replace(ctx context.Context) int {
	files := c.list("filename")
	if len(files) == 0 {
		return c.errorf("must specify --filename or --raw")
	}
	found, errs := c.manifests(ctx, files)
	var bad []error
	for _, m := range found {
		c.ns = cmp.Or(str(m.obj, "metadata", "namespace"), c.ns)
		name := str(m.obj, "metadata", "name")
		if c.on("force") {
			if err := c.erase(ctx, m.res, name); err == nil {
				c.p.Printf("%s %q deleted\n", groupKind(m.res), name)
			}
			o, err := c.make(ctx, m.res, m.obj, "kubectl-replace")
			if err != nil {
				bad = append(bad, err)
				continue
			}
			c.said(m.res, o, "replaced")
			continue
		}
		doc, err := c.call(ctx, http.MethodPut, pathOf(m.res, c.ns, name)+c.written("kubectl-replace"), "", m.obj)
		if err != nil {
			bad = append(bad, within(err, fmt.Sprintf("error when replacing %q", m.src)))
			continue
		}
		o, _ := doc.(object)
		c.said(m.res, o, "replaced")
	}
	return c.fail(append(bad, errs...)...)
}

// erase deletes an object. What takes a moment to end is gone once kubectl,
// which waits, has returned.
func (c *cli) erase(ctx context.Context, r *resource, name string) error {
	target := pathOf(r, c.ns, name)
	if grace := c.opt("grace-period"); grace != "" {
		target += "?gracePeriodSeconds=" + url.QueryEscape(grace)
	}
	if c.opt("wait") != "false" && !c.on("force") && r.name == "pods" {
		if _, err := c.fetch(ctx, r, name); err != nil {
			return err
		}
		c.pause(ctx, 900*time.Millisecond)
		target = pathOf(r, c.ns, name) + "?gracePeriodSeconds=0"
	}
	_, err := c.call(ctx, http.MethodDelete, target, "", nil)
	return err
}

func (c *cli) delete(ctx context.Context) int {
	ts, err := c.targets(c.args)
	if err != nil {
		return c.fail(err)
	}
	files := c.list("filename")
	var errs []error
	if len(files) > 0 {
		var found []manifest
		if found, errs = c.manifests(ctx, files); len(found) == 0 && len(errs) > 0 {
			return c.fail(errs...)
		}
		for _, m := range found {
			ts = append(ts, target{m.res, []string{str(m.obj, "metadata", "name")}})
			c.ns = str(m.obj, "metadata", "namespace")
		}
	}
	if len(ts) == 0 {
		return c.errorf("You must provide one or more resources by argument or filename.\nExample resource specifications include:\n" +
			"   '-f rsrc.yaml'\n   '--filename=rsrc.json'\n   '<resource> <name>'\n   '<resource>'")
	}
	if c.on("force") {
		c.p.Errorf("Warning: Immediate deletion does not wait for confirmation that the running resource has been terminated. " +
			"The resource may continue to run on the cluster indefinitely.")
	}
	done, own := 0, c.ns
	var bad []error
	for _, t := range ts {
		type item struct{ ns, name string }
		var list []item
		for _, n := range t.names {
			list = append(list, item{own, n})
		}
		if len(t.names) == 0 {
			if !c.on("all") && c.opt("selector") == "" {
				return c.errorf("resource(s) were provided, but no name was specified")
			}
			objects, err := c.fetchAll(ctx, t.res, c.where(), c.opt("selector"))
			if err != nil {
				return c.fail(err)
			}
			for _, o := range objects {
				list = append(list, item{str(o, "metadata", "namespace"), str(o, "metadata", "name")})
			}
		}
		for _, x := range list {
			c.ns = x.ns
			if !c.dry() {
				if err := c.erase(ctx, t.res, x.name); err != nil {
					if !c.on("ignore-not-found") || !isNotFound(err) {
						bad = append(bad, err)
					}
					continue
				}
			}
			done++
			if c.opt("output") == "name" {
				c.p.Printf("%s\n", nameOf(t.res, x.name))
				continue
			}
			how := "deleted"
			if c.on("force") {
				how = "force deleted"
			}
			if t.res.namespaced {
				how += " from " + x.ns + " namespace"
			}
			if c.dry() {
				how += " (dry run)"
			}
			c.p.Printf("%s %q %s\n", groupKind(t.res), x.name, how)
		}
	}
	if done == 0 && len(bad)+len(errs) == 0 && !c.on("ignore-not-found") {
		c.p.Errorf("No resources found")
	}
	return c.fail(append(bad, errs...)...)
}

// run is kubectl run.
func (c *cli) run(ctx context.Context) int {
	switch {
	case c.opts["image"] == nil:
		return c.errorf("required flag(s) \"image\" not set")
	case len(c.args) == 0:
		return c.misuse("NAME is required for run")
	case c.opt("image") == "":
		return c.errorf("--image is required")
	default:
	}
	name := c.args[0]
	argv := append(append([]string{}, c.args[1:]...), c.tail...)
	ct := object{"name": name, "image": c.opt("image"), "resources": object{}}
	field := "args"
	if c.on("command") {
		field = "command"
	}
	if len(argv) > 0 {
		ct[field] = texts2any(argv)
	}
	var vars []any
	for _, e := range c.opts["env"] {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			return c.errorf("invalid env: %s", e)
		}
		vars = append(vars, object{"name": k, "value": v})
	}
	if vars != nil {
		ct["env"] = vars
	}
	if p := c.opt("port"); p != "" {
		if _, err := strconv.Atoi(p); err != nil {
			return c.fail(err)
		}
		ct["ports"] = []any{object{"containerPort": json.Number(p)}}
	}
	if pull := c.opt("image-pull-policy"); pull != "" {
		ct["imagePullPolicy"] = pull
	}
	if c.on("privileged") {
		ct["securityContext"] = object{"privileged": true}
	}
	stdin, tty := c.on("stdin"), c.on("tty")
	attach := c.on("attach") || c.opts["attach"] == nil && (stdin || tty)
	if stdin {
		ct["stdin"], ct["stdinOnce"] = true, true
	}
	if tty {
		ct["tty"] = true
	}
	restart := cmp.Or(c.opt("restart"), "Always")
	if restart != "Always" && restart != "OnFailure" && restart != "Never" {
		return c.errorf("invalid restart policy: %s", restart)
	}
	if c.on("rm") && !attach {
		return c.errorf("--rm should only be used for attached containers")
	}
	labels := object{"run": name}
	if l := c.list("labels"); len(l) > 0 {
		labels = pairs(l)
	}
	pod := object{
		"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": name, "labels": labels},
		"spec": object{"containers": []any{ct}, "restartPolicy": restart, "dnsPolicy": "ClusterFirst"}, "status": object{},
	}
	if text := c.opt("overrides"); text != "" {
		docs, err := decodeYAML([]byte(text))
		over, _ := slices.Concat(docs, []any{nil})[0].(object)
		if err != nil || over == nil {
			return c.errorf("Invalid JSON Patch")
		}
		kind := c.a.rel.forKind("v1", "Pod")
		if c.opt("override-type") == "strategic" {
			pod = c.a.rel.schema.strategicPatch(pod, over, kind.typ)
		} else if merged, ok := mergePatch(pod, over).(object); ok {
			pod = merged
		}
	}
	if ns := c.opt("namespace"); ns != "" {
		ensure(pod, "metadata")["namespace"] = ns
	}
	res := c.a.rel.lookup("v1", "pods")
	got, err := c.make(ctx, res, pod, "kubectl-run")
	if err != nil {
		return c.fail(err)
	}
	if !attach || c.dry() {
		c.said(res, got, "created")
		return 0
	}
	status := c.follow(ctx, res, name, stdin, tty)
	if c.on("rm") {
		if err := c.erase(ctx, res, name); err != nil {
			return c.fail(err)
		}
		c.p.Printf("pod %q deleted from %s namespace\n", name, c.ns)
	}
	return status
}

// follow attaches to the pod called name once it runs.
func (c *cli) follow(ctx context.Context, res *resource, name string, stdin, tty bool) int {
	var pod object
	for range 60 {
		var err error
		if pod, err = c.fetch(ctx, res, name); err != nil {
			return c.fail(err)
		}
		if phase := str(pod, "status", "phase"); phase != "Pending" || ctx.Err() != nil {
			break
		}
		for _, cs := range items(pod, "status", "containerStatuses") {
			if why := str(cs, "state", "waiting", "reason"); why == "ErrImagePull" || why == "ImagePullBackOff" || why == "RunContainerError" {
				c.p.Errorf("pod %s/%s failed to start, %s: %s", c.ns, name, why, str(cs, "state", "waiting", "message"))
				return 1
			}
		}
		c.pause(ctx, 500*time.Millisecond)
	}
	ct := items(pod, "spec", "containers")[0]
	argv := command(ct)
	if argv == nil {
		argv = []string{"sh"}
	}
	if stdin && interactive(argv) {
		if tty {
			c.p.Errorf("All commands and output from this session will be recorded in container logs, including credentials and sensitive information " +
				"passed through the command prompt.\nIf you don't see a command prompt, try pressing enter.")
		}
		return c.execIn(ctx, pod, ct, argv, true, tty)
	}
	c.printLog(ctx, name, str(ct, "name"), "")
	for _, cs := range items(pod, "status", "containerStatuses") {
		if code := integer(cs, 0, "state", "terminated", "exitCode"); code != 0 {
			c.p.Errorf("pod %s/%s terminated (%s)", c.ns, name, str(cs, "state", "terminated", "reason"))
			return int(code)
		}
	}
	return 0
}

// execIn runs argv in a container of pod and returns its exit status.
func (c *cli) execIn(ctx context.Context, pod object, ct any, argv []string, stdin, tty bool) int {
	r, err := c.request(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return c.fail(err)
	}
	rq := c.a.request(r, nil, idle)
	tty = tty && c.p.Terminal() && interactive(argv)
	in := newPipe()
	if stdin && !tty && c.p.Stdin != nil && !c.p.Terminal() {
		_, _ = io.Copy(in, io.LimitReader(c.p.Stdin, maxStdin)) //nolint:errcheck // the command gets what there is
	}
	_ = in.Close() //nolint:errcheck // always nil
	end := &remote{in: in, close: func() {}, write: func(ch int, b []byte) error {
		to := c.p.Stdout
		if ch == chStderr {
			to = c.p.Stderr
		}
		_, err := to.Write(b)
		return err
	}}
	o := rq.remote(r, end, pod, ct, &execOptions{argv: argv, stdin: stdin, stdout: true, stderr: true, tty: tty}, "exec")
	switch {
	case o.failure != "":
		return c.errorf("Internal error occurred: Internal error occurred: error executing command in container: %s", o.failure)
	case o.code != 0:
		c.p.Errorf("command terminated with exit code %d", o.code)
	default:
	}
	return o.code
}

// podFor returns the pod an argument such as NAME, pod/NAME or deploy/NAME
// means.
func (c *cli) podFor(ctx context.Context, arg string) (object, error) {
	res := c.a.rel.lookup("v1", "pods")
	kind, name, ok := strings.Cut(arg, "/")
	if !ok {
		return c.fetch(ctx, res, arg)
	}
	r := c.resource(kind)
	if r == nil {
		return nil, unknownKind(kind)
	}
	o, err := c.fetch(ctx, r, name)
	if err != nil || r.name == "pods" {
		return o, err
	}
	sel := sub(o, "spec", "selector", "matchLabels")
	if r.name == "services" || r.name == "replicationcontrollers" {
		sel = sub(o, "spec", "selector")
	}
	if len(sel) == 0 {
		return nil, fmt.Errorf("cannot get pods from %s: selector is empty", r.kind)
	}
	pods, err := c.fetchAll(ctx, res, c.ns, labelText(sel))
	if err != nil {
		return nil, err
	}
	if len(pods) == 0 {
		return nil, errors.New("timed out waiting for the condition")
	}
	if len(pods) > 1 {
		c.p.Errorf("Found %d pods, using pod/%s", len(pods), str(pods[0], "metadata", "name"))
	}
	o, _ = pods[0].(object)
	return o, nil
}

// container returns the container of pod to use, saying so if it had to
// choose.
func (c *cli) container(pod object) (any, error) {
	name := c.opt("container")
	all, _ := containers(sub(pod, "spec"))
	if name == "" && len(all) > 1 {
		name = str(items(pod, "spec", "containers")[0], "name")
		var others []string
		for _, ct := range items(pod, "spec", "containers") {
			others = append(others, str(ct, "name"))
		}
		for _, ct := range items(pod, "spec", "initContainers") {
			others = append(others, str(ct, "name")+" (init)")
		}
		c.p.Errorf("Defaulted container %q out of: %s", name, strings.Join(others, ", "))
	}
	ct, st := pickContainer(pod, name)
	if st != nil {
		return nil, &apiError{object{"reason": st.reason, "message": st.message}}
	}
	return ct, nil
}

// exec is kubectl exec, and attach.
func (c *cli) exec(ctx context.Context) int {
	argv := c.tail
	attach := c.verb == "attach"
	switch {
	case len(c.args) == 0 && attach:
		return c.misuse("at least 1 argument is required for attach")
	case len(c.args) == 0:
		return c.misuse("pod, type/name or --filename must be specified")
	case len(c.args) > 1 && !attach:
		return c.misuse("exec [POD] [COMMAND] is not supported anymore. Use exec [POD] -- [COMMAND] instead")
	case len(argv) == 0 && !attach:
		return c.errorf("you must specify at least one command for the container")
	default:
	}
	pod, err := c.podFor(ctx, c.args[0])
	if err != nil {
		return c.fail(err)
	}
	if phase := str(pod, "status", "phase"); phase == "Succeeded" || phase == "Failed" {
		return c.errorf("cannot exec into a container in a completed pod; current phase is %s", phase)
	}
	ct, err := c.container(pod)
	if err != nil {
		return c.fail(err)
	}
	running := slices.ContainsFunc(items(pod, "status", "containerStatuses"), func(cs any) bool {
		return str(cs, "name") == str(ct, "name") && at(cs, "state", "running") != nil
	})
	if !running {
		return c.errorf("Internal error occurred: unable to upgrade connection: container not found (%q)", str(ct, "name"))
	}
	if c.on("tty") && !c.p.Terminal() {
		c.p.Errorf("Unable to use a TTY - input is not a terminal or the right kind of file")
	}
	if attach {
		if argv = command(ct); !interactive(argv) {
			return 0
		}
	}
	return c.execIn(ctx, pod, ct, argv, c.on("stdin"), c.on("tty"))
}

// printLog prints a container's log, each line after prefix.
func (c *cli) printLog(ctx context.Context, pod, container, prefix string) int {
	q := url.Values{"container": {container}}
	for opt, param := range map[string]string{"tail": "tailLines", "limit-bytes": "limitBytes", "since-time": "sinceTime"} {
		if v := c.opt(opt); v != "" && v != "-1" && v != "0" {
			q.Set(param, v)
		}
	}
	if d, err := time.ParseDuration(c.opt("since")); err == nil && d > 0 {
		q.Set("sinceSeconds", strconv.Itoa(int(d.Seconds())))
	}
	for _, name := range []string{"previous", "timestamps"} {
		if c.on(name) {
			q.Set(name, "true")
		}
	}
	doc, err := c.call(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(c.ns)+"/pods/"+url.PathEscape(pod)+"/log?"+q.Encode(), "*/*", nil)
	if err != nil {
		return c.fail(err)
	}
	text, ok := doc.(string)
	if !ok { // a line that happens to be JSON
		text = scalarText(doc) + "\n"
	}
	for line := range strings.Lines(text) {
		c.p.Printf("%s%s", prefix, line)
	}
	return 0
}

func (c *cli) logs(ctx context.Context) int {
	sel := c.opt("selector")
	if len(c.args) == 0 && sel == "" {
		return c.misuse("expected 'logs [-f] [-p] (POD | TYPE/NAME) [-c CONTAINER]'.\nPOD or TYPE/NAME is a required argument for the logs command")
	}
	var pods []any
	if sel != "" {
		found, err := c.fetchAll(ctx, c.a.rel.lookup("v1", "pods"), c.ns, sel)
		if err != nil {
			return c.fail(err)
		}
		if len(found) == 0 {
			c.p.Errorf("No resources found in %s namespace.", c.ns)
			return 0
		}
		pods = found
		if c.opt("tail") == "" {
			c.opts["tail"] = []string{"10"}
		}
	} else {
		pod, err := c.podFor(ctx, c.args[0])
		if isNotFound(err) && !strings.Contains(c.args[0], "/") {
			return c.errorf("error from server (NotFound): pods %q not found in namespace %q", c.args[0], c.ns)
		}
		if err != nil {
			return c.fail(err)
		}
		if len(c.args) > 1 && c.opt("container") == "" {
			c.opts["container"] = []string{c.args[1]}
		}
		pods = []any{pod}
	}
	status := 0
	for _, x := range pods {
		pod, _ := x.(object)
		name := str(pod, "metadata", "name")
		cts, _ := containers(sub(pod, "spec"))
		if !c.on("all-containers") {
			ct, err := c.container(pod)
			if err != nil {
				return c.fail(err)
			}
			cts = []any{ct}
		}
		for _, ct := range cts {
			prefix := ""
			if c.on("prefix") {
				prefix = "[pod/" + name + "/" + str(ct, "name") + "] "
			}
			status = cmp.Or(c.printLog(ctx, name, str(ct, "name"), prefix), status)
		}
	}
	if c.on("follow") && status == 0 && c.p.Terminal() && str(pods[0], "status", "phase") == "Running" {
		<-ctx.Done()
	}
	return status
}

// copy is kubectl cp.
func (c *cli) copy(ctx context.Context) int {
	if len(c.args) != 2 {
		return c.misuse("source and destination are required")
	}
	side := func(arg string) (pod, file string) {
		who, file, ok := strings.Cut(arg, ":")
		if !ok || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, ".") {
			return "", arg
		}
		if ns, name, ok := strings.Cut(who, "/"); ok {
			c.ns, who = ns, name
		}
		return who, file
	}
	fromPod, from := side(c.args[0])
	toPod, to := side(c.args[1])
	switch {
	case fromPod != "" && toPod != "":
		return c.errorf("src and dest cannot both be remote")
	case fromPod == "" && toPod == "":
		return c.errorf("one of src or dest must be a remote file specification")
	case from == "" || to == "":
		return c.errorf("filepath can not be empty")
	default:
	}
	here := c.p.Sh.FS
	if fromPod == "" {
		if _, err := here.Stat(c.p.Abs(from)); err != nil {
			return c.errorf("%s doesn't exist in local filesystem", from)
		}
	}
	pod, err := c.fetch(ctx, c.a.rel.lookup("v1", "pods"), fromPod+toPod)
	if err != nil {
		return c.fail(err)
	}
	ct, err := c.container(pod)
	if err != nil {
		return c.fail(err)
	}
	r, err := c.request(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return c.fail(err)
	}
	rq := c.a.request(r, nil, idle)
	var cfg *env.ContainerConfig
	if st := rq.with(false, func(v view) *status {
		cfg = v.config(pod, ct, command(ct))
		cfg.Exec = true
		return nil
	}); st != nil {
		return c.errorf("%s", st.message)
	}
	inside := c.enter(cfg, false)
	if inside == nil {
		return 137
	}
	there := inside.FS
	if fromPod != "" {
		src := path.Join("/", from)
		if _, err := there.Stat(src); err != nil {
			c.p.Errorf("tar: Removing leading `/' from member names\ntar: %s: Cannot stat: No such file or directory\n"+
				"tar: Exiting with failure status due to previous errors\ncommand terminated with exit code 2", from)
			return 1
		}
		if strings.HasPrefix(from, "/") {
			c.p.Errorf("tar: removing leading '/' from member names")
		}
		return c.copyTree(there, here, src, c.p.Abs(to))
	}
	dst := path.Join("/", to)
	if n, err := there.Stat(dst); err == nil && n.Mode.IsDir() {
		dst = path.Join(dst, path.Base(c.p.Abs(from)))
	}
	return c.copyTree(here, there, c.p.Abs(from), dst)
}

// copyTree copies a file or directory from one file system to another.
func (c *cli) copyTree(from, to *vfs.FS, src, dst string) int {
	n, err := from.Stat(src)
	if err != nil {
		return c.errorf("%s: no such file or directory", src)
	}
	if !n.Mode.IsDir() {
		data, err := from.ReadFile(src)
		if err != nil {
			return c.errorf("open %s: permission denied", src)
		}
		if err := to.WriteFile(dst, data, n.Mode.Perm(), false); err != nil {
			return c.errorf("open %s: %v", dst, err)
		}
		if err := to.Chmod(dst, n.Mode.Perm()); err != nil {
			return c.errorf("chmod %s: %v", dst, err)
		}
		return 0
	}
	if _, err := to.Stat(dst); err != nil {
		if err := to.Mkdir(dst, n.Mode.Perm()); err != nil {
			return c.errorf("mkdir %s: %v", dst, err)
		}
	}
	kids, err := from.ReadDir(src)
	if err != nil {
		return c.errorf("open %s: permission denied", src)
	}
	for _, k := range kids {
		if status := c.copyTree(from, to, path.Join(src, k), path.Join(dst, k)); status != 0 {
			return status
		}
	}
	return 0
}

// forward is kubectl port-forward, whose ports nothing connects to.
func (c *cli) forward(ctx context.Context, to object) int {
	if len(c.args) < 2 {
		return c.misuse("TYPE/NAME and list of ports are required for port-forward")
	}
	host := cmp.Or(c.opt("address"), "localhost")
	for _, spec := range c.args[1:] {
		local, remote, ok := strings.Cut(spec, ":")
		if !ok {
			remote = local
		}
		n, err := strconv.ParseUint(remote, 10, 16)
		if err != nil || n == 0 {
			return c.errorf("error parsing remote port: %q", remote)
		}
		for _, p := range items(to, "spec", "ports") { // a service's leads to its pods'
			if fmt.Sprint(at(p, "port")) != remote {
				continue
			}
			pod, err := c.podFor(ctx, "svc/"+str(to, "metadata", "name"))
			if err != nil {
				return c.fail(err)
			}
			remote = fmt.Sprint(at(p, "targetPort"))
			for _, ct := range items(pod, "spec", "containers") {
				for _, x := range items(ct, "ports") {
					if str(x, "name") == remote {
						remote = fmt.Sprint(at(x, "containerPort"))
					}
				}
			}
		}
		if local == "" {
			local = strconv.Itoa(40000 + int(n)%9000)
		}
		if host == "localhost" {
			c.p.Printf("Forwarding from 127.0.0.1:%s -> %s\nForwarding from [::1]:%[1]s -> %[2]s\n", local, remote)
		} else {
			c.p.Printf("Forwarding from %s:%s -> %s\n", host, local, remote)
		}
	}
	if c.p.Terminal() {
		<-ctx.Done()
	}
	return 0
}

func texts2any(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

// pairs reads KEY=VALUE arguments.
func pairs(list []string) object {
	out := object{}
	for _, kv := range list {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (c *cli) scale(ctx context.Context) int {
	n, err := strconv.Atoi(c.opt("replicas"))
	if c.opt("replicas") == "" || err != nil || n < 0 {
		return c.errorf("required flag(s) \"replicas\" not set")
	}
	r, o, err := c.one(ctx, c.args)
	if err != nil {
		if refused, ok := errors.AsType[*apiError](err); ok {
			return c.errorf("no objects passed to scale %s", str(refused.doc, "message"))
		}
		return c.fail(err)
	}
	name := str(o, "metadata", "name")
	if _, err := c.change(ctx, r, name, object{"spec": object{"replicas": number(int64(n))}}, "kubectl"); err != nil {
		return c.fail(err)
	}
	c.said(r, o, "scaled")
	return 0
}

// label is kubectl label, and annotate.
func (c *cli) label(ctx context.Context) int {
	field, did := "labels", "labeled"
	if c.verb == "annotate" {
		field, did = "annotations", "annotated"
	}
	var names []string
	set := object{}
	for _, a := range c.args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case ok && len(names) > 0:
			set[k] = v
		case strings.HasSuffix(a, "-") && len(names) > 0:
			set[strings.TrimSuffix(a, "-")] = nil
		default:
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		return c.errorf("one or more resources must be specified as <resource> <name> or <resource>/<name>")
	}
	if len(set) == 0 {
		return c.errorf("at least one %s update is required", strings.TrimSuffix(field, "s"))
	}
	ts, err := c.targets(names)
	if err != nil {
		return c.fail(err)
	}
	var errs []error
	for _, t := range ts {
		list := t.names
		if len(list) == 0 && (c.on("all") || c.opt("selector") != "") {
			found, err := c.fetchAll(ctx, t.res, c.where(), c.opt("selector"))
			if err != nil {
				return c.fail(err)
			}
			for _, o := range found {
				list = append(list, str(o, "metadata", "name"))
			}
		}
		if len(list) == 0 {
			return c.errorf("resource(s) were provided, but no name was specified")
		}
		for _, n := range list {
			o, err := c.fetch(ctx, t.res, n)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			done, changes := "not "+did, object{}
			for _, k := range slices.Sorted(maps.Keys(set)) {
				have, ok := sub(o, "metadata", field)[k]
				switch {
				case set[k] == nil && !ok:
					c.p.Errorf("%s %q not found.", strings.TrimSuffix(field, "s"), k)
				case set[k] == nil:
					changes[k] = nil
					done = "un" + did
				case ok && have != set[k] && !c.on("overwrite"):
					return c.errorf("'%s' already has a value (%v), and --overwrite is false", k, have)
				case have != set[k]:
					changes[k] = set[k]
					done = did
				default:
				}
			}
			if len(changes) > 0 && !c.dry() {
				if o, err = c.change(ctx, t.res, n, object{"metadata": object{field: changes}}, "kubectl-"+c.verb); err != nil {
					errs = append(errs, err)
					continue
				}
			}
			if field == "annotations" && done != "not annotated" {
				done = did
			}
			c.said(t.res, o, done)
		}
	}
	return c.fail(errs...)
}

func (c *cli) patch(ctx context.Context) int {
	text := c.opt("patch")
	if file := c.opt("patch-file"); file != "" {
		raw, err := c.p.Sh.FS.ReadFile(c.p.Abs(file))
		if err != nil {
			return c.errorf("unable to read patch file: open %s: no such file or directory", file)
		}
		text = string(raw)
	}
	if text == "" {
		return c.errorf("must specify --patch or --patch-file containing the contents of the patch")
	}
	r, old, err := c.one(ctx, c.args)
	if err != nil {
		return c.fail(err)
	}
	docs, err := decodeYAML([]byte(text))
	if err != nil || len(docs) == 0 {
		return c.errorf("unable to parse %q: %v", text, err)
	}
	kind, ok := map[string]string{"": strategic, "strategic": strategic, "merge": merging, "json": "application/json-patch+json"}[c.opt("type")]
	if !ok {
		return c.errorf("--type must be one of [json merge strategic], not %q", c.opt("type"))
	}
	if kind == strategic && r.typ == nil {
		kind = merging
	}
	name := str(old, "metadata", "name")
	doc, err := c.call(ctx, http.MethodPatch, pathOf(r, c.ns, name)+c.written("kubectl-patch"), kind, docs[0])
	if err != nil {
		return c.fail(err)
	}
	o, _ := doc.(object)
	done := "patched"
	if str(o, "metadata", "resourceVersion") == str(old, "metadata", "resourceVersion") {
		done += " (no change)"
	}
	c.said(r, o, done)
	return 0
}

func (c *cli) expose(ctx context.Context) int {
	r, o, err := c.one(ctx, c.args)
	if err != nil {
		return c.fail(err)
	}
	sel := sub(o, "spec", "selector", "matchLabels")
	switch r.name {
	case "pods":
		sel = sub(o, "metadata", "labels")
	case "services", "replicationcontrollers":
		sel = sub(o, "spec", "selector")
	case "deployments", "replicasets":
	default:
		return c.errorf("cannot expose a %s", groupKind(r))
	}
	if s := c.list("selector"); len(s) > 0 {
		sel = pairs(s)
	}
	if len(sel) == 0 {
		return c.errorf("couldn't retrieve selectors via --selector flag or introspection: the %s has no labels and cannot be exposed", r.singular)
	}
	ports := c.list("port")
	if len(ports) == 0 {
		cts := items(o, "spec", "template", "spec", "containers")
		if r.name == "pods" {
			cts = items(o, "spec", "containers")
		}
		for _, ct := range cts {
			for _, p := range items(ct, "ports") {
				ports = append(ports, fmt.Sprint(at(p, "containerPort")))
			}
		}
	}
	if len(ports) == 0 {
		return c.errorf("couldn't find port via --port flag or introspection\nSee 'kubectl expose -h' for help and examples")
	}
	var list []any
	for i, p := range ports {
		port := object{"protocol": strings.ToUpper(cmp.Or(c.opt("protocol"), "TCP")), "port": json.Number(p), "targetPort": json.Number(p)}
		if t := c.opt("target-port"); t != "" {
			port["targetPort"] = t
			if _, err := strconv.Atoi(t); err == nil {
				port["targetPort"] = json.Number(t)
			}
		}
		if len(ports) > 1 {
			port["name"] = "port-" + strconv.Itoa(i+1)
		}
		list = append(list, port)
	}
	spec := object{"ports": list, "selector": sel}
	if t := c.opt("type"); t != "" {
		spec["type"] = t
	}
	svc := object{
		"apiVersion": "v1", "kind": "Service", "spec": spec, "status": object{"loadBalancer": object{}},
		"metadata": object{"name": cmp.Or(c.opt("name"), str(o, "metadata", "name")), "labels": sub(o, "metadata", "labels")},
	}
	res := c.a.rel.lookup("v1", "services")
	got, err := c.make(ctx, res, svc, "kubectl-expose")
	if err != nil {
		return c.fail(err)
	}
	c.said(res, got, "exposed")
	return 0
}

// generator returns what makes the object that kubectl create KIND does.
func (c *cli) generator(ctx context.Context, kind string) func(name string) (string, object, error) {
	sec := func(typ string, data func() (object, error)) func(string) (string, object, error) {
		return func(string) (string, object, error) {
			d, err := data()
			o := object{"data": d}
			if typ != "" {
				o["type"] = typ
			}
			return "v1/secrets", o, err
		}
	}
	switch kind {
	case "namespace":
		return func(string) (string, object, error) {
			return "v1/namespaces", object{"spec": object{}, "status": object{}}, nil
		}
	case "serviceaccount":
		return func(string) (string, object, error) { return "v1/serviceaccounts", object{}, nil }
	case "configmap":
		return func(string) (string, object, error) {
			d, err := c.literals(false)
			return "v1/configmaps", object{"data": d}, err
		}
	case "secret generic":
		return sec(c.opt("type"), func() (object, error) { return c.literals(true) })
	case "secret tls":
		return sec("kubernetes.io/tls", func() (object, error) {
			d := object{}
			for field, opt := range map[string]string{"tls.crt": "cert", "tls.key": "key"} {
				raw, err := c.p.Sh.FS.ReadFile(c.p.Abs(c.opt(opt)))
				if err != nil {
					return nil, fmt.Errorf("open %s: no such file or directory", c.opt(opt))
				}
				d[field] = base64.StdEncoding.EncodeToString(raw)
			}
			return d, nil
		})
	case "secret docker-registry":
		return sec("kubernetes.io/dockerconfigjson", func() (object, error) {
			who, pass := c.opt("docker-username"), c.opt("docker-password")
			raw, err := json.Marshal(object{"auths": object{cmp.Or(c.opt("docker-server"), "https://index.docker.io/v1/"): object{
				"username": who, "password": pass, "email": c.opt("docker-email"),
				"auth": base64.StdEncoding.EncodeToString([]byte(who + ":" + pass)),
			}}})
			return object{".dockerconfigjson": base64.StdEncoding.EncodeToString(raw)}, err
		})
	case "deployment":
		return func(name string) (string, object, error) {
			var cts []any
			for _, im := range c.list("image") {
				ct := c.pod(imageName(im), im)
				cts = append(cts, ct)
			}
			n, _ := strconv.Atoi(cmp.Or(c.opt("replicas"), "1")) //nolint:errcheck // zero will do
			labels := object{"app": name}
			return "apps/v1/deployments", object{
				"metadata": object{"labels": labels},
				"spec": object{
					"replicas": number(int64(n)), "selector": object{"matchLabels": labels}, "strategy": object{},
					"template": object{"metadata": object{"labels": labels}, "spec": object{"containers": cts}},
				}, "status": object{},
			}, nil
		}
	case "job":
		return func(name string) (string, object, error) {
			if from := c.opt("from"); from != "" {
				r, o, err := c.one(ctx, []string{from})
				if err != nil {
					return "", nil, err
				}
				if r.name != "cronjobs" {
					return "", nil, errors.New("from must be an existing cronjob")
				}
				return "batch/v1/jobs", object{"spec": clone(sub(o, "spec", "jobTemplate", "spec")), "metadata": object{
					"annotations": object{"cronjob.kubernetes.io/instantiate": "manual"},
				}}, nil
			}
			return "batch/v1/jobs", object{"spec": object{"template": object{"spec": object{
				"containers": []any{c.pod(name, c.opt("image"))}, "restartPolicy": "Never",
			}}}, "status": object{}}, nil
		}
	case "cronjob":
		return func(name string) (string, object, error) {
			if c.opt("schedule") == "" {
				return "", nil, errors.New(`required flag(s) "schedule" not set`)
			}
			return "batch/v1/cronjobs", object{"spec": object{"schedule": c.opt("schedule"), "jobTemplate": object{
				"metadata": object{"name": name},
				"spec": object{"template": object{"spec": object{
					"containers": []any{c.pod(name, c.opt("image"))}, "restartPolicy": cmp.Or(c.opt("restart"), "OnFailure"),
				}}},
			}}, "status": object{}}, nil
		}
	case "role", "clusterrole":
		return func(string) (string, object, error) {
			verbs := c.list("verb")
			if len(verbs) == 0 {
				return "", nil, errors.New("at least one verb must be specified")
			}
			var rules []any
			for _, name := range c.list("resource") {
				name, _, _ = strings.Cut(name, "/")
				group := ""
				if r := c.resource(name); r != nil {
					name, group = r.name, r.group
				} else if name != "*" {
					return "", nil, fmt.Errorf("the server doesn't have a resource type %q", name)
				}
				rule := object{"apiGroups": []any{group}, "resources": []any{name}, "verbs": texts2any(verbs)}
				if only := c.list("resource-name"); len(only) > 0 {
					rule["resourceNames"] = texts2any(only)
				}
				rules = append(rules, rule)
			}
			if u := c.list("non-resource-url"); len(u) > 0 {
				rules = append(rules, object{"nonResourceURLs": texts2any(u), "verbs": texts2any(verbs)})
			}
			if rules == nil {
				return "", nil, errors.New("one of resource or nonResourceURL must be specified")
			}
			return "rbac.authorization.k8s.io/v1/" + kind + "s", object{"rules": rules}, nil
		}
	case "rolebinding", "clusterrolebinding":
		return func(string) (string, object, error) {
			ref := object{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": c.opt("clusterrole")}
			if role := c.opt("role"); role != "" {
				ref["kind"], ref["name"] = "Role", role
			}
			if ref["name"] == "" {
				return "", nil, errors.New("exactly one of clusterrole or role must be specified")
			}
			subjects := []any{}
			for _, x := range []struct{ opt, kind string }{{"user", "User"}, {"group", "Group"}} {
				for _, who := range c.list(x.opt) {
					subjects = append(subjects, object{"apiGroup": "rbac.authorization.k8s.io", "kind": x.kind, "name": who})
				}
			}
			for _, sa := range c.list("serviceaccount") {
				ns, name, ok := strings.Cut(sa, ":")
				if !ok {
					return "", nil, errors.New("serviceaccount must be <namespace>:<name>")
				}
				subjects = append(subjects, object{"kind": "ServiceAccount", "name": name, "namespace": ns})
			}
			return "rbac.authorization.k8s.io/v1/" + kind + "s", object{"roleRef": ref, "subjects": subjects}, nil
		}
	default:
		return nil
	}
}

// pod returns the container an image runs as, with the command given after
// "--".
func (c *cli) pod(name, image string) object {
	ct := object{"name": name, "image": image, "resources": object{}}
	if argv := append(append([]string{}, c.args[min(1, len(c.args)):]...), c.tail...); len(argv) > 0 {
		ct["command"] = texts2any(argv)
	}
	if p := c.opt("port"); p != "" && p != "-1" {
		ct["ports"] = []any{object{"containerPort": json.Number(p)}}
	}
	return ct
}

// imageName is the name a deployment's container takes from its image.
func imageName(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	base, _, _ := strings.Cut(path.Base(ref), ":")
	return strings.ReplaceAll(base, "_", "-")
}

// generate is kubectl create KIND NAME.
func (c *cli) generate(ctx context.Context, kind string) int {
	if (kind == "deployment" || kind == "job" && c.opt("from") == "" || kind == "cronjob") && c.opt("image") == "" {
		if kind == "job" {
			return c.errorf("either --image or --from must be specified")
		}
		return c.errorf(`required flag(s) "image" not set`)
	}
	if len(c.args) == 0 || len(c.args) > 1 && kind != "job" && kind != "cronjob" && kind != "deployment" {
		return c.misuse("exactly one NAME is required, got %d", len(c.args))
	}
	name := c.args[0]
	where, o, err := c.generator(ctx, kind)(name)
	if err != nil {
		return c.fail(err)
	}
	i := strings.LastIndexByte(where, '/')
	r := c.a.rel.lookup(where[:i], where[i+1:])
	o["apiVersion"], o["kind"] = r.apiVersion(), r.kind
	meta := ensure(o, "metadata")
	meta["name"] = name
	if r.namespaced && c.opt("namespace") != "" {
		meta["namespace"] = c.ns
	}
	got, err := c.make(ctx, r, o, "kubectl-create")
	if err != nil {
		if refused, ok := errors.AsType[*apiError](err); ok {
			return c.errorf("failed to create %s: %s", strings.Fields(kind)[0], str(refused.doc, "message"))
		}
		return c.fail(err)
	}
	c.said(r, got, "created")
	return 0
}

// literals returns the data given to kubectl create configmap or secret.
func (c *cli) literals(encode bool) (object, error) {
	d := object{}
	add := func(k string, v []byte) {
		if d[k] = string(v); encode {
			d[k] = base64.StdEncoding.EncodeToString(v)
		}
	}
	for _, kv := range c.opts["from-literal"] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("invalid literal source %s, expected key=value", kv)
		}
		add(k, []byte(strings.Trim(v, `"'`)))
	}
	fsys := c.p.Sh.FS
	for _, arg := range c.opts["from-file"] {
		key, file, ok := strings.Cut(arg, "=")
		if !ok {
			key, file = path.Base(arg), arg
		}
		n, err := fsys.Stat(c.p.Abs(file))
		if err != nil {
			return nil, fmt.Errorf("error reading %s: no such file or directory", file)
		}
		files := map[string]string{key: file}
		if n.Mode.IsDir() {
			files = map[string]string{}
			kids, _ := fsys.ReadDir(c.p.Abs(file)) //nolint:errcheck // an unreadable directory holds nothing
			for _, k := range kids {
				files[k] = path.Join(file, k)
			}
		}
		for k, f := range files {
			raw, err := fsys.ReadFileLimit(c.p.Abs(f), maxManifest)
			if err != nil {
				return nil, fmt.Errorf("open %s: permission denied", f)
			}
			add(k, raw)
		}
	}
	for _, file := range c.opts["from-env-file"] {
		raw, err := fsys.ReadFile(c.p.Abs(file))
		if err != nil {
			return nil, fmt.Errorf("error reading %s: no such file or directory", file)
		}
		for line := range strings.Lines(string(raw)) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
				add(k, []byte(v))
			}
		}
	}
	return d, nil
}

// token is kubectl create token.
func (c *cli) token(ctx context.Context) int {
	if len(c.args) != 1 {
		return c.misuse("exactly one NAME is required, got %d", len(c.args))
	}
	spec := object{}
	if d, err := time.ParseDuration(c.opt("duration")); err == nil {
		spec["expirationSeconds"] = number(int64(d.Seconds()))
	}
	if aud := c.list("audience"); len(aud) > 0 {
		spec["audiences"] = texts2any(aud)
	}
	doc, err := c.call(ctx, http.MethodPost, pathOf(c.a.rel.lookup("v1", "serviceaccounts"), c.ns, c.args[0])+"/token", "",
		object{"kind": "TokenRequest", "apiVersion": "authentication.k8s.io/v1", "spec": spec})
	if refused, ok := errors.AsType[*apiError](err); ok {
		return c.errorf("failed to create token: %s", str(refused.doc, "message"))
	}
	if err != nil {
		return c.fail(err)
	}
	c.p.Printf("%s\n", str(doc, "status", "token"))
	return 0
}

// debug makes a pod on a node with its file system at /host.
func (c *cli) debug(ctx context.Context) int {
	kind, node, ok := strings.Cut(slices.Concat(c.args, []string{""})[0], "/")
	r := c.resource(kind)
	if !ok || r == nil || r.name != "nodes" {
		return c.p.Delegate(ctx)
	}
	if c.opt("image") == "" {
		return c.errorf("--image is required when creating a debugging container")
	}
	if _, err := c.fetch(ctx, r, node); err != nil {
		return c.fail(err)
	}
	profile := c.opt("profile")
	if profile == "" || profile == "legacy" {
		c.p.Errorf("--profile=legacy is deprecated and will be removed in the future. It is recommended to explicitly specify a profile, for example \"--profile=general\".")
	}
	name := "node-debugger-" + node + "-" + view{draw: randomBytes}.newSuffix()
	c.p.Errorf("Creating debugging pod %s with container debugger on node %s.", name, node)
	ct := object{
		"name": "debugger", "image": c.opt("image"), "stdin": c.on("stdin"), "tty": c.on("tty"),
		"volumeMounts": []any{object{"mountPath": "/host", "name": "host-root"}},
	}
	argv := append(append([]string{}, c.args[1:]...), c.tail...)
	if len(argv) > 0 {
		ct["command"] = texts2any(argv)
	}
	if profile == "sysadmin" {
		ct["securityContext"] = object{"privileged": true}
	}
	pod := object{"apiVersion": "v1", "kind": "Pod", "metadata": object{
		"name":   name,
		"labels": object{"app.kubernetes.io/managed-by": "kubectl-debug"},
	}, "spec": object{
		"containers": []any{ct}, "hostIPC": true, "hostNetwork": true, "hostPID": true, "nodeName": node, "restartPolicy": "Never",
		"tolerations": []any{object{"operator": "Exists"}},
		"volumes":     []any{object{"name": "host-root", "hostPath": object{"path": "/"}}},
	}}
	pods := c.a.rel.lookup("v1", "pods")
	if _, err := c.make(ctx, pods, pod, "kubectl-debug"); err != nil {
		return c.fail(err)
	}
	if c.on("stdin") || c.on("attach") {
		return c.follow(ctx, pods, name, c.on("stdin"), c.on("tty"))
	}
	return 0
}
