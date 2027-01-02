package kubeapi

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// client is what one remote address has changed in the cluster. Objects are
// replaced, never modified, once stored, so they can be read without a lock.
type client struct {
	seen    time.Time
	objects map[key]object       // nil for one of the cluster's own that was deleted
	runs    map[string]*podRun   // by pod UID
	results map[string]*result   // by what ran; see view.launch
	pulled  map[string]time.Time // when images are fetched, by full reference
	ends    map[string]time.Time // when pods being deleted are gone, by UID
	rv      int64
	pods    int // created so far, for addresses
}

// view is a client's cluster at a moment. a.mu must be held while it is used.
type view struct {
	now time.Time
	a   *App
	cl  *client
	// draw returns n random bytes, or for the cluster's own objects the
	// same ones each time.
	draw func(n int) []byte
	// commands the changes made through this view start, for the request to
	// run once the lock is released; shared by copies of the view.
	launches *[]launch
}

// launch is a container's command to run.
type launch struct {
	res   *result
	cfg   *env.ContainerConfig
	cmd   string
	where string // namespace/pod/container, for the log
	stuck bool   // it never starts, its image being out of reach
}

// result is the outcome of a command, filled in when it ends.
type result struct {
	at time.Time
	webapp.Result
	refused string // why runc could not start the command, if it could not
	done    bool
}

func newClient() *client {
	return &client{
		objects: map[key]object{}, runs: map[string]*podRun{}, results: map[string]*result{}, pulled: map[string]time.Time{},
		ends: map[string]time.Time{},
	}
}

// clientKey returns the client a request comes from: its address without
// the port.
func clientKey(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// view returns the cluster as the client at addr sees it now. Nothing is
// kept for a client that only looks. a.mu must be held.
func (a *App) view(addr string, now time.Time, change bool) (view, error) {
	if a.base == nil {
		if err := a.build(); err != nil {
			a.base = nil
			return view{}, err
		}
	}
	cl := a.clients[addr]
	if cl == nil {
		cl = newClient()
		if change {
			a.makeRoom()
			a.clients[addr] = cl
		}
	}
	cl.seen = now
	v := view{now: now, a: a, cl: cl, launches: new([]launch), draw: randomBytes}
	if len(cl.objects) > 0 {
		v.settle()
	}
	return v, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// makeRoom drops clients unseen for clientTTL, then the least recently seen
// ones while too many clients or objects are kept. a.mu must be held.
func (a *App) makeRoom() {
	total := 0
	now := time.Now()
	for addr, cl := range a.clients {
		if now.Sub(cl.seen) > clientTTL {
			delete(a.clients, addr)
			continue
		}
		total += len(cl.objects)
	}
	for len(a.clients) >= maxClients || total >= maxTotal {
		oldest := ""
		for addr, cl := range a.clients {
			if oldest == "" || cl.seen.Before(a.clients[oldest].seen) {
				oldest = addr
			}
		}
		if oldest == "" {
			return
		}
		total -= len(a.clients[oldest].objects)
		delete(a.clients, oldest)
	}
}

// build makes the objects every client starts with: k3s's own and the
// persona's workloads. a.mu must be held.
func (a *App) build() error {
	base, err := a.load()
	if err != nil {
		return err
	}
	a.base = base
	if a.Workloads == "" && a.EKS == nil {
		return nil
	}
	n := 0
	v := view{
		now: a.Installed.Add(26 * time.Minute), a: a, cl: newClient(), launches: new([]launch),
		draw: func(size int) []byte {
			n++
			sum := sha256.Sum256([]byte("workload|" + strconv.Itoa(n) + "|" + a.Hostname))
			return sum[:size]
		},
	}
	if a.EKS != nil {
		v.now = a.Installed.Add(11 * time.Minute)
		if err := v.deploy([]byte(a.personalize(string(a.rel.read("addons.json")))), "eks"); err != nil {
			return err
		}
		v.syncDeployments()
		v.syncServices()
		v.now = a.Installed.Add(26 * time.Minute)
	}
	if err := v.deploy([]byte(a.own.Replace(a.Workloads)), "kubectl-client-side-apply"); err != nil {
		return err
	}
	if a.EKS != nil {
		v.syncDeployments()
		v.syncServices()
		v.now = a.Started.Add(38 * time.Second) // the node, and so its pods, are newer
	} else {
		v.now = a.Installed.Add(27 * time.Minute)
	}
	v.settle() // the controllers make the pods, which then take a while to start
	v.now = v.now.Add(5 * time.Minute)
	v.settle()
	for k, o := range v.cl.objects {
		switch {
		case o == nil:
			delete(a.base, k)
		case k.store == "events": // they last an hour
		default:
			if k.store == "pods" {
				o = clone(o)
				a.fillPod(o)
			}
			a.base[k] = o
		}
	}
	if a.EKS != nil {
		v.cl = newClient()
		a.listImages(v.list("pods", ""))
	}
	return nil
}

// deploy creates the objects of manifests as manager does.
func (v view) deploy(manifests []byte, manager string) error {
	a := v.a
	docs, err := decodeYAML(manifests)
	if err != nil {
		return fmt.Errorf("workloads: %w", err)
	}
	if len(docs) == 1 {
		if list, ok := docs[0].([]any); ok {
			docs = list
		}
	}
	for _, doc := range docs {
		o, _ := doc.(object) //nolint:errcheck // a nil object has no kind
		r := a.rel.forKind(str(o, "apiVersion"), str(o, "kind"))
		if r == nil {
			return fmt.Errorf("workloads: no resource for %s %s", str(o, "apiVersion"), str(o, "kind"))
		}
		ns := str(o, "metadata", "namespace")
		if ns == "" && r.namespaced {
			ns = "default"
		}
		d := decoder{s: a.rel.schema}
		if o, err = d.object(o, r.typ, "", ""); err != nil {
			return fmt.Errorf("workloads: %w", err)
		}
		if len(d.unknown) > 0 {
			return fmt.Errorf("workloads: unknown fields %q", d.unknown)
		}
		if _, st := v.create(r, ns, o, manager); st != nil {
			return fmt.Errorf("workloads: %s", st.message)
		}
		v.now = v.now.Add(2 * time.Second)
	}
	return nil
}

// clock returns the resource version the cluster's own heartbeats, two
// leases every ten seconds, have brought it to.
func (v view) clock() int64 {
	return 1180 + int64(v.now.Sub(v.a.Installed)/(5*time.Second))
}

// version returns the cluster's current resource version.
func (v view) version() int64 { return max(v.cl.rv, v.clock()) }

// get returns the object at k, or nil.
func (v view) get(k key) object {
	o, ok := v.cl.objects[k]
	if !ok {
		if o = v.a.base[k]; o == nil {
			return nil
		}
		return v.beat(k, o)
	}
	return o
}

// list returns the objects kept under store, in the order etcd has them.
// An empty ns is every namespace.
func (v view) list(store, ns string) []object {
	var keys []key
	for _, m := range []map[key]object{v.a.base, v.cl.objects} {
		for k := range m {
			if k.store == store && (ns == "" || k.ns == ns) {
				keys = append(keys, k)
			}
		}
	}
	slices.SortFunc(keys, func(x, y key) int { return cmp.Or(cmp.Compare(x.ns, y.ns), cmp.Compare(x.name, y.name)) })
	var out []object
	for _, k := range slices.Compact(keys) {
		if o := v.get(k); o != nil {
			out = append(out, o)
		}
	}
	return out
}

// put stores o, which the caller must not modify afterwards, as the newest
// version at k.
func (v view) put(k key, o object) {
	v.cl.rv = v.version() + 1
	sub(o, "metadata")["resourceVersion"] = strconv.FormatInt(v.cl.rv, 10)
	v.cl.objects[k] = o
}

// remove deletes the object at k.
func (v view) remove(k key) {
	v.cl.rv = v.version() + 1
	if o := v.cl.objects[k]; k.store == "pods" {
		delete(v.cl.runs, str(o, "metadata", "uid"))
		delete(v.cl.ends, str(o, "metadata", "uid"))
	}
	if _, own := v.a.base[k]; own {
		v.cl.objects[k] = nil
		return
	}
	delete(v.cl.objects, k)
}

// setStatus stores o at k with its status changed to st, if that is a change.
func (v view) setStatus(k key, o, st object) object {
	if reflect.DeepEqual(sub(o, "status"), st) {
		return o
	}
	next := maps.Clone(o)
	next["metadata"], next["status"] = maps.Clone(sub(o, "metadata")), st
	v.ownStatus(k, next)
	v.put(k, next)
	return next
}

// ownStatus records in o that the cluster's controllers set its status.
func (v view) ownStatus(k key, o object) {
	group, name, found := strings.Cut(k.store, "/")
	gv := group + "/v1"
	if !found {
		gv, name = "v1", group
	}
	r := v.a.rel.lookup(gv, name)
	st := maps.Clone(sub(o, "status"))
	if r == nil || len(st) == 0 || k.store == "pods" && st["hostIP"] == nil {
		return
	}
	latest := ""
	var walk func(x any)
	walk = func(x any) {
		switch x := x.(type) {
		case object:
			for _, x := range x {
				walk(x)
			}
		case []any:
			for _, x := range x {
				walk(x)
			}
		case string:
			if len(x) == len("2006-01-02T15:04:05Z") && x[10] == 'T' && strings.HasSuffix(x, "Z") {
				latest = max(latest, x)
			}
		default:
		}
	}
	walk(st)
	only := object{"metadata": object{}, "status": st}
	switch k.store {
	case "pods": // the API server and the scheduler set some before the kubelet
		delete(st, "qosClass")
		if str(st, "phase") == "Pending" {
			delete(st, "phase")
		}
		var conds []any
		for _, c := range items(st, "conditions") {
			if c := merged(sub(c), object{"lastProbeTime": nil}); str(c, "type") == "PodScheduled" {
				c = object{"type": "PodScheduled", "observedGeneration": c["observedGeneration"]}
				if c["observedGeneration"] == nil {
					delete(c, "observedGeneration")
				}
				conds = append(conds, c)
			} else {
				conds = append(conds, c)
			}
		}
		st["conditions"] = conds
	case "apps/deployments":
		if rev := at(o, "metadata", "annotations", "deployment.kubernetes.io/revision"); rev != nil {
			sub(only, "metadata")["annotations"] = object{"deployment.kubernetes.io/revision": rev}
		}
	case "apps/daemonsets": // whose counts start as zero
		maps.DeleteFunc(st, func(_ string, n any) bool { return n == number(0) })
	default:
	}
	manager := v.a.manager(managerName)
	if k.store == "pods" {
		manager = v.a.manager(kubeletName)
	}
	v.manage(only, gv, r.typ, manager, "Update", "status")
	entry := sub(items(only, "metadata", "managedFields")[0])
	if latest != "" {
		entry["time"] = latest
	}
	if conds := sub(entry, "fieldsV1", "f:status", "f:conditions"); k.store == "pods" && conds != nil {
		delete(conds, ".")
		for name, c := range conds {
			if strings.Contains(name, "PodScheduled") {
				delete(sub(c), ".")
				delete(sub(c), "f:type")
			}
		}
	}
	meta := sub(o, "metadata")
	entries := slices.DeleteFunc(slices.Clone(items(meta, "managedFields")), func(e any) bool {
		return str(e, "manager") == manager && str(e, "subresource") == "status"
	})
	meta["managedFields"] = append(entries, entry)
}

// beat returns o as the kubelet or API server last renewed it.
func (v view) beat(k key, o object) object {
	var every time.Duration
	switch k.store {
	case "nodes":
		every = 5 * time.Minute
	case "coordination.k8s.io/leases":
		every = 10 * time.Second
	default:
		return o
	}
	offset := time.Duration(v.a.hash("beat|" + k.store + k.ns + k.name)[0]%10) * time.Second
	since := v.now.Sub(v.a.Installed) - offset
	if since < every {
		return o
	}
	at := v.a.Installed.Add(offset + since.Truncate(every))
	o = clone(o)
	sub(o, "metadata")["resourceVersion"] = strconv.FormatInt(view{now: at, a: v.a}.clock(), 10)
	if k.store == "nodes" {
		for _, c := range items(o, "status", "conditions") {
			sub(c)["lastHeartbeatTime"] = stamp(at)
		}
		return o
	}
	micros, _ := strconv.ParseInt(v.a.hash("micros|" + k.ns + k.name + stamp(at))[:5], 16, 64) //nolint:errcheck // hex digits
	sub(o, "spec")["renewTime"] = at.UTC().Add(time.Duration(micros%1e6) * time.Microsecond).Format("2006-01-02T15:04:05.000000Z07:00")
	return o
}

// newUID returns a version 4 UUID.
func (v view) newUID() string {
	b := v.draw(16)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// newSuffix returns the five random characters that end generated names.
func (v view) newSuffix() string {
	b := v.draw(5)
	for i := range b {
		b[i] = nameChars[int(b[i])%len(nameChars)]
	}
	return string(b)
}

// hasImage reports whether the node already has the image ref.
func (v view) hasImage(ref string) bool {
	full := fullRef(ref)
	if at, ok := v.cl.pulled[full]; ok {
		return !at.After(v.now)
	}
	for _, im := range items(v.get(key{"nodes", "", v.a.Hostname}), "status", "images") {
		for _, name := range items(im, "names") {
			if name == full {
				return true
			}
		}
	}
	return false
}

func hashText(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// keyOf returns where o, an object of r, is kept.
func keyOf(r *resource, o object) key {
	return key{r.store(), str(o, "metadata", "namespace"), str(o, "metadata", "name")}
}

// owner returns the reference to o's controller, or nil.
func owner(o object) object {
	for _, ref := range items(o, "metadata", "ownerReferences") {
		if truth(ref, "controller") {
			return sub(ref)
		}
	}
	return nil
}

// ownedBy returns those of the objects that the object with uid controls.
func ownedBy(objects []object, uid string) []object {
	var out []object
	for _, o := range objects {
		if str(owner(o), "uid") == uid {
			out = append(out, o)
		}
	}
	return out
}

// ownerRefs returns the reference an object of o's holds to it.
func ownerRefs(apiVersion, kind string, o object) []any {
	return []any{object{
		"apiVersion": apiVersion, "kind": kind, "name": str(o, "metadata", "name"), "uid": str(o, "metadata", "uid"),
		"controller": true, "blockOwnerDeletion": true,
	}}
}

// matches reports whether labels satisfy selector, a LabelSelector.
func matches(selector, labels object) bool {
	for k, want := range sub(selector, "matchLabels") {
		if labels[k] != want {
			return false
		}
	}
	for _, e := range items(selector, "matchExpressions") {
		have, ok := labels[str(e, "key")]
		in := slices.Contains(items(e, "values"), have)
		switch str(e, "operator") {
		case "In":
			ok = ok && in
		case "NotIn":
			ok = !ok || !in
		case "DoesNotExist":
			ok = !ok
		default:
		}
		if !ok {
			return false
		}
	}
	return true
}

// event records an event about o and returns where.
func (v view) event(apiVersion, kind string, o object, field, level, reason, message, source string, at time.Time) key {
	meta := sub(o, "metadata")
	ns := cmp.Or(str(meta, "namespace"), "default")
	base := fmt.Sprintf("%s.%x", str(meta, "name"), at.UnixNano()/16*16+int64(len(v.cl.objects)%16))
	ref := object{
		"kind": kind, "namespace": str(meta, "namespace"), "name": str(meta, "name"), "uid": str(meta, "uid"),
		"apiVersion": apiVersion, "resourceVersion": str(meta, "resourceVersion"),
	}
	if field != "" {
		ref["fieldPath"] = field
	}
	ev := object{
		"metadata": object{
			"name": base, "namespace": ns, "uid": v.newUID(), "creationTimestamp": stamp(at),
		},
		"involvedObject": ref, "reason": reason, "message": message, "type": level,
		"firstTimestamp": stamp(at), "lastTimestamp": stamp(at), "count": number(1),
		"source": object{"component": source}, "reportingComponent": source,
	}
	switch source {
	case "default-scheduler":
		delete(ev, "firstTimestamp")
		delete(ev, "lastTimestamp")
		delete(ev, "count")
		ev["source"] = object{}
		ev["eventTime"] = at.UTC().Format("2006-01-02T15:04:05.000000Z07:00")
		ev["action"], ev["reportingInstance"] = "Binding", v.a.scheduler()
		fields := object{}
		for _, f := range []string{"action", "eventTime", "note", "reason", "regarding", "reportingController", "reportingInstance", "type"} {
			fields["f:"+f] = object{}
		}
		sub(ev, "metadata")["managedFields"] = []any{object{ // it uses the newer API
			"manager": v.a.manager(schedulerName), "operation": "Update", "apiVersion": "events.k8s.io/v1", "time": stamp(at), "fieldsType": "FieldsV1",
			"fieldsV1": fields,
		}}
	case kubeletName:
		ev["source"] = object{"component": source, "host": v.a.Hostname}
		ev["reportingInstance"] = v.a.Hostname
		fallthrough
	default:
		manager := managerName
		if source == kubeletName {
			manager = source
		}
		v.manage(ev, "v1", v.a.rel.lookup("v1", "events").typ, v.a.manager(manager), "Update", "")
	}
	k := key{"events", ns, base}
	v.put(k, ev)
	return k
}

// recount changes how often the event at k has happened by last.
func (v view) recount(k key, count int64, last time.Time) {
	ev := v.get(k)
	if ev == nil || integer(ev, 1, "count") == count {
		return
	}
	next := maps.Clone(ev)
	next["metadata"] = maps.Clone(sub(ev, "metadata"))
	next["count"], next["lastTimestamp"] = number(count), stamp(last)
	v.put(k, next)
}
