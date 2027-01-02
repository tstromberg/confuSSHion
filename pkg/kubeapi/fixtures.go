package kubeapi

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" //nolint:gosec // dynamiclistener labels certificates with their SHA-1
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// archive holds what a stock k3s server of this release answered: its
// discovery and OpenAPI documents, the objects a new cluster starts with,
// and the columns of its tables. hacks/kubeschema/pack.py makes it.
//
//go:embed k3s.zip
var archive []byte

// captured is when the archive's cluster was installed.
var captured = time.Date(2027, 1, 1, 23, 54, 27, 0, time.UTC)

// column is a column of a server-side table.
type column struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Format      string `json:"format"`
	Description string `json:"description"`
	Priority    int    `json:"priority"`
}

// resource is an API resource as discovery describes it.
type resource struct {
	typ        *typ
	group      string
	version    string
	name       string // plural
	singular   string
	kind       string
	short      []string
	categories []string
	verbs      []string
	columns    []column
	namespaced bool
}

func (r *resource) apiVersion() string {
	if r.group == "" {
		return r.version
	}
	return r.group + "/" + r.version
}

// store names what the resource's objects are kept under. Events are the
// same objects in both their groups, as autoscalers are in both versions.
func (r *resource) store() string {
	if r.name == "events" {
		return "events"
	}
	return path.Join(r.group, r.name)
}

func (r *resource) qualified() string {
	if r.group == "" {
		return r.name
	}
	return r.name + "." + r.group
}

// release is the parsed archive, shared by every persona.
type release struct {
	files *zip.Reader
	// over, if set, has files that replace those of files, and gone names
	// those that are not there at all.
	over      *zip.Reader
	gone      map[string]bool
	schema    *schema
	resources []*resource // in discovery order
	byPath    map[string]*resource
}

var (
	loadK3s = sync.OnceValues(func() (*release, error) { return loadRelease(nil) })
	loadEKS = sync.OnceValues(func() (*release, error) { return loadRelease(eksArchive) })
)

// loadRelease parses archive with the files of over laid over it.
func loadRelease(over []byte) (*release, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	rel := &release{files: zr, byPath: map[string]*resource{}, gone: map[string]bool{}}
	if over != nil {
		if rel.over, err = zip.NewReader(bytes.NewReader(over), int64(len(over))); err != nil {
			return nil, err
		}
		for _, name := range strings.Fields(string(rel.read("gone.txt"))) {
			rel.gone[name] = true
		}
	}
	if rel.schema, err = parseSchema(rel.read("schema.txt")); err != nil {
		return nil, err
	}
	columns := map[string][]column{}
	if err := rel.json("columns.json", &columns); err != nil {
		return nil, err
	}
	var groups struct {
		Groups []struct {
			Versions []struct{ GroupVersion string }
		}
	}
	if err := rel.json("disc/apis.json", &groups); err != nil {
		return nil, err
	}
	docs := []string{"disc/api__v1.json"}
	for _, g := range groups.Groups {
		for _, v := range g.Versions {
			docs = append(docs, "disc/apis__"+strings.ReplaceAll(v.GroupVersion, "/", "_")+".json")
		}
	}
	for _, doc := range docs {
		var list struct {
			GroupVersion string
			Resources    []struct {
				Name, SingularName, Kind      string
				ShortNames, Categories, Verbs []string
				Namespaced                    bool
			}
		}
		if err := rel.json(doc, &list); err != nil {
			return nil, err
		}
		group, ver, ok := strings.Cut(list.GroupVersion, "/")
		if !ok {
			group, ver = "", group
		}
		for _, r := range list.Resources {
			res := &resource{
				group: group, version: ver, name: r.Name, singular: r.SingularName, kind: r.Kind, short: r.ShortNames,
				categories: r.Categories, verbs: r.Verbs, namespaced: r.Namespaced,
				typ: rel.schema.kinds[group+"/"+ver+"/"+r.Kind],
			}
			res.columns = columns[strings.ReplaceAll(res.apiVersion(), "/", "_")+"__"+r.Name]
			rel.resources = append(rel.resources, res)
			rel.byPath[res.apiVersion()+"/"+r.Name] = res
		}
	}
	return rel, nil
}

// read returns an archived file, or nil if there is none of that name.
func (rel *release) read(name string) []byte {
	if rel.over != nil {
		if b, err := fs.ReadFile(rel.over, name); err == nil {
			return b
		}
		if rel.gone[name] {
			return nil
		}
	}
	b, err := fs.ReadFile(rel.files, name)
	if err != nil {
		return nil
	}
	return b
}

func (rel *release) json(name string, v any) error {
	if err := json.Unmarshal(rel.read(name), v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// lookup returns the resource at group version gv, or nil.
func (rel *release) lookup(gv, name string) *resource { return rel.byPath[gv+"/"+name] }

// forKind returns the resource whose objects are of a kind, or nil.
func (rel *release) forKind(gv, kind string) *resource {
	for _, r := range rel.resources {
		if r.kind == kind && r.apiVersion() == gv && !strings.Contains(r.name, "/") {
			return r
		}
	}
	return nil
}

var (
	quantity     = regexp.MustCompile(`^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$`)
	uuidText     = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	timeText     = regexp.MustCompile(`2027-01-0[12]T\d\d:\d\d:\d\d(\.\d+)?Z`)
	containerRef = regexp.MustCompile(`containerd://[0-9a-f]{64}`)
	// Names the captured cluster drew at random.
	drawn = regexp.MustCompile(`kube-api-access-[a-z0-9]{5}|(768dc8cf9b|5db9d5cbbb|c8774f4f4)-[a-z0-9]{5}`)
)

// hash returns a hex digest stable for this host and label.
func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte("kube|" + label + "|" + a.Hostname))
	return hex.EncodeToString(h[:])
}

// uid returns a version 4 UUID stable for this host and label.
func (a *App) uid(label string) string {
	h := a.hash("uid|" + label)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

// nameChars are the letters Kubernetes draws random names from.
const nameChars = "bcdfghjklmnpqrstvwxz2456789"

// suffix returns five name characters stable for this host and label.
func (a *App) suffix(label string) string {
	h := sha256.Sum256([]byte("suffix|" + label + "|" + a.Hostname))
	var b [5]byte
	for i := range b {
		b[i] = nameChars[int(h[i])%len(nameChars)]
	}
	return string(b[:])
}

// personalize rewrites archived text as this persona's.
func (a *App) personalize(text string) string {
	text = strings.NewReplacer("{{node}}", a.Hostname, "{{ip}}", a.IP, "{{ip-}}", strings.ReplaceAll(a.IP, ".", "-"),
		"{{arch}}", a.Arch).Replace(text)
	if a.dist != &stock {
		text = a.own.Replace(text)
	}
	text = uuidText.ReplaceAllStringFunc(text, a.uid)
	text = containerRef.ReplaceAllStringFunc(text, func(s string) string { return "containerd://" + a.hash(s) })
	text = drawn.ReplaceAllStringFunc(text, func(s string) string { return s[:len(s)-5] + a.suffix(s) })
	return timeText.ReplaceAllStringFunc(text, func(s string) string {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return s
		}
		t = a.Installed.Add(t.Sub(captured))
		if strings.Contains(s, ".") {
			return t.UTC().Format("2006-01-02T15:04:05.000000Z07:00")
		}
		return stamp(t)
	})
}

// key identifies a stored object.
type key struct{ store, ns, name string }

// load returns the objects the cluster starts with.
func (a *App) load() (map[key]object, error) {
	base := map[key]object{}
	for _, r := range a.rel.resources {
		raw := a.rel.read("list/" + strings.ReplaceAll(r.apiVersion(), "/", "_") + "__" + r.name + ".json")
		if raw == nil || strings.Contains(r.name, "/") {
			continue
		}
		v, err := decodeJSON([]byte(a.personalize(string(raw))))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.qualified(), err)
		}
		for _, item := range items(v, "items") {
			o, ok := item.(object)
			if !ok {
				return nil, fmt.Errorf("%s: item is not an object", r.qualified())
			}
			// Built-in types' list items leave these out, and the API fills them in.
			delete(o, "kind")
			delete(o, "apiVersion")
			a.claim(r, o)
			base[key{r.store(), str(o, "metadata", "namespace"), str(o, "metadata", "name")}] = o
		}
	}
	for k, o := range base {
		switch k.store {
		case "nodes":
			if a.EKS != nil {
				a.fillEKSNode(o)
				break
			}
			a.fillNode(o)
		case "storage.k8s.io/csinodes":
			if a.EKS != nil {
				shift(o, a.Started.Sub(a.Installed))
			}
		case "pods":
			a.fillPod(o)
		case "configmaps":
			a.fillConfigMap(o)
		case "secrets":
			a.fillSecret(o)
		case "coordination.k8s.io/leases":
			if a.EKS != nil {
				if k.ns == "kube-node-lease" {
					shift(o, a.Started.Sub(a.Installed))
				}
				break
			}
			if k.ns != "kube-system" {
				break
			}
			sum := sha256.Sum256([]byte(a.Hostname))
			name := "apiserver-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16]))
			sub(o, "metadata")["name"] = name
			sub(o, "spec")["holderIdentity"] = name + "_" + a.uid("apiserver")
			delete(base, k)
			base[key{k.store, k.ns, name}] = o
		default:
		}
	}
	return base, nil
}

// claim records which of o's fields belong to the manager that the archive
// names without saying so.
func (a *App) claim(r *resource, o object) {
	meta := sub(o, "metadata")
	for i, e := range items(meta, "managedFields") {
		if at(e, "fieldsV1") != nil {
			continue
		}
		rest := slices.Delete(slices.Clone(items(meta, "managedFields")), i, i+1)
		delete(meta, "managedFields")
		v := view{now: when(o, "creationTimestamp"), a: a}
		v.manage(o, r.apiVersion(), r.typ, str(e, "manager"), "Update", "")
		meta["managedFields"] = append(rest, items(meta, "managedFields")...)
		return
	}
}

// fillNode gives the node the persona's hardware and system.
func (a *App) fillNode(o object) {
	mem := strconv.FormatInt(a.MemTotal>>10, 10) + "Ki"
	disk := a.DiskKB
	amounts := func(storage string) object {
		m := object{
			"cpu": strconv.Itoa(a.NCPU), "ephemeral-storage": storage, "memory": mem, "pods": "110",
			"hugepages-1Gi": "0", "hugepages-2Mi": "0",
		}
		switch a.Arch {
		case "arm64":
			m["hugepages-32Mi"], m["hugepages-64Ki"] = "0", "0"
		case "loong64": // whose pages are 16 KiB
			delete(m, "hugepages-1Gi")
			delete(m, "hugepages-2Mi")
			m["hugepages-32Mi"] = "0"
		default:
		}
		return m
	}
	st := sub(o, "status")
	st["capacity"] = amounts(strconv.FormatInt(disk, 10) + "Ki")
	st["allocatable"] = amounts(strconv.FormatInt(disk*1024/100*95, 10)) // the kubelet keeps 5% of k3s's disk free
	info := sub(st, "nodeInfo")
	h := a.hash("machine-id")
	info["machineID"], info["systemUUID"], info["bootID"] = h[:32], a.uid("system"), a.uid("boot"+stamp(a.Started))
	if a.MachineID != "" {
		info["machineID"] = a.MachineID
	}
	info["kernelVersion"], info["osImage"] = a.Kernel, a.OS
	st["images"] = nil
	for _, ref := range a.dist.images()[:4] {
		im := a.resolve(ref)
		st["images"] = append(items(st, "images"), object{
			"names": []any{im.repo + "@" + im.digest, im.repo + ":" + im.tag}, "sizeBytes": number(im.size),
		})
	}
	m := a.hash("vtep")
	sub(o, "metadata", "annotations")["flannel.alpha.coreos.com/backend-data"] = fmt.Sprintf(`{"VNI":1,"VtepMAC":"%s:%s:%s:%s:%s:%s"}`, "a6", m[2:4],
		m[4:6], m[6:8], m[8:10], m[10:12])
	for _, im := range a.images {
		st["images"] = append(items(st, "images"), object{
			"names": []any{im.repo + "@" + im.digest, im.repo + ":" + im.tag}, "sizeBytes": number(im.size),
		})
	}
	slices.SortStableFunc(items(st, "images"), func(x, y any) int {
		return int(integer(y, 0, "sizeBytes") - integer(x, 0, "sizeBytes"))
	})
	for _, c := range items(st, "conditions") {
		if str(c, "type") == "Ready" && a.rebooted() {
			sub(c)["lastTransitionTime"] = stamp(a.Started.Add(9 * time.Second))
		}
	}
}

// rebooted reports whether the host has restarted since k3s was installed.
// EKS replaces nodes instead.
func (a *App) rebooted() bool { return a.EKS == nil && a.Started.Sub(a.Installed) > time.Hour }

// fillPod gives a pod's containers the node's images, and dates them from
// the host's last boot, which restarted them.
func (a *App) fillPod(o object) {
	st := sub(o, "status")
	for _, c := range items(st, "containerStatuses") {
		im := a.resolve(str(c, "image"))
		sub(c)["imageID"] = im.repo + "@" + im.digest
	}
	if !a.rebooted() {
		return
	}
	up := a.Started.Add(time.Duration(14+int(a.suffix(str(o, "metadata", "name"))[0])%9) * time.Second)
	for _, c := range items(st, "containerStatuses") {
		cs := sub(c)
		old := str(cs, "containerID")
		began := str(cs, "state", "running", "startedAt")
		cs["lastState"] = object{"terminated": object{
			"exitCode": number(255), "reason": "Unknown", "startedAt": began, "finishedAt": stamp(a.Started.Add(8 * time.Second)),
			"containerID": "containerd://" + a.hash("before "+old),
		}}
		cs["restartCount"] = number(1)
		cs["state"] = object{"running": object{"startedAt": stamp(up)}}
	}
	for _, c := range items(st, "conditions") {
		switch str(c, "type") {
		case "Ready", "ContainersReady", "PodReadyToStartContainers":
			sub(c)["lastTransitionTime"] = stamp(up.Add(time.Second))
		default:
		}
	}
}

func (a *App) fillConfigMap(o object) {
	data := sub(o, "data")
	switch str(o, "metadata", "name") {
	case "kube-root-ca.crt":
		data["ca.crt"] = a.keys.serverCA.pem()
	case "extension-apiserver-authentication":
		data["client-ca-file"] = a.keys.clientCA.pem()
		data["requestheader-client-ca-file"] = a.keys.headerCA.pem()
	default:
	}
}

func (a *App) fillSecret(o object) {
	data := sub(o, "data")
	switch name := str(o, "metadata", "name"); {
	case name == "k3s-serving":
		leaf := a.keys.apiserver
		data["tls.crt"] = base64.StdEncoding.EncodeToString([]byte(leaf.pem() + a.keys.serverCA.pem()))
		data["tls.key"] = base64.StdEncoding.EncodeToString([]byte(leaf.keyPEM()))
		sum := sha1.Sum(leaf.cert.Raw) //nolint:gosec // as above
		sub(o, "metadata", "annotations")["listener.cattle.io/fingerprint"] = "SHA1=" + strings.ToUpper(hex.EncodeToString(sum[:]))
	case strings.HasSuffix(name, ".node-password.k3s"):
		sum := sha512.Sum512([]byte(a.hash("node password")))
		data["hash"] = base64.StdEncoding.EncodeToString([]byte("$1:" + a.hash("node password salt")[:16] + ":15:8:1:" +
			base64.RawStdEncoding.EncodeToString(sum[:])))
	default:
	}
}

func encodePEM(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}
