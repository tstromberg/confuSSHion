package kubeapi

import (
	"crypto/sha1" //nolint:gosec // for names, not secrets
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// eksArchive is how an Amazon EKS cluster differs from archive. Its API
// server is built from the same source, so the rest is the same.
// hacks/kubeschema/eks.py makes it.
//
//go:embed eks.zip
var eksArchive []byte

// EKS describes the Amazon EKS cluster of a persona that is a pod rather than
// a node. Only the node the pod is on exists.
type EKS struct {
	Pod, Namespace, PodIP string // the pod whose files the persona has
	Region, Zone, ZoneID  string
	Name                  string // the cluster's
	Group                 string // the node group's name
	Type                  string // the node's instance type
}

// Addresses in an EKS cluster's service range, and of its API server.
const (
	eksServiceIP = "172.20.0.1"
	eksAudience  = "https://kubernetes.default.svc"
)

var eksServers = [2]string{"10.0.1.87", "10.0.2.214"}

// eksBuild is what the cluster runs. Nodes lag the API server's version, as
// they do until their group is updated too. Amazon publishes the version of
// the server's builds but not their commits or dates.
var eksBuild = build{
	version: "v1.34.9-eks-bca9cf6", commit: "9d3c61e07fa82b54e6c1d09837ab5f2e4c70d816", date: "2026-07-14T19:03:26Z", golang: "go1.25.11",
	containerd: "1.7.27", pause: "localhost/kubernetes/pause:latest",
}

// eksNode is the kubelet of the node's image, AMI release 1.33.4-20250904.
var eksNode = build{
	version: "v1.33.4-eks-e386d34", commit: "f386dd24c4700d988ea9d7996e585832d2d204f2", date: "2025-08-20T04:37:28Z", golang: "go1.24.5",
}

// eksPods is how many pods the addresses of an xlarge instance allow for, and
// what nodeadm reserves of its memory.
const (
	eksPods     = 58
	eksReserved = (100 + 255 + 11*eksPods) << 10 // KiB, with what is kept free
)

// manager names who did a thing for the record of fields: k3s is every
// component in one.
func (a *App) manager(component string) string {
	if a.EKS == nil {
		return "k3s"
	}
	return component
}

// Components of Kubernetes, as they name themselves.
const (
	kubeletName   = "kubelet"
	schedulerName = "kube-scheduler"
	managerName   = "kube-controller-manager"
)

// named reports whether host is the API server as the cluster's pods know it.
func (a *App) named(host string) bool {
	if a.EKS != nil {
		return slices.Contains(a.Names(), host)
	}
	return host == ServiceIP
}

// Names are the names and addresses that lead a pod to the API server.
func (a *App) Names() []string {
	return append([]string{
		eksServiceIP, "kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local", a.endpoint(),
		strings.ToLower(a.endpoint()),
	}, eksServers[:]...)
}

// Endpoints returns the listeners of the API server and the kubelet as pods
// of an EKS cluster reach them.
func (a *App) Endpoints() (api, node webapp.Site) {
	return webapp.Site{App: a, Port: 443, TLS: true}, webapp.Site{App: kubelet{a}, Port: KubeletPort, TLS: true}
}

// issuer is who the cluster's tokens say they are from.
func (a *App) issuer() string {
	if a.EKS == nil {
		return issuer
	}
	return "https://oidc.eks." + a.EKS.Region + ".amazonaws.com/id/" + a.clusterID()
}

// audiences are those the API server accepts tokens for.
func (a *App) audiences() []string {
	if a.EKS == nil {
		return []string{issuer, "k3s"}
	}
	return []string{eksAudience}
}

// clusterID is what the names of an EKS cluster's endpoints start with.
func (a *App) clusterID() string { return strings.ToUpper(a.hash("cluster")[:32]) }

// endpoint is the name of an EKS cluster's API server on the internet.
func (a *App) endpoint() string { return a.clusterID() + ".gr7." + a.EKS.Region + ".eks.amazonaws.com" }

// maxPods is the kubelet's limit.
func (a *App) maxPods() int {
	if a.EKS == nil {
		return podsLimit
	}
	return eksPods
}

// instance is the node's instance, as AWS names it.
func (a *App) instance() string { return "i-0" + a.hash("instance")[:16] }

// eksNames replaces the names eks.zip leaves open.
func (a *App) eksNames() []string {
	c := a.EKS
	digits := func(label string) string {
		n, err := strconv.ParseUint(a.hash(label)[:12], 16, 64)
		if err != nil {
			n = 0 // hex digits
		}
		return fmt.Sprintf("%012d", 200_000_000_000+n%700_000_000_000)
	}
	pairs := []string{
		"{{region}}", c.Region, "{{zone}}", c.Zone, "{{zone-id}}", c.ZoneID, "{{name}}", c.Name, "{{group}}", c.Group, "{{type}}", c.Type,
		"{{cluster}}", a.clusterID(), "{{cluster-}}", strings.ToLower(a.clusterID()), "{{instance}}", a.instance(), "{{account}}", digits("account"),
		"{{vpc}}", "vpc-0" + a.hash("vpc")[:16], "{{ami}}", "ami-0" + a.hash("ami")[:16], "{{template}}", "lt-0" + a.hash("template")[:16],
		"{{cloud}}", a.hash("cloud provider")[:32], "{{role}}", c.Name + "-nodegroup-NodeInstanceRole-" + strings.ToUpper(a.hash("role")[:12]),
		"{{containerd}}", a.dist.containerd, "{{kubelet}}", eksNode.version,
		"{{ca64}}", base64.StdEncoding.EncodeToString([]byte(a.keys.serverCA.pem())),
		stock.version, a.dist.version, stock.commit, a.dist.commit, stock.date, a.dist.date, stock.golang, a.dist.golang,
	}
	for i, ip := range eksServers {
		id := "{{api" + strconv.Itoa(i+1)
		sum := sha256.Sum256([]byte(a.hash("server " + ip)))
		pairs = append(pairs, id+"}}", ip, id+"-name}}", serverName(a.hash("host "+ip)),
			id+"-lease}}", "apiserver-"+strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])))
	}
	return pairs
}

// serverName names one of the control plane's machines, which are in a
// network of Amazon's own.
func serverName(h string) string {
	b := sha256.Sum256([]byte(h))
	return fmt.Sprintf("ip-172-16-%d-%d.ec2.internal", b[0], b[1])
}

// eksKeyring fills in k as the control plane of an EKS cluster makes its
// keys: RSA ones, all from one authority but the front proxy's.
func (a *App) eksKeyring(k *keyring) error {
	began := a.Installed.Add(-5 * time.Minute).UTC().Truncate(time.Second)
	certify := func(label string, tmpl *x509.Certificate, ca *identity) (*identity, error) {
		key, err := k.rsaKey(label)
		if err != nil {
			return nil, fmt.Errorf("%s key: %w", label, err)
		}
		id, err := k.certify(label, tmpl, ca, key)
		if err != nil {
			return nil, fmt.Errorf("%s certificate: %w", label, err)
		}
		return id, nil
	}
	authority := func(name string) (*identity, error) {
		return certify(name, &x509.Certificate{
			SerialNumber: new(big.Int), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: began, NotAfter: began.AddDate(0, 0, 3650), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		}, nil)
	}
	var err error
	if k.serverCA, err = authority("kubernetes"); err != nil {
		return err
	}
	if k.headerCA, err = authority("front-proxy-ca"); err != nil {
		return err
	}
	k.clientCA = k.serverCA
	names := []string{
		strings.ToLower(a.endpoint()), "kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local",
		serverName(a.hash("host " + eksServers[0])),
	}
	server := &x509.Certificate{
		Subject: pkix.Name{CommonName: "kube-apiserver"}, NotBefore: began, NotAfter: began.AddDate(1, 0, 0), DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, ip := range append([]string{eksServiceIP}, eksServers[:]...) {
		server.IPAddresses = append(server.IPAddresses, net.ParseIP(ip).To4())
	}
	if k.apiserver, err = certify("apiserver", server, k.serverCA); err != nil {
		return err
	}
	// The node asked for its own, which the cluster's signer gives 45 days.
	since := a.Started.Add(20 * time.Second).UTC().Truncate(time.Second)
	k.kubelet, err = k.issue("kubelet", &x509.Certificate{
		Subject: pkix.Name{CommonName: "system:node:" + a.Hostname, Organization: []string{"system:nodes"}}, DNSNames: []string{a.Hostname},
		IPAddresses: []net.IP{net.ParseIP(a.IP).To4()}, NotBefore: since, NotAfter: since.AddDate(0, 0, 45),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, k.serverCA)
	return err
}

// scheduler is the instance that events say assigned a pod.
func (a *App) scheduler() string {
	if a.EKS == nil {
		return "default-scheduler-" + a.Hostname
	}
	return "default-scheduler-" + serverName(a.hash("host "+eksServers[0]))
}

// fillEKSNode gives the node what its kubelet and the add-ons have found.
func (a *App) fillEKSNode(o object) {
	st := sub(o, "status")
	mem := a.MemTotal >> 10
	// What nodeadm reserves: 6% of the first core, 1% of the second, half a
	// percent of the next two and a quarter of the rest, a gibibyte of disk
	// and the tenth of it that the kubelet keeps free.
	cpu, disk := int64(a.NCPU)*1000, a.DiskKB<<10
	reserved := 60 + 10*int64(min(a.NCPU-1, 1)) + 5*int64(min(max(a.NCPU-2, 0), 2)) + 5*int64(max(a.NCPU-4, 0))/2
	free := int64(float64(disk) * float64(float32(0.1)))
	amounts := func(cpu, storage string, mem int64) object {
		return object{
			"cpu": cpu, "ephemeral-storage": storage, "hugepages-1Gi": "0", "hugepages-2Mi": "0",
			"memory": strconv.FormatInt(mem, 10) + "Ki", "pods": strconv.Itoa(eksPods),
		}
	}
	st["capacity"] = amounts(strconv.Itoa(a.NCPU), strconv.FormatInt(a.DiskKB, 10)+"Ki", mem)
	st["allocatable"] = amounts(strconv.FormatInt(cpu-reserved, 10)+"m", strconv.FormatInt(disk-free-1<<30, 10), mem-eksReserved)
	info := sub(st, "nodeInfo")
	id := a.machineID()
	info["machineID"], info["systemUUID"], info["bootID"] = id, id[:8]+"-"+id[8:12]+"-"+id[12:16]+"-"+id[16:20]+"-"+id[20:], a.uid("boot")
	info["kernelVersion"], info["osImage"] = a.Kernel, a.OS
	shift(o, a.Started.Sub(a.Installed))
}

// machineID is the node's, which Amazon Linux takes from the instance's.
func (a *App) machineID() string {
	id := a.hash("machine-id")[:32]
	if a.EKS != nil {
		return "ec2" + id[3:]
	}
	return id
}

// asOlder takes out of a pod's status what the node's kubelet and containerd,
// older than the rest, do not report.
func asOlder(st object) {
	delete(st, "observedGeneration")
	for _, list := range []string{"conditions", "containerStatuses", "initContainerStatuses"} {
		for _, x := range items(st, list) {
			if o, ok := x.(object); ok {
				delete(o, "observedGeneration")
				delete(o, "user")
			}
		}
	}
}

// shift moves every time in x, an object made for the cluster's start, by d:
// nodes come and go while a cluster stays.
func shift(x any, d time.Duration) {
	move := func(x any) any {
		if s, ok := x.(string); ok {
			for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000000Z07:00"} {
				if t, err := time.Parse(layout, s); err == nil && len(s) == len(t.UTC().Format(layout)) {
					return t.Add(d).UTC().Format(layout)
				}
			}
			return s
		}
		shift(x, d)
		return x
	}
	switch x := x.(type) {
	case object:
		for k, y := range x {
			x[k] = move(y)
		}
	case []any:
		for i, y := range x {
			x[i] = move(y)
		}
	default:
	}
}

// listImages gives the node the images of its pods.
func (a *App) listImages(pods []object) {
	pause := a.resolve(a.dist.pause)
	held := []any{object{"names": []any{pause.repo + ":" + pause.tag}, "sizeBytes": number(pause.size)}} // it came with the node
	seen := map[string]bool{}
	for _, p := range pods {
		all, _ := containers(sub(p, "spec"))
		for _, ct := range all {
			if ref := str(ct, "image"); !seen[ref] {
				seen[ref] = true
				im := a.resolve(ref)
				held = append(held, object{"names": []any{im.repo + "@" + im.digest, im.repo + ":" + im.tag}, "sizeBytes": number(im.size)})
			}
		}
	}
	slices.SortStableFunc(held, func(x, y any) int { return int(integer(y, 0, "sizeBytes") - integer(x, 0, "sizeBytes")) })
	sub(a.base[key{"nodes", "", a.Hostname}], "status")["images"] = held
}

// eniNames returns the node's ends of the links to its pods, as Amazon's
// network plugin names them.
func eniNames(pods []object) []string {
	var out []string
	for _, p := range pods {
		if !truth(p, "spec", "hostNetwork") && str(p, "status", "phase") == "Running" {
			sum := sha1.Sum([]byte(str(p, "metadata", "namespace") + "." + str(p, "metadata", "name"))) //nolint:gosec // it is the plugin's choice
			out = append(out, "eni"+hex.EncodeToString(sum[:])[:11])
		}
	}
	return out
}

// scaled returns n made larger or smaller, by half at most, as name decides.
func scaled(name string, n float64) float64 {
	sum := sha256.Sum256([]byte(name))
	return math.Round(n * (0.5 + float64(sum[0])/256))
}

// perPod repeats the lines of a kubelet's metrics that tell of a pod, or one
// of its containers, for each that runs.
func (rq *request) perPod(metrics string) string {
	type target struct {
		fill   *strings.Replacer
		name   string
		probes object
	}
	a := rq.a
	var boxes, cts []target
	var links []string
	pause := fullRef(a.dist.pause)
	rq.with(false, func(v view) *status {
		pods := v.list("pods", "")
		links = eniNames(pods)
		for _, p := range pods {
			if str(p, "status", "phase") != "Running" {
				continue
			}
			uid, class := str(p, "metadata", "uid"), strings.ToLower(str(p, "status", "qosClass"))
			slice := "/kubepods.slice/kubepods-pod"
			if class != "guaranteed" {
				slice = "/kubepods.slice/kubepods-" + class + ".slice/kubepods-" + class + "-pod"
			}
			pairs := []string{
				"{{slice}}", slice + strings.ReplaceAll(uid, "-", "_") + ".slice", "{{sandbox}}", a.sandboxID(p), "{{pause}}", pause,
				"{{namespace}}", str(p, "metadata", "namespace"), "{{pod}}", str(p, "metadata", "name"), "{{uid}}", uid,
			}
			boxes = append(boxes, target{fill: strings.NewReplacer(pairs...), name: uid})
			specs := items(p, "spec", "containers")
			for i, st := range items(p, "status", "containerStatuses") {
				id, up := strings.CutPrefix(str(st, "containerID"), "containerd://")
				if !up || i >= len(specs) {
					continue
				}
				fill := strings.NewReplacer(append(slices.Clone(pairs), "{{container}}", str(st, "name"), "{{id}}", id, "{{image}}", str(st, "image"))...)
				ct := target{fill: fill, name: id, probes: object{}}
				for _, s := range specs {
					if str(s, "name") == str(st, "name") {
						ct.probes, _ = s.(object)
					}
				}
				cts = append(cts, ct)
			}
		}
		return nil
	})
	var b strings.Builder
	line := func(l, name string) {
		at := strings.LastIndex(l, "} ") + 2
		num, rest, _ := strings.Cut(l[at:], " ")
		if n, err := strconv.ParseFloat(num, 64); err == nil && n > 1000 {
			l = l[:at] + strconv.FormatFloat(scaled(name, n), 'g', -1, 64) + " " + rest
		}
		b.WriteString(l)
	}
	for l := range strings.Lines(metrics) {
		switch {
		case strings.Contains(l, `"{{container}}"`):
			for _, c := range cts {
				if strings.Contains(l, `probe_type="Liveness"`) && c.probes["livenessProbe"] == nil ||
					strings.Contains(l, `probe_type="Readiness"`) && c.probes["readinessProbe"] == nil {
					continue
				}
				line(c.fill.Replace(l), c.name)
			}
		case strings.Contains(l, `"{{pod}}"`):
			for _, p := range boxes {
				line(p.fill.Replace(l), p.name)
			}
		default:
			b.WriteString(l)
			if strings.Contains(l, `interface="ens5"`) {
				for _, name := range links {
					line(strings.Replace(l, "ens5", name, 1), name)
				}
			}
		}
	}
	return b.String()
}

// kubeletScope returns the subresources of a node that the kubelet asks the
// API server about before it answers a request for p; any one will do.
func kubeletScope(p string) []string {
	first, _, _ := strings.Cut(strings.Trim(p, "/"), "/")
	switch first {
	case "stats", "metrics", "checkpoint":
		return []string{first}
	case "logs":
		return []string{"log"}
	case "pods", "runningpods":
		return []string{"pods", "proxy"}
	case "healthz", "configz":
		return []string{first, "proxy"}
	default:
		return []string{"proxy"}
	}
}

// kubeletForbids returns the refusal of a kubelet that leaves who may do what
// to the API server, or false if the request may go ahead.
func (rq *request) kubeletForbids() (webapp.Response, bool) {
	if rq.a.EKS == nil {
		return webapp.Response{}, false // it allows everyone everything
	}
	if rq.user == anonymous {
		return text(http.StatusUnauthorized, plainText, "Unauthorized"), true
	}
	verb := map[string]string{
		http.MethodPost: "create", http.MethodPut: "update", http.MethodPatch: "patch", http.MethodDelete: "delete",
		http.MethodGet: "get", http.MethodHead: "get",
	}[rq.r.Method]
	scope, allowed := kubeletScope(rq.r.URL.Path), false
	if st := rq.with(false, func(v view) *status {
		for _, name := range scope {
			if ok, _ := v.authorize(rq.user, attributes{verb: verb, resource: "nodes", sub: name, name: rq.a.Hostname}); ok {
				allowed = true
			}
		}
		return nil
	}); st != nil {
		return text(st.code, plainText, st.message), true
	}
	if allowed {
		return webapp.Response{}, false
	}
	return text(http.StatusForbidden, plainText,
		fmt.Sprintf("Forbidden (user=%s, verb=%s, resource=nodes, subresource(s)=%v)\n", rq.user.name, verb, scope)), true
}

// podName matches a Deployment's pod's name: the Deployment's, its template's
// hash and what was drawn for the pod.
var podName = regexp.MustCompile(`^(.+)-([bcdf-hj-np-tv-z2456789]{8,10})-([bcdf-hj-np-tv-z2456789]{5})$`)

// hashFor returns the hash that names the replica set of d for tmpl, which
// for the persona's own pod its host name tells.
func (v view) hashFor(d object, tmpl any, first bool) string {
	if v.a.EKS != nil && first && str(d, "metadata", "namespace") == v.a.EKS.Namespace {
		if m := podName.FindStringSubmatch(v.a.EKS.Pod); m != nil && m[1] == str(d, "metadata", "name") {
			return m[2]
		}
	}
	return templateHash(tmpl)
}

// podSuffix returns what ends the name of a pod that starts with prefix.
func (v view) podSuffix(ns, prefix string) string {
	if c := v.a.EKS; c != nil && ns == c.Namespace {
		rest, ok := strings.CutPrefix(c.Pod, prefix)
		k := key{"pods", ns, c.Pod}
		if _, seen := v.cl.objects[k]; ok && len(rest) == 5 && !seen && v.a.base[k] == nil {
			return rest
		}
	}
	return v.newSuffix()
}
