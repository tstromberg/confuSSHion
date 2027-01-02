package wolfi

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/container"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxfs"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// The EKS node the pod runs on.
const (
	nodeName  = "ip-10-0-3-114.ec2.internal"
	nodeIP    = "10.0.3.114"
	namespace = "ci"
)

// nodeDisk is the node's, which its containers share.
var nodeDisk = linuxcmd.MountInfo{
	Device: "/dev/nvme0n1p1", Mountpoint: "/", FSType: "xfs", SizeKB: 83873772, UsedKB: 21543120, AvailKB: 62330652,
	Options: "rw,seclabel,noatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=1024,noquota",
}

// addCluster makes the persona a pod of an Amazon EKS cluster, which only
// its own programs and containers reach.
func (e *Env) addCluster() error {
	var err error
	e.cluster, err = kubeapi.New(&kubeapi.Install{
		Installed: e.BootTime.AddDate(0, 0, -93).Add(-7*time.Hour - 23*time.Minute), Started: e.BootTime.Add(-3 * time.Minute),
		Hostname: nodeName, IP: nodeIP, OS: "Amazon Linux 2023.8.20250818", Kernel: kernelRelease, Arch: "amd64",
		MemTotal: memTotalKB << 10, NCPU: cpuCount, DiskKB: int64(nodeDisk.SizeKB), //nolint:gosec // disks are smaller
		Workloads: e.manifest(), View: e.ContainerView, Fetch: e.fetchManifest,
		EKS: &kubeapi.EKS{
			Pod: e.Config.Hostname, Namespace: namespace, PodIP: e.Config.IPv4, Region: "us-east-1", Zone: "us-east-1a", ZoneID: "use1-az4",
			Name: "platform-ci", Group: "ci-runners", Type: "m6i.xlarge",
		},
	})
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	e.node = sync.OnceValue(e.newNode)
	return nil
}

// Kubernetes returns the cluster this persona is a pod of.
func (e *Env) Kubernetes() *kubeapi.App { return e.cluster }

// manifest is what the cluster's admin has deployed: this pod, whose
// account may do more than it should.
func (e *Env) manifest() string {
	pod := `    metadata:
      labels:
        app: build-runner
    spec:
      serviceAccountName: build-runner
      containers:
      - name: runner
        image: "{{account}}.dkr.ecr.{{region}}.amazonaws.com/ci/build-runner:1.14.2"
        command: ["/usr/bin/sshd", "-D", "-e"]
        ports:
        - name: ssh
          containerPort: 22
        - name: docker
          containerPort: 2375
        securityContext:
          capabilities:
            add: ["NET_ADMIN", "SYS_ADMIN"]
`
	workload := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: build-runner\n  namespace: ci\n  labels:\n    app: build-runner\n" +
		"spec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: build-runner\n  template:\n" + pod
	if !strings.HasPrefix(e.Config.Hostname, "build-runner-") {
		// It is a pod of no deployment.
		_, spec, _ := strings.Cut(pod, "    spec:\n")
		workload = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + strconv.Quote(e.Config.Hostname) +
			"\n  namespace: ci\n  labels:\n    app: build-runner\nspec:\n" + strings.ReplaceAll(spec[4:], "\n    ", "\n")
	}
	return `apiVersion: v1
kind: Namespace
metadata:
  name: ci
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: build-runner
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ci-build-runner
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: ServiceAccount
  name: build-runner
  namespace: ci
---
apiVersion: v1
kind: Secret
metadata:
  name: registry-push
  namespace: ci
type: Opaque
stringData:
  REGISTRY_USER: ci-push
  REGISTRY_PASSWORD: "vT7-qk2Lw9xRz4Hn"
---
` + workload
}

// tokenDir is where the kubelet mounts the pod's service account.
const tokenDir = "/run/secrets/kubernetes.io/serviceaccount" //nolint:gosec // a directory

// account puts the pod's service account in nodes: links through a directory
// that the kubelet replaces as a whole when a token is renewed.
func (e *Env) account(nodes, files map[string]*vfs.Node) {
	made := e.BootTime.Add(-time.Second)
	dir := func(mode fs.FileMode, size int64) *vfs.Node {
		return &vfs.Node{Mode: fs.ModeDir | mode, Owner: "root", Group: "root", MTime: made, Size: size}
	}
	stamp := made.Format("..2006_01_02_15_04_05.") + "2718406153"
	nodes[tokenDir] = dir(fs.ModeSticky|0o777, 140)
	nodes[tokenDir+"/"+stamp] = dir(0o755, 100)
	nodes[tokenDir+"/..data"] = containerLink(made, stamp, "")
	for name, n := range files {
		nodes[tokenDir+"/"+stamp+"/"+name] = n
		nodes[tokenDir+"/"+name] = containerLink(made, "..data/"+name, "")
	}
}

// fetchManifest downloads what kubectl is given the URL of.
func (e *Env) fetchManifest(ctx context.Context, _ *vfs.FS, u *url.URL) (code int, body []byte, err error) {
	if e.OnOutbound != nil {
		e.OnOutbound("kubectl", []string{u.String()})
	}
	if e.Fetcher == nil {
		return 0, nil, fmt.Errorf("fetch %s: no client", u.Redacted())
	}
	res, err := e.Fetcher.Get(ctx, u.String(), "Go-http-client/1.1")
	if err != nil {
		return 0, nil, fmt.Errorf("fetch %s: %w", u.Redacted(), err)
	}
	return res.Code, res.Body, nil
}

// peers are the cluster's listeners as the pod reaches them, by name and
// address.
func (e *Env) peers() map[string][]webapp.Site {
	out := map[string][]webapp.Site{}
	if e.cluster == nil {
		return out // it is still being made
	}
	api, kubelet := e.cluster.Endpoints()
	for _, name := range e.cluster.Names() {
		out[name] = []webapp.Site{api}
	}
	out[nodeIP], out[nodeName] = []webapp.Site{kubelet}, []webapp.Site{kubelet}
	return out
}

// newNode makes the node, which is only seen by containers that reach out of
// themselves.
func (e *Env) newNode() *container.Node {
	n := &container.Node{
		Hostname: nodeName, IP: nodeIP, Files: e.cluster.NodeFiles(), Extra: map[string]shell.Command{"/usr/bin/ctr": e.cluster.Command()},
		Machine: &container.Machine{
			Boot: e.cluster.Started, Kernel: kernelRelease, KernelVersion: kernelVersion, Arch: "amd64", CPUs: cpuCount, Disk: nodeDisk,
			Load: [3]float64{0.21, 0.17, 0.11}, VPC: true, Peers: e.peers(), Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		},
	}
	n.Files["/home/ec2-user/.ssh/authorized_keys"] = containerFile(e.BootTime, nodeKey, 0o600)
	n.Files["/proc/cpuinfo"] = containerFile(e.BootTime, cpuinfo(), 0o444)
	n.Files["/proc/meminfo"] = containerFile(e.BootTime, meminfo(), 0o444)
	for _, d := range e.cluster.NodeDaemons() {
		p := linuxfs.ProcEntry{
			PID: d.PID, PPID: d.PPID, Comm: d.Comm, Cmdline: strings.ReplaceAll(d.Args, " ", "\x00") + "\x00", VMSize: d.VSZKB, VMRSS: d.RSSKB,
			Cgroup: "0::/system.slice/" + d.Comm + ".service", Foreign: d.PPID != 1,
		}
		if uid, err := strconv.Atoi(d.User); err == nil {
			p.UID, p.GID = uid, uid
		}
		switch {
		case p.Foreign:
			p.Cgroup = "0::/kubepods.slice/kubepods-burstable.slice"
		case d.Comm == "kubelet" || d.Comm == "containerd":
			p.Cgroup = "0::/runtime.slice/" + d.Comm + ".service"
			n.Units = append(n.Units, linuxcmd.Unit{
				Name: d.Comm + ".service", Load: "loaded", Active: "active", Sub: "running", MainPID: d.PID, Since: d.Started,
				Description: map[string]string{"kubelet": "Kubernetes Kubelet", "containerd": "containerd container runtime"}[d.Comm],
			})
		default:
		}
		n.Procs = append(n.Procs, p)
	}
	for _, l := range e.cluster.PodLinks() {
		n.Links = append(n.Links, container.Link{Name: l[0], IP: l[1]})
	}
	if err := n.Build(); err != nil {
		klog.Errorf("wolfi: %v", err)
		return nil
	}
	return n
}

// podView builds a container of the cluster's, which runs on the node, for
// the session whose files are host's.
func (e *Env) podView(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView {
	if cfg.Hostname == e.Config.Hostname && cfg.IP == e.Config.IPv4 {
		return nil // it is this very pod
	}
	node := e.node()
	if node == nil {
		return nil
	}
	peer, _ := host.Meta(env.MetaPeer)
	files := node.FS(e.cluster.NodeLayer(peer))
	files.SetMeta(env.MetaPeer, peer)
	m := *node.Machine
	m.Commands, m.Host, m.Names = node.Commands, node, e.cluster.ServiceNames(peer)
	m.Peers = e.cluster.PodSites(peer)
	maps.Copy(m.Peers, e.peers())
	for name, sites := range m.Peers {
		m.Peers[name] = e.cluster.SitesWithin(files, sites)
	}
	for name, ip := range m.Names {
		if at := m.Peers[ip]; at != nil {
			m.Peers[name] = at
		}
	}
	if path.Base(strings.SplitN(cfg.Image, ":", 2)[0]) == "wolfi-base" {
		return e.wolfiView(files, cfg)
	}
	return container.View(files, cfg, &m)
}
