package kubeapi

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// podToken is the token the kubelet last gave a pod.
type podToken struct {
	text   string
	issued time.Time
}

// tokenFor returns what the kubelet keeps in the service account directory
// of pod, one of the cluster's first. a.mu must be held.
func (a *App) tokenFor(pod object) string {
	uid := str(pod, "metadata", "uid")
	now := time.Now().UTC()
	// It replaces a token once 80% of its hour has passed.
	began, every := later(a.Started, when(pod, "creationTimestamp")), 48*time.Minute
	issued := began.Add(max(now.Sub(began), 0).Truncate(every))
	if t := a.tokens[uid]; t.issued.Equal(issued) {
		return t.text
	}
	v, err := a.view("", now, false)
	if err != nil {
		return ""
	}
	v.now = issued
	text, err := v.token(str(pod, "metadata", "namespace"), str(pod, "spec", "serviceAccountName"), pod, 3607, nil)
	if err != nil {
		return ""
	}
	if a.tokens == nil {
		a.tokens = map[string]podToken{}
	}
	a.tokens[uid] = podToken{text, issued}
	return text
}

// live is a file whose text f makes when it is read.
func (a *App) live(f func() string) *vfs.Node {
	gen := func() []byte {
		a.mu.Lock()
		defer a.mu.Unlock()
		return []byte(f())
	}
	return &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: a.Started, Gen: gen, Size: int64(len(gen()))}
}

// Pod returns what the kubelet gave the persona's pod: the files of its
// service account, by name, and the variables that say where services are.
func (a *App) Pod() (files map[string]*vfs.Node, environ []string, err error) {
	a.mu.Lock()
	v, err := a.view("", time.Now().UTC(), false)
	if err != nil {
		a.mu.Unlock()
		return nil, nil, err
	}
	pod := v.get(key{"pods", a.EKS.Namespace, a.EKS.Pod})
	if pod == nil {
		a.mu.Unlock()
		return nil, nil, fmt.Errorf("no pod %s in namespace %s", a.EKS.Pod, a.EKS.Namespace)
	}
	for name, value := range v.links(pod) {
		environ = append(environ, name+"="+value)
	}
	a.mu.Unlock()
	slices.Sort(environ)
	return a.account(pod), environ, nil
}

// account returns the files of a pod's service account.
func (a *App) account(pod object) map[string]*vfs.Node {
	return map[string]*vfs.Node{
		"token":     a.live(func() string { return a.tokenFor(pod) }),
		"ca.crt":    a.live(func() string { return a.keys.serverCA.pem() }),
		"namespace": a.live(func() string { return str(pod, "metadata", "namespace") }),
	}
}

// basePods are those of the cluster before anyone changes it.
func (a *App) basePods() []object {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, err := a.view("", time.Now().UTC(), false)
	if err != nil {
		return nil
	}
	return v.list("pods", "")
}

// NodeLayer returns what the client at addr has written to the node.
func (a *App) NodeLayer(addr string) *vfs.Overlay {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, err := a.view(clientKey(addr), time.Now().UTC(), true)
	if err != nil {
		return vfs.NewOverlay(nil)
	}
	return v.layer("node", "")
}

// PodLinks returns the names of the node's links to its pods, and the pods'
// addresses.
func (a *App) PodLinks() [][2]string {
	var out [][2]string
	for _, p := range a.basePods() {
		if names := eniNames([]object{p}); names != nil {
			out = append(out, [2]string{names[0], str(p, "status", "podIP")})
		}
	}
	return out
}

// kubeletArgs are the options nodeadm gives the node's kubelet.
func (a *App) kubeletArgs() string {
	labels := "eks.amazonaws.com/sourceLaunchTemplateVersion=1,eks.amazonaws.com/nodegroup-image={{ami}},eks.amazonaws.com/capacityType=ON_DEMAND," +
		"eks.amazonaws.com/nodegroup={{group}},eks.amazonaws.com/sourceLaunchTemplateId={{template}}"
	return a.own.Replace("--cloud-provider=external --config=/etc/kubernetes/kubelet/config.json --hostname-override=" + a.Hostname +
		" --image-credential-provider-bin-dir=/etc/eks/image-credential-provider" +
		" --image-credential-provider-config=/etc/eks/image-credential-provider/config.json --kubeconfig=/var/lib/kubelet/kubeconfig" +
		" --node-ip=" + a.IP + " --node-labels=" + labels + " --runtime-cgroups=/runtime.slice/containerd.service")
}

// NodeFiles returns the files that make the node part of the cluster, by
// path.
func (a *App) NodeFiles() map[string]*vfs.Node {
	out := map[string]*vfs.Node{}
	put := func(p, text string) {
		out[p] = &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", MTime: a.Started, Data: []byte(a.personalize(text)), Size: int64(len(text))}
		out[p].Size = int64(len(out[p].Data))
	}
	link := func(p, target string) {
		out[p] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", MTime: a.Started, Target: target, Size: int64(len(target))}
	}
	out["/etc/kubernetes/pki/ca.crt"] = a.live(func() string { return a.keys.serverCA.pem() })
	serving := "/var/lib/kubelet/pki/kubelet-server-"
	pair := a.Started.Add(21*time.Second).UTC().Format("2006-01-02-15-04-05") + ".pem"
	out[serving+pair] = a.live(func() string { return a.keys.kubelet.pem() + a.keys.kubelet.keyPEM() })
	out[serving+pair].Mode = 0o600
	link(serving+"current.pem", serving+pair)
	put("/etc/kubernetes/kubelet/config.json", string(a.rel.read("node/etc/kubernetes/kubelet/config.json")))
	put("/var/lib/kubelet/kubeconfig", eksKubeconfig)
	put("/etc/eks/kubelet/environment", "NODEADM_KUBELET_ARGS="+a.kubeletArgs())
	put("/etc/eks/image-credential-provider/config.json", eksCredentials)
	put("/etc/eks/kubelet-version.txt", "Kubernetes "+eksNode.version+"\n")
	put("/etc/eks/containerd-version.txt", "containerd github.com/containerd/containerd "+a.dist.containerd+" "+eksContainerdRevision+"\n")
	put("/etc/containerd/config.toml", eksContainerd)
	put("/etc/systemd/system/kubelet.service", eksUnit)
	put("/etc/cni/net.d/10-aws.conflist", eksCNI)

	for _, p := range a.basePods() {
		uid, ns, name := str(p, "metadata", "uid"), str(p, "metadata", "namespace"), str(p, "metadata", "name")
		dir := "/var/lib/kubelet/pods/" + uid
		for _, vol := range items(p, "spec", "volumes") {
			if at(vol, "projected") == nil {
				continue
			}
			for file, node := range a.account(p) {
				out[dir+"/volumes/kubernetes.io~projected/"+str(vol, "name")+"/"+file] = node
			}
		}
		for _, st := range items(p, "status", "containerStatuses") {
			ct := str(st, "name")
			log := path.Join("/var/log/pods", ns+"_"+name+"_"+uid, ct, "0.log")
			began, err := time.Parse(time.RFC3339, str(st, "state", "running", "startedAt"))
			if err != nil {
				began = a.Started
			}
			var b strings.Builder
			n := 0
			for line := range strings.Lines(a.stockLog(p, ct, began)) {
				n++
				at := began.Add(time.Duration(n) * 1_283_417 * time.Nanosecond)
				fmt.Fprintf(&b, "%s stderr F %s", at.UTC().Format("2006-01-02T15:04:05.000000000Z"), line)
			}
			put(log, b.String())
			out[log].Mode = 0o640
			id := strings.TrimPrefix(str(st, "containerID"), "containerd://")
			link("/var/log/containers/"+name+"_"+ns+"_"+ct+"-"+id+".log", log)
			put(dir+"/containers/"+ct+"/"+id[:min(len(id), 8)], "")
		}
	}
	return out
}

// NodeDaemons returns the processes of the node: its own, and its pods'.
func (a *App) NodeDaemons() []webapp.Daemon {
	var ds []webapp.Daemon
	add := func(pid, ppid int, user, comm, args string, vsz, rss int) {
		ds = append(ds, webapp.Daemon{Started: a.Started, User: user, Comm: comm, Args: args, PID: pid, PPID: ppid, VSZKB: vsz, RSSKB: rss})
	}
	add(1204, 1, "root", "systemd-journal", "/usr/lib/systemd/systemd-journald", 57_212, 21_340)
	add(1231, 1, "root", "systemd-udevd", "/usr/lib/systemd/systemd-udevd", 33_528, 11_904)
	add(1687, 1, "193", "systemd-resolve", "/usr/lib/systemd/systemd-resolved", 21_256, 13_020)
	add(1712, 1, "192", "systemd-network", "/usr/lib/systemd/systemd-networkd", 236_208, 9_872)
	add(1741, 1, "81", "dbus-broker-lau", "/usr/bin/dbus-broker-launch --scope system --audit", 8_420, 3_816)
	add(1749, 1, "root", "systemd-logind", "/usr/lib/systemd/systemd-logind", 17_892, 8_240)
	add(1766, 1, "995", "chronyd", "/usr/sbin/chronyd -F 2", 84_816, 3_412)
	add(2011, 1, "root", "amazon-ssm-agen", "/usr/bin/amazon-ssm-agent", 1_245_272, 18_964)
	add(2014, 1, "root", "agetty", "/sbin/agetty -o -p -- \\u --noclear - linux", 221_352, 1_072)
	add(2016, 1, "root", "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 14_988, 9_204)
	add(2208, 1, "root", "containerd", "/usr/bin/containerd", 2_381_436, 71_320)
	add(2391, 1, "root", "kubelet", "/usr/bin/kubelet "+a.kubeletArgs(), 2_018_284, 108_472)
	pid := 2710
	for _, p := range a.basePods() {
		add(pid, 1, "root", "containerd-shim", "/usr/bin/containerd-shim-runc-v2 -namespace k8s.io -id "+a.sandboxID(p)+
			" -address /run/containerd/containerd.sock", 1_238_480, 14_920)
		add(pid+22, pid, "65535", "pause", "/pause", 996, 516)
		for i, ct := range items(p, "spec", "containers") {
			args, rss := strings.Join(append(command(ct), texts(items(ct, "args"))...), " "), 21_000
			switch str(ct, "name") {
			case "coredns":
				args, rss = "/coredns -conf /etc/coredns/Corefile", 52_300
			case "aws-node":
				args, rss = "/app/aws-vpc-cni", 31_760
			case "aws-eks-nodeagent":
				args = "/controller " + args
			case "metrics-server":
				args, rss = "/metrics-server "+args, 54_120
			default:
			}
			comm := path.Base(strings.Fields(args + " sh")[0])
			add(pid+71+40*i, pid, "root", comm[:min(len(comm), 15)], args, 1_284_160, rss)
		}
		pid += 183
	}
	return ds
}

// eksContainerdRevision is the source of the nodes' containerd 1.7.27.
const eksContainerdRevision = "05044ec0a9a75232cad458027ca83437aae3f4da"

// From nodeadm, which sets nodes up.
const (
	eksKubeconfig = `---
apiVersion: v1
kind: Config
clusters:
  - name: kubernetes
    cluster:
      certificate-authority: /etc/kubernetes/pki/ca.crt
      server: https://{{cluster}}.gr7.{{region}}.eks.amazonaws.com
current-context: kubelet
contexts:
  - name: kubelet
    context:
      cluster: kubernetes
      user: kubelet
users:
  - name: kubelet
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: aws
        args:
          - "eks"
          - "get-token"
          - "--cluster-name"
          - "{{name}}"
          - "--region"
          - "{{region}}"
`
	eksCredentials = `{
  "apiVersion": "kubelet.config.k8s.io/v1",
  "kind": "CredentialProviderConfig",
  "providers": [
    {
      "name": "ecr-credential-provider",
      "matchImages": [
        "*.dkr.ecr.*.amazonaws.com",
        "*.dkr-ecr.*.on.aws",
        "*.dkr.ecr.*.amazonaws.com.cn",
        "*.dkr-ecr.*.on.amazonwebservices.com.cn",
        "*.dkr.ecr-fips.*.amazonaws.com",
        "*.dkr-ecr-fips.*.on.aws",
        "*.dkr.ecr.*.c2s.ic.gov",
        "*.dkr.ecr.*.sc2s.sgov.gov",
        "*.dkr.ecr.*.cloud.adc-e.uk",
        "*.dkr.ecr.*.csp.hci.ic.gov"
      ],
      "defaultCacheDuration": "12h",
      "apiVersion": "credentialprovider.kubelet.k8s.io/v1"
    }
  ]
}
`
	eksContainerd = `version = 2
root = "/var/lib/containerd"
state = "/run/containerd"

[grpc]
address = "/run/containerd/containerd.sock"

[plugins."io.containerd.grpc.v1.cri".containerd]
default_runtime_name = "runc"
discard_unpacked_layers = true

[plugins."io.containerd.grpc.v1.cri"]
sandbox_image = "localhost/kubernetes/pause"
enable_cdi = false

[plugins."io.containerd.grpc.v1.cri".registry]
config_path = "/etc/containerd/certs.d:/etc/docker/certs.d"

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
runtime_type = "io.containerd.runc.v2"
base_runtime_spec = "/etc/containerd/base-runtime-spec.json"

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
BinaryName = "/usr/sbin/runc"
SystemdCgroup = true

[plugins."io.containerd.grpc.v1.cri".cni]
bin_dir = "/opt/cni/bin"
conf_dir = "/etc/cni/net.d"

`
	eksUnit = `[Unit]
Description=Kubernetes Kubelet
Documentation=https://github.com/kubernetes/kubernetes
After=containerd.service
Wants=containerd.service

[Service]
Slice=runtime.slice
EnvironmentFile=/etc/eks/kubelet/environment
ExecStartPre=/sbin/iptables -P FORWARD ACCEPT -w 5
ExecStart=/usr/bin/kubelet $NODEADM_KUBELET_ARGS

Restart=on-failure
RestartForceExitStatus=SIGPIPE
RestartSec=5
KillMode=process
CPUAccounting=true
MemoryAccounting=true

[Install]
WantedBy=multi-user.target
`
	// The network plugin's own, which aws-node puts there.
	eksCNI = `{
  "cniVersion": "0.4.0",
  "name": "aws-cni",
  "disableCheck": true,
  "plugins": [
    {
      "name": "aws-cni",
      "type": "aws-cni",
      "vethPrefix": "eni",
      "mtu": "9001",
      "podSGEnforcingMode": "strict",
      "pluginLogFile": "/var/log/aws-routed-eni/plugin.log",
      "pluginLogLevel": "DEBUG",
      "capabilities": {"io.kubernetes.cri.pod-annotations": true}
    },
    {
      "name": "egress-cni",
      "type": "egress-cni",
      "mtu": "9001",
      "enabled": "false",
      "randomizeSNAT": "prng",
      "nodeIP": "",
      "ipam": {
         "type": "host-local",
         "ranges": [[{"subnet": "fd00::ac:00/118"}]],
         "routes": [{"dst": "::/0"}],
         "dataDir": "/run/cni/v4pd/egress-v6-ipam"
      },
      "pluginLogFile": "/var/log/aws-routed-eni/egress-v6-plugin.log",
      "pluginLogLevel": "DEBUG"
    },
    {
      "type": "portmap",
      "capabilities": {"portMappings": true},
      "snat": true
    }
  ]
}
`
)
