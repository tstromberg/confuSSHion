package nixos

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/k3s"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const k3sStoreDir = "/nix/store/3b9x6w1r8c5d2n7q4z0v9j6k3m1p8s5a-k3s-1.34.9+k3s1"

// addKubernetes makes the host a single-node k3s cluster whose API server and
// kubelet let anyone in.
func (e *Env) addKubernetes(nodes map[string]*vfs.Node) error {
	web := k3s.Workload{Namespace: "services", Name: "notes", Image: "nginx:alpine", Port: 80, Key: "SESSION_KEY", Value: "5d0c7e1b9a3f4826b7e4"}
	node, err := k3s.New(nodes, &k3s.Host{
		Shell: e,
		Boot:  e.BootTime, Docker: e.docker, IPv4: e.Config.IPv4, PID: 2820,
		Outside:  func() (*fetch.Client, func(string, []string)) { return e.Fetcher, e.OnOutbound },
		Commands: e.Commands, Sites: e.WebSites, Workloads: web.Manifest(),
		Mounts: nixosMounts(),
		Bin:    k3sStoreDir + "/bin/k3s", NoScript: true,
	})
	if err != nil {
		return err
	}
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: node.Installed}
	for _, name := range []string{"k3s", "kubectl", "crictl", "ctr"} {
		if name != "k3s" {
			f.Link(k3sStoreDir+"/bin/"+name, k3sStoreDir+"/bin/k3s")
		}
		f.Link("/run/current-system/sw/bin/"+name, k3sStoreDir+"/bin/"+name)
		f.Link(currentSystemDrv+"/sw/bin/"+name, k3sStoreDir+"/bin/"+name)
	}
	f.File("/etc/systemd/system/k3s.service", "root", "root", 0o644, "[Unit]\nDescription=k3s service\nAfter=firewall.service network-online.target\n"+
		"Wants=firewall.service network-online.target\n\n[Service]\nDelegate=true\nExecStart="+k3sStoreDir+"/bin/k3s server\n"+
		"KillMode=process\nLimitCORE=infinity\nLimitNOFILE=1048576\nLimitNPROC=infinity\nRestart=always\nRestartSec=5s\nTasksMax=infinity\nType=notify\n")
	f.Link("/etc/systemd/system/multi-user.target.wants/k3s.service", "/etc/systemd/system/k3s.service")
	e.k3s = node
	e.Units = append(e.Units, node.Unit())
	return nil
}

// ContainerView implements env.ContainerProvider, for Docker and k3s alike.
func (e *Env) ContainerView(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView {
	return e.k3s.ContainerView(host, cfg)
}

// Kubernetes returns the cluster this persona runs.
func (e *Env) Kubernetes() *kubeapi.App { return e.k3s.App }
