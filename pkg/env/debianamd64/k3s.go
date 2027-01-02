package debianamd64

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/k3s"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// addKubernetes makes the host a single-node k3s cluster whose API server and
// kubelet let anyone in.
func (e *Env) addKubernetes(nodes map[string]*vfs.Node) error {
	web := k3s.Workload{Namespace: "ops", Name: "mirror", Image: "nginx:alpine", Port: 80, Key: "MIRROR_TOKEN", Value: "mt_9f27c4b81ad34e6fb0c5"}
	node, err := k3s.New(nodes, &k3s.Host{
		Shell: e,
		Boot:  e.BootTime, Docker: e.docker, IPv4: e.Config.IPv4, PID: 1402,
		Outside:  func() (*fetch.Client, func(string, []string)) { return e.Fetcher, e.OnOutbound },
		Commands: e.Commands, Sites: e.WebSites, Workloads: web.Manifest(),
		Mounts: []linuxcmd.MountInfo{{
			Device: "/dev/nvme0n1p3", Mountpoint: "/var", FSType: "ext4", Options: "rw,relatime", SizeKB: 38137396, UsedKB: 21582864, AvailKB: 14585024,
		}},
	})
	if err != nil {
		return err
	}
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
