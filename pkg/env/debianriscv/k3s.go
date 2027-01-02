package debianriscv

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/k3s"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// addKubernetes makes the board a single-node k3s cluster whose API server
// and kubelet let anyone in. Rancher has no riscv64 build, so it is the one
// VisionFive 2 owners share.
func (e *Env) addKubernetes(nodes map[string]*vfs.Node) error {
	web := k3s.Workload{Namespace: "ci", Name: "artifacts", Image: "nginx:alpine", Port: 80, Key: "UPLOAD_TOKEN", Value: "rvb-5d0c7e1f92a4"}
	node, err := k3s.New(nodes, &k3s.Host{
		Shell: e,
		Boot:  e.BootTime, Docker: e.docker, IPv4: e.Config.IPv4, PID: 652,
		Outside:  func() (*fetch.Client, func(string, []string)) { return e.Fetcher, e.OnOutbound },
		Commands: e.Commands, Sites: e.WebSites, Workloads: web.Manifest(),
		Mounts: e.Mounts,
	})
	if err != nil {
		return err
	}
	e.k3s = node
	daemons := node.Daemons()
	for i := range daemons {
		d := &daemons[i]
		uid, err := strconv.Atoi(d.User) // that of a container, or a name
		if err != nil {
			uid = e.webUID(d.User)
		}
		e.Processes = append(e.Processes, Process{
			PID: d.PID, PPID: d.PPID, UID: uid, User: d.User, TTY: "?", Stat: linuxcmd.DaemonStat(*d), Start: d.Started,
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPUTime: d.CPU, Cmd: d.Comm, Args: d.Args,
		})
	}
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units, node.Unit())
	return nil
}

// ContainerView implements env.ContainerProvider, for Docker and k3s alike.
func (e *Env) ContainerView(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView {
	return e.k3s.ContainerView(host, cfg)
}

// Kubernetes returns the cluster this persona runs.
func (e *Env) Kubernetes() *kubeapi.App { return e.k3s.App }
