package nixos

import (
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	dockerStoreDir     = "/nix/store/8k2n4v9q1p3m7x5w2r6y8b4c9d1f3h5j-docker-28.5.1"
	containerdStoreDir = "/nix/store/5m7p9r2t4v6x8z1b3d5f7h9j2l4n6q8s-containerd-1.7.28"
	runcStoreDir       = "/nix/store/3c5e7g9i1k3m5o7q9s1u3w5y7a9c1e3g-runc-1.3.2"

	containerdPID = 2616
	dockerdPID    = 2624
	dockerShimPID = 2640
	dockerAppPID  = 2648
)

// addDocker installs NixOS's virtualisation.docker stack from /nix/store with
// TCP 2375 exposed via /etc/docker/daemon.json.
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, -1, -14)
	dockerdBin := dockerStoreDir + "/bin/dockerd"
	dockerBin := dockerStoreDir + "/bin/docker"
	containerdBin := containerdStoreDir + "/bin/containerd"
	shimBin := containerdStoreDir + "/bin/containerd-shim-runc-v2"
	runcBin := runcStoreDir + "/bin/runc"
	dockerdArgs := dockerdBin + " --config-file=/etc/docker/daemon.json -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"

	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(21 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:        time.Date(2026, 10, 18, 11, 14, 0, 0, time.UTC),
			Platform:         "Docker Engine - Community",
			Version:          "28.5.1",
			APIVersion:       "1.51",
			MinAPIVersion:    "1.24",
			GitCommit:        "e180ab8",
			ClientCommit:     "e180ab8",
			GoVersion:        "go1.24.8",
			Containerd:       "1.7.28",
			ContainerdCommit: "b98a3aace656320842a23f4a392a33f46af97866",
			Runc:             "1.3.2",
			RuncCommit:       "v1.3.2-0-g5d81e56",
			Init:             "0.19.0",
			InitCommit:       "de40ad0",
		},
		Hostname:      e.Config.Hostname,
		OS:            "NixOS 26.05 (Yarara)",
		OSVersion:     "26.05",
		Kernel:        kernelRelease,
		Arch:          "x86_64",
		Dockerd:       dockerdBin,
		CLIPath:       dockerBin,
		ContainerdBin: containerdBin,
		ShimBin:       shimBin,
		RuncBin:       runcBin,
		Args:          dockerdArgs,
		ExecStart:     dockerdArgs,
		LogDriver:     "journald",
		NoSystemd:     true,
		Security:      []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuThreads,
		GID:           131,
		ContainerdPID: containerdPID,
		PID:           dockerdPID,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n" +
				"  \"hosts\": [\"fd://\", \"tcp://0.0.0.0:2375\"],\n" +
				"  \"log-driver\": \"journald\"\n" +
				"}\n",
			"/etc/systemd/system/docker.service": "[Unit]\nDescription=Docker Application Container Engine\n" +
				"After=network.target containerd.service docker.socket\nRequires=docker.socket containerd.service\n\n" +
				"[Service]\nType=notify\nExecStart=" + dockerdArgs + "\nRestart=on-failure\n\n" +
				"[Install]\nWantedBy=multi-user.target\n",
		},
		Images: []dockerapi.Image{
			{
				Ref: "prometheuscommunity/postgres-exporter:v0.16.0", Cmd: []string{"/bin/postgres_exporter"},
				Size: 28_400_000, Created: installed.AddDate(0, 0, -5),
			},
			{Ref: "postgres:18-alpine", Cmd: []string{"postgres"}, Size: 248_600_000, Created: installed.AddDate(0, -1, -2)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_830_000, Created: installed.AddDate(0, -2, -1)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 3), Started: e.BootTime.Add(27 * time.Second),
			Name: "pg-exporter", Image: "prometheuscommunity/postgres-exporter:v0.16.0", User: "nobody",
			Cmd:     []string{"/bin/postgres_exporter", "--web.listen-address=:9187"},
			IP:      "172.17.0.2",
			Comm:    "postgres_export",
			ShimPID: dockerShimPID,
			PID:     dockerAppPID,
			RSSKB:   14_280,
			VSZKB:   1_232_400,
		}},
	})
	e.docker.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	f.Link("/run/current-system/sw/bin/docker", dockerBin)
	f.Link(currentSystemDrv+"/sw/bin/docker", dockerBin)
	f.Link("/etc/systemd/system/multi-user.target.wants/docker.service", "/etc/systemd/system/docker.service")

	e.Units = append(e.Units,
		linuxcmd.Unit{
			Name: "containerd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "containerd - container runtime", MainPID: containerdPID, Since: e.docker.Started.Add(-time.Second),
		},
		linuxcmd.Unit{
			Name: "docker.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Docker Application Container Engine", MainPID: dockerdPID, Since: e.docker.Started,
		},
	)
}

func (e *Env) dockerCommands(reg func(shell.Command, ...string)) {
	cmd := e.docker.Command()
	reg(cmd, "/run/current-system/sw/bin/docker", currentSystemDrv+"/sw/bin/docker", dockerStoreDir+"/bin/docker")
}

// Docker returns the Docker Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return slices.Concat(e.docker.Sites(), e.k3s.Sites()) }
