package debianamd64

import (
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	containerdPID = 1152
	dockerdPID    = 1184
	dockerShimPID = 1214
	dockerAppPID  = 1228
)

// addDocker installs Docker CE on gandalf with TCP 2375 exposed via a systemd
// drop-in for LAN build/backup automation.
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -48)
	const dockerdArgs = "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(22 * time.Second),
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
			Buildx:           "v0.27.0",
			Compose:          "v2.39.2",
		},
		Hostname:      e.Config.Hostname,
		OS:            "Debian GNU/Linux forky/sid",
		OSVersion:     "14",
		Kernel:        kernelRelease,
		Arch:          "x86_64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          dockerdArgs,
		ExecStart:     "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Security:      []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuThreads,
		GID:           989,
		ContainerdPID: containerdPID,
		PID:           dockerdPID,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n  \"log-driver\": \"json-file\",\n  \"log-opts\": {\n" +
				"    \"max-size\": \"50m\",\n    \"max-file\": \"3\"\n  }\n}\n",
			"/etc/systemd/system/docker.service.d/override.conf": "# LAN remote docker API for backup/build jobs (TODO: add mTLS)\n" +
				"[Service]\nExecStart=\nExecStart=" + dockerdArgs + "\n",
		},
		Images: []dockerapi.Image{
			{Ref: "debian:forky-slim", Cmd: []string{"bash"}, Size: 82_400_000, Created: installed.AddDate(0, -1, -5)},
			{Ref: "prom/node-exporter:v1.9.1", Cmd: []string{"/bin/node_exporter"}, Size: 26_120_000, Created: installed.AddDate(0, -1, -12)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_830_000, Created: installed.AddDate(0, -2, -1)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 4), Started: e.BootTime.Add(29 * time.Second),
			Name: "zfs-metrics", Image: "prom/node-exporter:v1.9.1", User: "nobody",
			Cmd:     []string{"/bin/node_exporter", "--collector.zfs"},
			IP:      "172.17.0.2",
			Comm:    "node_exporter",
			ShimPID: dockerShimPID,
			PID:     dockerAppPID,
			RSSKB:   16_420,
			VSZKB:   1_248_600,
		}},
	})
	e.docker.Seed(nodes, installed)

	e.Units = append(e.Units,
		linuxcmd.Unit{
			Name: "containerd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "containerd container runtime", MainPID: containerdPID, Since: e.docker.Started.Add(-time.Second),
		},
		linuxcmd.Unit{
			Name: "docker.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Docker Application Container Engine", MainPID: dockerdPID, Since: e.docker.Started,
		},
	)
}

// Docker returns the Docker Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return slices.Concat(e.docker.Sites(), e.k3s.Sites()) }
