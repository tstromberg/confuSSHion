package wolfi

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Container-namespace PIDs for the CI build-runner's DinD stack.
const (
	containerdPID = 12
	dockerdPID    = 24
	dockerShimPID = 31
	dockerAppPID  = 34
)

// addDocker installs a Docker-in-Docker daemon (dockerd + containerd) inside
// the Wolfi Kubernetes build-runner pod, exposing TCP 2375 without TLS.
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.Add(-2 * time.Minute)
	const dockerdArgs = "/usr/bin/dockerd --host=unix:///run/docker.sock --host=tcp://0.0.0.0:2375 " +
		"--tls=false --containerd=/run/containerd/containerd.sock"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(3 * time.Second),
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
		},
		Hostname:      e.Config.Hostname,
		OS:            "Wolfi",
		OSVersion:     "20230201",
		Kernel:        kernelRelease,
		Arch:          "x86_64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          dockerdArgs,
		CgroupDriver:  "cgroupfs",
		CgroupVersion: "2",
		NoSystemd:     true,
		Security:      []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuCount,
		GID:           2375,
		ContainerdPID: containerdPID,
		PID:           dockerdPID,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n" +
				"  \"hosts\": [\"unix:///run/docker.sock\", \"tcp://0.0.0.0:2375\"],\n" +
				"  \"tls\": false\n" +
				"}\n",
		},
		Images: []dockerapi.Image{
			{Ref: "moby/buildkit:v0.21.1", Cmd: []string{"buildkitd"}, Size: 184_200_000, Created: installed.AddDate(0, -1, -2)},
			{Ref: "cgr.dev/chainguard/wolfi-base:latest", Cmd: []string{"/bin/sh"}, Size: 15_400_000, Created: installed.AddDate(0, 0, -6)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_830_000, Created: installed.AddDate(0, -1, -18)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.Add(2 * time.Minute), Started: e.BootTime.Add(6 * time.Second),
			Name: "buildkitd", Image: "moby/buildkit:v0.21.1",
			Cmd:     []string{"buildkitd", "--addr", "unix:///run/buildkit/buildkitd.sock"},
			IP:      "172.17.0.2",
			Comm:    "buildkitd",
			ShimPID: dockerShimPID,
			PID:     dockerAppPID,
			RSSKB:   48_240,
			VSZKB:   1_412_800,
		}},
	})
	e.docker.Seed(nodes, installed)
}

// Docker returns the DinD Docker Engine API decoy this pod runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.docker.Sites() }
