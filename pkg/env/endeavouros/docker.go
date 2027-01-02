package endeavouros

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
	dockerdPID    = 1168
	dockerShimPID = 1192
	dockerAppPID  = 1204
)

// addDocker installs Arch Linux Docker Engine with the NVIDIA Container Toolkit
// (for the RTX PRO 6000) and TCP 2375 exposed via systemd drop-in.
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -40)
	const dockerdArgs = "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(18 * time.Second),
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
		OS:            "EndeavourOS",
		OSVersion:     "rolling",
		Kernel:        kernelRelease,
		Arch:          "x86_64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          dockerdArgs,
		ExecStart:     "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Security:      []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		Runtimes:      []string{"nvidia"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuThreads,
		GID:           966,
		ContainerdPID: containerdPID,
		PID:           dockerdPID,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n    \"runtimes\": {\n        \"nvidia\": {\n            \"args\": [],\n" +
				"            \"path\": \"nvidia-container-runtime\"\n        }\n    }\n}\n",
			"/etc/systemd/system/docker.service.d/override.conf": "# Remote GPU container orchestration from LAN workstation\n" +
				"[Service]\nExecStart=\nExecStart=" + dockerdArgs + "\n",
		},
		Images: []dockerapi.Image{
			{
				Ref: "vllm/vllm-openai:v0.11.0", Cmd: []string{"python3", "-m", "vllm.entrypoints.openai.api_server"},
				Size: 9_840_000_000, Created: installed.AddDate(0, -1, -3),
			},
			{Ref: "nvidia/cuda:13.0.0-runtime-ubuntu24.04", Cmd: []string{"/bin/bash"}, Size: 312_000_000, Created: installed.AddDate(0, -1, -14)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_830_000, Created: installed.AddDate(0, -2, -2)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 5), Started: e.BootTime.Add(25 * time.Second),
			Name: "embed-worker", Image: "vllm/vllm-openai:v0.11.0",
			Cmd:     []string{"python3", "-m", "vllm.entrypoints.openai.api_server", "--model", "BAAI/bge-m3", "--port", "8001"},
			IP:      "172.17.0.2",
			Comm:    "python3",
			ShimPID: dockerShimPID,
			PID:     dockerAppPID,
			RSSKB:   2_148_400,
			VSZKB:   14_820_400,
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
