package openwrt

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	containerdPID = 1212
	dockerdPID    = 1248
	dockerShimPID = 1280
	dockerAppPID  = 1296
)

// addDocker installs OpenWrt's dockerd package (custom mipsel build) running
// under procd with data_root at /opt/docker and TCP 2375 enabled in
// /etc/config/dockerd.
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -28)
	const dockerdArgs = "/usr/bin/dockerd --config-file=/tmp/dockerd/daemon.json -H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(22 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:        time.Date(2025, 3, 18, 9, 42, 0, 0, time.UTC),
			Version:          "27.3.1",
			APIVersion:       "1.47",
			MinAPIVersion:    "1.24",
			GitCommit:        "41ca978",
			ClientCommit:     "ce12230",
			GoVersion:        "go1.23.6",
			Containerd:       "1.7.24",
			ContainerdCommit: "88bf19b2105c8b17560993bee28a01ddc2f97182",
			Runc:             "1.1.14",
			RuncCommit:       "v1.1.14-0-g2c9f560",
			Init:             "0.19.0",
			InitCommit:       "de40ad0",
		},
		Hostname:      e.Config.Hostname,
		OS:            "OpenWrt " + openwrtVersion,
		OSVersion:     openwrtVersion,
		Kernel:        kernelRelease,
		Arch:          "mips",
		Dockerd:       "/usr/bin/dockerd",
		Args:          dockerdArgs,
		CgroupDriver:  "cgroupfs",
		CgroupVersion: "2",
		RootDir:       "/opt/docker",
		RunDir:        "/tmp/run",
		NoSystemd:     true,
		Security:      []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuCores,
		GID:           65530,
		ContainerdPID: containerdPID,
		PID:           dockerdPID,
		Files: map[string]string{
			"/etc/config/dockerd": "config globals 'globals'\n" +
				"\toption data_root '/opt/docker/'\n" +
				"\toption log_level 'warn'\n" +
				"\tlist hosts 'unix:///var/run/docker.sock'\n" +
				"\tlist hosts 'tcp://0.0.0.0:2375'\n",
			"/tmp/dockerd/daemon.json": "{\n" +
				"  \"data-root\": \"/opt/docker/\",\n" +
				"  \"log-level\": \"warn\",\n" +
				"  \"hosts\": [\n" +
				"    \"unix:///var/run/docker.sock\",\n" +
				"    \"tcp://0.0.0.0:2375\"\n" +
				"  ]\n" +
				"}\n",
			"/etc/init.d/dockerd": "#!/bin/sh /etc/rc.common\n" +
				"USE_PROCD=1\nSTART=99\nSTOP=10\n" +
				"start_service() {\n\tprocd_open_instance\n\tprocd_set_param command " + dockerdArgs + "\n\tprocd_close_instance\n}\n",
		},
		Images: []dockerapi.Image{
			{Ref: "busybox:latest", Cmd: []string{"/bin/sh"}, Size: 4_120_000, Created: installed.AddDate(0, 0, -9)},
			{
				Ref: "local/lan-probe:0.2", Cmd: []string{"/bin/sh", "-c", "while true; do sleep 300; done"},
				Size: 6_840_000, Created: installed.AddDate(0, 0, -4),
			},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 2), Started: e.BootTime.Add(31 * time.Second),
			Name: "lan-probe", Image: "local/lan-probe:0.2",
			Cmd: []string{"/bin/sh", "-c", "while true; do sleep 300; done"},
			IP:  "172.17.0.2", Comm: "sh", ShimPID: dockerShimPID, PID: dockerAppPID, RSSKB: 2_140, VSZKB: 8_420,
		}},
	})
	e.docker.Seed(nodes, installed)
}

// Docker returns the Docker Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }
