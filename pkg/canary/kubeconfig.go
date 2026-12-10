package canary

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const kubeconfigCanaryFilename = "kubeconfig"

var kubeconfigMTime = time.Date(2026, 11, 20, 14, 8, 0, 0, time.UTC)

var kubeconfigTargets = map[string][]docTarget{
	"ubuntu-amd64": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/mlops/.kube", owner: "mlops", group: "mlops"},
		{dir: "/home/ubuntu/.kube", owner: "ubuntu", group: "ubuntu"},
	},
	"fedora": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
		{dir: "/home/fedora/.kube", owner: "fedora", group: "fedora"},
	},
	"openeuler-loongarch": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
		{dir: "/home/openeuler/.kube", owner: "openeuler", group: "openeuler"},
	},
	"opensuse-leap": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
		{dir: "/home/suse/.kube", owner: "suse", group: "users"},
	},
	"almalinux-ua": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
		{dir: "/home/alma/.kube", owner: "alma", group: "alma"},
	},
	"astra-linux": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
		{dir: "/home/astra/.kube", owner: "astra", group: "astra"},
	},
	"debian-riscv": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
	},
	"raspios": {
		{dir: "/root/.kube", owner: "root", group: "root"},
		{dir: "/home/pi/.kube", owner: "pi", group: "pi"},
	},
	"dragonflybsd": {
		{dir: "/root/.kube", owner: "root", group: "wheel"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
	},
	"freebsd-amd64": {
		{dir: "/root/.kube", owner: "root", group: "wheel"},
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
	},
	"openbsd-arm64": {
		{dir: "/home/ops/.kube", owner: "ops", group: "ops"},
	},
	"windows11": {
		{dir: "/C/Users/Administrator/.kube", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/.kube", owner: "ops", group: "Administrators"},
	},
	"windows-server-2022": {
		{dir: "/C/Users/Administrator/.kube", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/.kube", owner: "ops", group: "Administrators"},
	},
	"windows-server-2025": {
		{dir: "/C/Users/Administrator/.kube", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/.kube", owner: "ops", group: "Administrators"},
	},
}

func addKubeconfigs(dst map[string]*vfs.Node, info env.Info) {
	targets := kubeconfigTargets[info.Name]
	if len(targets) == 0 {
		return
	}
	data := loadAsset(kubeconfigCanaryFilename)
	if len(data) == 0 {
		return
	}
	for _, t := range targets {
		p := t.dir + "/config"
		dst[p] = &vfs.Node{
			Mode:  0o600,
			Owner: t.owner,
			Group: t.group,
			MTime: kubeconfigMTime,
			Data:  data,
			Size:  int64(len(data)),
		}
	}
}
