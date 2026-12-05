package canary

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// WireGuardCanaryConfig is the Thinkst Canarytokens WireGuard peer config.
const WireGuardCanaryConfig = `# Corporate internal split-tunnel VPN (prod)
[Interface]
PrivateKey = kbgit4JMl+fNy+mL5jv8XACVbxYmM7I86BOlXPRmevY=
Address = 192.168.123.107/32

[Peer]
PublicKey = JqXkBEBY8IQE5ZSwHhijEXtDkWEt68hShoJZ8WDaHB4=
AllowedIPs = 192.168.1.0/24
Endpoint = 52.18.63.80:51820
PersistentKeepalive = 60
`

// openBSDHostnameWG0 renders the identical WireGuard Canarytoken in OpenBSD's
// native hostname.if(5) syntax for /etc/hostname.wg0.
const openBSDHostnameWG0 = `# Corporate internal split-tunnel VPN
inet 192.168.123.107 255.255.255.255 NONE
wgkey kbgit4JMl+fNy+mL5jv8XACVbxYmM7I86BOlXPRmevY=
wgpeer JqXkBEBY8IQE5ZSwHhijEXtDkWEt68hShoJZ8WDaHB4= wgendpoint 52.18.63.80 51820 wgaip 192.168.1.0/24 wgpka 60
up
`

var wireGuardMTime = time.Date(2026, 11, 14, 19, 30, 0, 0, time.UTC)

type wgTarget struct {
	path  string
	owner string
	group string
	data  string
}

var wireGuardTargets = map[string][]wgTarget{
	"ubuntu-amd64": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root", data: WireGuardCanaryConfig},
		{path: "/home/mlops/corp-vpn.conf", owner: "mlops", group: "mlops", data: WireGuardCanaryConfig},
	},
	"fedora": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root", data: WireGuardCanaryConfig},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops", data: WireGuardCanaryConfig},
	},
	"debian-riscv": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root", data: WireGuardCanaryConfig},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops", data: WireGuardCanaryConfig},
	},
	"openwrt": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root", data: WireGuardCanaryConfig},
		{path: "/root/corp-wg0.conf", owner: "root", group: "root", data: WireGuardCanaryConfig},
	},
	"freebsd-amd64": {
		{path: "/usr/local/etc/wireguard/wg0.conf", owner: "root", group: "wheel", data: WireGuardCanaryConfig},
	},
	"openbsd-arm64": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "wheel", data: WireGuardCanaryConfig},
		{path: "/etc/hostname.wg0", owner: "root", group: "wheel", data: openBSDHostnameWG0},
	},
	"windows11": {
		{path: "/C/Users/Administrator/Documents/corp-vpn.conf", owner: "Administrator", group: "Administrators", data: WireGuardCanaryConfig},
		{
			path:  "/C/Program Files/WireGuard/Data/Configurations/corp-vpn.conf",
			owner: "Administrator",
			group: "Administrators",
			data:  WireGuardCanaryConfig,
		},
	},
}

func addWireGuardConfigs(dst map[string]*vfs.Node, info env.Info) {
	targets := wireGuardTargets[info.Name]
	for _, t := range targets {
		b := []byte(t.data)
		dst[t.path] = &vfs.Node{
			Mode:  0o600,
			Owner: t.owner,
			Group: t.group,
			MTime: wireGuardMTime,
			Data:  b,
			Size:  int64(len(b)),
		}
	}
}
