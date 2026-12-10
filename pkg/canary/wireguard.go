package canary

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const wireGuardAssetFilename = "wireguard.conf"

var wireGuardMTime = time.Date(2026, 11, 14, 19, 30, 0, 0, time.UTC)

type wgTarget struct {
	path    string
	owner   string
	group   string
	openBSD bool
}

var wireGuardTargets = map[string][]wgTarget{
	"ubuntu-amd64": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/mlops/corp-vpn.conf", owner: "mlops", group: "mlops"},
	},
	"fedora": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"openeuler-loongarch": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"opensuse-leap": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"almalinux-ua": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"astra-linux": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"debian-riscv": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/ops/corp-vpn.conf", owner: "ops", group: "ops"},
	},
	"raspios": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/home/pi/homelab-vpn.conf", owner: "pi", group: "pi"},
	},
	"dragonflybsd": {
		{path: "/usr/local/etc/wireguard/wg0.conf", owner: "root", group: "wheel"},
	},
	"openwrt": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "root"},
		{path: "/root/corp-wg0.conf", owner: "root", group: "root"},
	},
	"freebsd-amd64": {
		{path: "/usr/local/etc/wireguard/wg0.conf", owner: "root", group: "wheel"},
	},
	"openbsd-arm64": {
		{path: "/etc/wireguard/wg0.conf", owner: "root", group: "wheel"},
		{path: "/etc/hostname.wg0", owner: "root", group: "wheel", openBSD: true},
	},
	"windows11": {
		{path: "/C/Users/Administrator/Documents/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
		{path: "/C/Program Files/WireGuard/Data/Configurations/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
	},
	"windows-server-2022": {
		{path: "/C/Users/Administrator/Documents/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
		{path: "/C/Program Files/WireGuard/Data/Configurations/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
	},
	"windows-server-2025": {
		{path: "/C/Users/Administrator/Documents/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
		{path: "/C/Program Files/WireGuard/Data/Configurations/corp-vpn.conf", owner: "Administrator", group: "Administrators"},
	},
}

func addWireGuardConfigs(dst map[string]*vfs.Node, info env.Info) {
	targets := wireGuardTargets[info.Name]
	if len(targets) == 0 {
		return
	}
	conf := loadTextAsset(wireGuardAssetFilename)
	if conf == "" {
		return
	}
	confBytes := []byte(conf + "\n")
	var openBSDBytes []byte

	for _, t := range targets {
		data := confBytes
		if t.openBSD {
			if openBSDBytes == nil {
				if rendered := renderOpenBSDHostnameWG0(conf); rendered != "" {
					openBSDBytes = []byte(rendered)
				}
			}
			if len(openBSDBytes) == 0 {
				continue
			}
			data = openBSDBytes
		}
		dst[t.path] = &vfs.Node{
			Mode:  0o600,
			Owner: t.owner,
			Group: t.group,
			MTime: wireGuardMTime,
			Data:  data,
			Size:  int64(len(data)),
		}
	}
}

// renderOpenBSDHostnameWG0 translates a standard WireGuard INI configuration
// into OpenBSD's native hostname.if(5) syntax for /etc/hostname.wg0.
func renderOpenBSDHostnameWG0(conf string) string {
	var privKey, addr, pubKey, allowedIPs, endpoint, keepalive string
	for rawLine := range strings.SplitSeq(conf, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "privatekey":
			privKey = val
		case "address":
			addr = val
		case "publickey":
			pubKey = val
		case "allowedips":
			allowedIPs = val
		case "endpoint":
			endpoint = val
		case "persistentkeepalive":
			keepalive = val
		default:
		}
	}
	if privKey == "" || pubKey == "" || endpoint == "" || addr == "" {
		return ""
	}

	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" {
		return ""
	}

	firstAddr := strings.TrimSpace(strings.Split(addr, ",")[0])
	inetIP := firstAddr
	inetMask := "255.255.255.255"
	if ip, ipNet, cidrErr := net.ParseCIDR(firstAddr); cidrErr == nil {
		if ip4 := ip.To4(); ip4 != nil {
			inetIP = ip4.String()
			if len(ipNet.Mask) == 4 {
				inetMask = fmt.Sprintf("%d.%d.%d.%d", ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3])
			}
		}
	}

	var peerParts []string
	peerParts = append(peerParts, "wgpeer", pubKey, "wgendpoint", host, port)
	for aip := range strings.SplitSeq(allowedIPs, ",") {
		if trimmed := strings.TrimSpace(aip); trimmed != "" {
			peerParts = append(peerParts, "wgaip", trimmed)
		}
	}
	if keepalive != "" {
		peerParts = append(peerParts, "wgpka", keepalive)
	}

	return fmt.Sprintf(
		"# Corporate internal split-tunnel VPN\ninet %s %s NONE\nwgkey %s\n%s\nup\n",
		inetIP, inetMask, privKey, strings.Join(peerParts, " "),
	)
}
