// Package canary seeds simulation-accurate Canarytoken decoys into honeypot
// persona base filesystems without modifying the underlying OS base images or
// triggering attacker-sample capture hooks.
package canary

import (
	"fmt"
	"html"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
)

const (
	webBugAssetFilename = "webbug.url"
	webBugFilename      = "Internal-Access-Roster.html"
)

var defaultDocMTime = time.Date(2026, 11, 18, 16, 42, 0, 0, time.UTC)

type docTarget struct {
	dir   string
	owner string
	group string
}

// webBugTargets maps each modern workstation/server persona to its realistic
// Documents directories. Retro/appliance personas (OpenWrt, NetBSD/vax, Plan 9,
// OpenVMS, ULTRIX) intentionally omit HTML web-bug documents.
var webBugTargets = map[string][]docTarget{
	"windows11": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/Documents", owner: "ops", group: "Administrators"},
	},
	"windows-xp": {
		{dir: "/C/Documents and Settings/Administrator/My Documents", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Documents and Settings/ops/My Documents", owner: "ops", group: "Administrators"},
	},
	"windows-server-2022": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/Documents", owner: "ops", group: "Administrators"},
	},
	"windows-server-2025": {
		{dir: "/C/Users/Administrator/Documents", owner: "Administrator", group: "Administrators"},
		{dir: "/C/Users/ops/Documents", owner: "ops", group: "Administrators"},
	},
	"windows-311": {
		{dir: "/C/DOCS", owner: "user", group: "WORKGROUP"},
	},
	"windows-95": {
		{dir: "/C/My Documents", owner: "user", group: "WORKGROUP"},
	},
	"windows-nt-351": {
		{dir: "/C/users/default", owner: "Administrator", group: "Administrators"},
	},
	"windows-nt-40": {
		{dir: "/C/WINNT/Profiles/Administrator/Personal", owner: "Administrator", group: "Administrators"},
	},
	"haiku": {
		{dir: "/boot/home/Documents", owner: "user", group: "root"},
	},
	"ubuntu-amd64": {
		{dir: "/home/ubuntu/Documents", owner: "ubuntu", group: "ubuntu"},
		{dir: "/home/mlops/Documents", owner: "mlops", group: "mlops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"fedora": {
		{dir: "/home/fedora/Documents", owner: "fedora", group: "fedora"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"openeuler-loongarch": {
		{dir: "/home/openeuler/Documents", owner: "openeuler", group: "openeuler"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"opensuse-leap": {
		{dir: "/home/suse/Documents", owner: "suse", group: "users"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"almalinux-ua": {
		{dir: "/home/alma/Documents", owner: "alma", group: "alma"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"astra-linux": {
		{dir: "/home/astra/Documents", owner: "astra", group: "astra"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"redstar": {
		{dir: "/home/kcc/Documents", owner: "kcc", group: "kcc"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"debian-riscv": {
		{dir: "/home/debian/Documents", owner: "debian", group: "debian"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"raspios": {
		{dir: "/home/pi/Documents", owner: "pi", group: "pi"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"dragonflybsd": {
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "wheel"},
	},
	"hurd": {
		{dir: "/home/gnu/Documents", owner: "gnu", group: "gnu"},
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"unixware": {
		{dir: "/home/ops/Documents", owner: "ops", group: "other"},
	},
	"freebsd-amd64": {
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "wheel"},
	},
	"openbsd-arm64": {
		{dir: "/home/ops/Documents", owner: "ops", group: "ops"},
		{dir: "/root/Documents", owner: "root", group: "wheel"},
	},
	"solaris11": {
		{dir: "/export/home/jwalsh/Documents", owner: "jwalsh", group: "staff"},
		{dir: "/root/Documents", owner: "root", group: "root"},
	},
	"arcaos": {
		{dir: "/home/operator/Documents", owner: "operator", group: "users"},
		{dir: "/home/jkrueger/Documents", owner: "jkrueger", group: "users"},
	},
	"aix": {
		{dir: "/home/ops/Documents", owner: "ops", group: "staff"},
		{dir: "/root/Documents", owner: "root", group: "system"},
	},
}

// SeedBase returns a derived vfs.Base for info containing OS-appropriate
// Canarytoken decoys. If info.Base is nil or no decoys apply to info.Name,
// info.Base is returned unchanged.
func SeedBase(info env.Info) *vfs.Base {
	if info.Base == nil {
		return nil
	}
	extra := make(map[string]*vfs.Node)
	addWebBugDocs(extra, info)
	addWordCanary(extra, info)
	addPDFCanary(extra, info)
	addDNSDecoys(extra, info)
	addMySQLDumps(extra, info)
	addWireGuardConfigs(extra, info)
	addKubeconfigs(extra, info)
	addWebDAVDecoys(extra, info)
	if len(extra) == 0 {
		return info.Base
	}
	seeded, err := info.Base.WithNodes(extra)
	if err != nil {
		klog.Errorf("canary seed base for %q: %v", info.Name, err)
		return info.Base
	}
	return seeded
}

func addWebBugDocs(dst map[string]*vfs.Node, info env.Info) {
	targets := webBugTargets[info.Name]
	if len(targets) == 0 {
		return
	}
	webBugURL := loadTextLine(webBugAssetFilename)
	if webBugURL == "" {
		return
	}
	body := renderConfidentialHTML(info, webBugURL)
	for _, t := range targets {
		p := t.dir + "/" + webBugFilename
		dst[p] = &vfs.Node{
			Mode:  0o644,
			Owner: t.owner,
			Group: t.group,
			MTime: defaultDocMTime,
			Data:  body,
			Size:  int64(len(body)),
		}
	}
}

func renderConfidentialHTML(info env.Info, webBugURL string) []byte {
	host := info.Hostname
	if host == "" {
		host = "internal-host"
	}
	osName := info.OSDisplayName
	if osName == "" {
		osName = "Internal Server"
	}
	ip := info.IPv4
	if ip == "" {
		ip = "10.24.8.14"
	}
	escHost := html.EscapeString(host)
	escOS := html.EscapeString(osName)
	escIP := html.EscapeString(ip)
	escBug := html.EscapeString(webBugURL)

	doc := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CONFIDENTIAL - Q4 Infrastructure &amp; VPN Access Roster (%s)</title>
  <link rel="stylesheet" href="%s">
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      margin: 2rem auto; max-width: 820px; color: #1f2937; line-height: 1.5;
    }
    .banner { background: #7f1d1d; color: #fff; padding: 0.6rem 1rem; font-weight: 600; letter-spacing: 0.04em; border-radius: 4px; }
    h1 { margin-top: 1.25rem; font-size: 1.45rem; }
    .meta { color: #4b5563; font-size: 0.9rem; margin-bottom: 1.25rem; }
    table { width: 100%%; border-collapse: collapse; margin: 1rem 0; font-size: 0.92rem; }
    th, td { border: 1px solid #d1d5db; padding: 0.5rem 0.7rem; text-align: left; }
    th { background: #f3f4f6; }
    code { background: #f3f4f6; padding: 0.1rem 0.35rem; border-radius: 3px; }
    footer { margin-top: 2rem; font-size: 0.85rem; color: #6b7280; border-top: 1px solid #e5e7eb; padding-top: 0.75rem; }
  </style>
</head>
<body>
  <div class="banner">INTERNAL USE ONLY &mdash; CONFIDENTIAL INFRASTRUCTURE &amp; ACCESS ROSTER</div>
  <h1>Q4 Production Jump Hosts, VPN &amp; Break-Glass Contacts</h1>
  <div class="meta">Exported from Internal Ops Wiki &middot; Host: <code>%s</code> (%s / %s) &middot; Revision 2026-11-18</div>

  <p>Do not distribute outside the Infrastructure &amp; Treasury Operations team.
  All bastion sessions are logged to the central SIEM. Rotate break-glass tokens at the end of each quarter.</p>

  <table>
    <thead>
      <tr>
        <th>Environment</th>
        <th>Endpoint / Host</th>
        <th>Service Account</th>
        <th>Notes</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>Primary Host</td>
        <td><code>%s</code> (<code>%s</code>)</td>
        <td><code>ops</code></td>
        <td>Local management &amp; backup staging</td>
      </tr>
      <tr>
        <td>Corp WireGuard VPN</td>
        <td><code>vpn-gw1.corp.internal:51820</code></td>
        <td><code>netops-ro</code></td>
        <td>Split-tunnel 10.24.0.0/16 &amp; 172.20.0.0/16</td>
      </tr>
      <tr>
        <td>Treasury DB Replica</td>
        <td><code>pg-ledger01.corp.internal:5432</code></td>
        <td><code>svc_ledger_ro</code></td>
        <td>Nightly reconciliation snapshots (encrypted)</td>
      </tr>
      <tr>
        <td>Artifact &amp; Release Vault</td>
        <td><code>vault.corp.internal:8200</code></td>
        <td><code>ci-release</code></td>
        <td>Requires hardware token approval for prod signing</td>
      </tr>
    </tbody>
  </table>

  <p>If your credentials have expired or you need emergency elevation during an outage,
  verify your ticket status with the <a href="%s">IT Security &amp; Access Desk</a>.</p>

  <img src="%s" width="1" height="1" alt="" style="position:absolute;left:-9999px">
  <footer>Classification: Confidential &middot; Document ID: OPS-ACCESS-2026-Q4 &middot; Contact: <a href="%s">Access Support Portal</a></footer>
</body>
</html>
`, escHost, escBug, escHost, escOS, escIP, escHost, escIP, escBug, escBug, escBug)
	return []byte(doc)
}
