// Package macos implements the MacOS workstation personality.
package macos

import (
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Config sets the hostname, network, and local role.
type Config = workstation.Config

const metabasePort = 3001

// Env exposes the release-specific workstation and its VFS.
type Env struct {
	*workstation.Env

	next  *nextjs.App
	maps  *metabase.App
	redis *redis.Instance
}

// New creates an isolated, lived-in installation of this operating system.
func New(nodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	profile := workstation.MacOS()
	mac := &Env{}
	e, err := workstation.NewWithSeed(nodes, cfg, &profile, mac.seedWeb)
	if err != nil {
		return nil, err
	}
	mac.Env = e
	return mac, nil
}

func (m *Env) seedWeb(e *workstation.Env, nodes map[string]*vfs.Node) {
	p := e.Profile
	started := e.BootTime.Add(72 * time.Second)
	m.next = nextjs.New(&nextjs.Install{
		Started: started, Hostname: e.Config.Hostname, Name: "studio-portal", Title: "Studio Scanner Dashboard",
		Dir: p.UserHome + "/Sites/studio-portal", LogFile: p.UserHome + "/Library/Logs/studio-portal.log",
		Node: "/usr/local/bin/node", NodeVersion: "v20.19.2", NodeMagic: p.Header,
		Comm: "node", PID: 602, Init: webapp.DarwinLaunchAgent,
		Account: webapp.Account{Name: p.User, Group: p.Group, UID: p.UID, GID: p.GID},
	})
	m.next.Seed(nodes, started.AddDate(0, 0, -35))
	m.maps = metabase.New(&metabase.Install{
		Started: started.Add(4 * time.Second), Hostname: e.Config.Hostname, User: p.User, Group: p.Group,
		Dir: p.UserHome + "/Sites/studio-metabase", UID: p.UID, GID: p.GID, Shell: p.Shell,
		Java: "/Library/Java/JavaVirtualMachines/temurin-11.jdk/Contents/Home/bin/java", JavaLink: "/usr/local/bin/java",
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15", JavaMagic: p.Header, PID: 615,
		ConfigFile: p.UserHome + "/Sites/studio-metabase/metabase.env",
		LogFile:    p.UserHome + "/Library/Logs/studio-metabase.log",
		Init:       webapp.DarwinLaunchAgent, HTTPPort: metabasePort,
	})
	m.maps.Seed(nodes, started.AddDate(0, 0, -48))
	m.addRedis(e, nodes, started.Add(-2*time.Second))
	p.Processes = slices.Clone(p.Processes)
	n, j, r := m.next.Daemon(), m.maps.Daemon(), m.redis.Daemons()[0]
	for _, d := range []*webapp.Daemon{&r, &n, &j} {
		p.Processes = append(p.Processes, workstation.Process{
			PID: d.PID, PPID: d.PPID, User: d.User, TTY: "??", Command: d.Args, Ports: d.Ports,
		})
	}
}

// WebSites returns the sites the web decoys serve.
func (m *Env) WebSites() []webapp.Site { return append(m.next.Sites(), m.maps.Sites()...) }

// NextJS returns the Next.js application this persona runs on port 3000.
func (m *Env) NextJS() *nextjs.App { return m.next }

// Metabase returns the Metabase server this persona runs.
func (m *Env) Metabase() *metabase.App { return m.maps }

// Commands returns the workstation's commands plus the decoys' runtimes.
func (m *Env) Commands() map[string]shell.Command {
	cmds := m.Env.Commands()
	cmds[m.next.Node] = m.next.NodeCommand()
	cmds[m.maps.Java] = m.maps.JavaCommand()
	return cmds
}
