package windows11

import (
	"context"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Process IDs of the WinSW service wrapper and the JVM it starts.
const metabaseWrapperPID = 3316

// systemUser is the LocalSystem account services run as. It is a built-in
// principal rather than a local account, so `net user` does not list it.
var systemUser = env.User{
	Name: "SYSTEM", Group: "Administrators", GECOS: "Local System",
	Home: "/C/Windows/System32/config/systemprofile", Shell: `C:\Windows\System32\cmd.exe`, UID: 18, GID: 544,
}

// addMetabase installs Metabase as a WinSW-wrapped service running as
// LocalSystem on Eclipse Temurin 17.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(63 * time.Second),
		Hostname: e.Config.Hostname,
		User:     systemUser.Name,
		Group:    systemUser.Group,
		Dir:      `C:\metabase`,
		Java:     `C:\Program Files\Eclipse Adoptium\jdk-17.0.13.11-hotspot\bin\java.exe`,
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: `C:\metabase\metabase.env`,
		LogFile:    `C:\metabase\logs\metabase.log`,
		PID:        3348,
		Init:       metabase.WindowsService,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -52))
	for _, d := range []string{"/C/Windows/System32/config", systemUser.Home} {
		if _, ok := nodes[d]; !ok {
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o700, Owner: "SYSTEM", Group: "Administrators", MTime: e.BootTime, Size: 0}
		}
	}
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }

func (e *Env) transfer() solaris11.TransferConfig {
	return solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		Sites:      e.WebSites(),
		LocalHosts: []string{strings.ToLower(e.Config.Hostname), strings.ToLower(e.Config.Hostname + "." + e.Config.Domain), e.Config.IPv4},
	}
}

// download fetches rawURL, answering requests for this machine from the
// local Metabase rather than the network.
func (e *Env) download(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return e.transfer().Get(ctx, rawURL, u, userAgent)
}

// offline reports whether rawURL cannot be fetched: there is no network and
// it does not name this machine.
func (e *Env) offline(rawURL string) bool {
	if e.Fetcher != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	return err != nil || !e.transfer().IsLocal(u.Hostname())
}

// cmdJava is java.exe from the Temurin JDK on PATH.
func (s *cmdSession) cmdJava(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		switch a {
		case "-version", "-showversion":
			wprint(stderr, strings.ReplaceAll(s.env.mb.JavaVersion, "\n", "\r\n")+"\r\n")
			return 0
		case "--version":
			wprint(stdout, strings.ReplaceAll(strings.Replace(s.env.mb.JavaVersion, ` version "`, " ", 1), "\n", "\r\n")+"\r\n")
			return 0
		case "-jar":
			wprintf(stderr, "ERROR metabase.server :: Failed to start embedded Jetty webserver\r\n"+
				"java.io.IOException: Failed to bind to 0.0.0.0/0.0.0.0:%d\r\n"+
				"Caused by: java.net.BindException: Address already in use: bind\r\n", metabase.HTTPPort)
			return 1
		}
	}
	wprint(stderr, "Usage: java [options] <mainclass> [args...]\r\n           (to execute a class)\r\n"+
		"   or  java [options] -jar <jarfile> [args...]\r\n           (to execute a jar file)\r\n")
	return 1
}
