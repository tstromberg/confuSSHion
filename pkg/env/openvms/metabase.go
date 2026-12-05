package openvms

import (
	"context"
	"io"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// javaSetup is the VSI OpenJDK 17 procedure that defines the java command.
const javaSetup = "/SYS$COMMON/OPENJDK$17/COM/OPENJDK$17_SETUP.COM"

// metabaseUser is the account the detached METABASE process runs under.
var metabaseUser = env.User{Name: "METABASE", Group: "METABASE", Home: "/DSA0/METABASE", Shell: "DCL", UID: 300, GID: 300}

// addMetabase installs Metabase on VSI OpenJDK 17 as a detached process
// started at boot, with its own UAF account.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.Users = append(e.Users, metabaseUser)
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(2*time.Minute + 14*time.Second),
		Hostname: strings.ToLower(e.Config.Hostname),
		User:     metabaseUser.Name,
		Group:    metabaseUser.Group,
		UID:      metabaseUser.UID,
		GID:      metabaseUser.GID,
		Dir:      metabaseUser.Home,
		Java:     "/SYS$COMMON/OPENJDK$17/BIN/JAVA$JAVA.EXE",
		JavaVersion: "openjdk version \"17.0.17\" 2025-10-21\n" +
			"OpenJDK Runtime Environment (build 17.0.17+0-VSI)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.17+0-VSI, mixed mode)",
		ConfigFile: "/DSA0/METABASE/METABASE_ENV.COM",
		LogFile:    "/DSA0/METABASE/METABASE.LOG",
		PID:        0x2020012C,
		Init:       metabase.OpenVMSStartup,
	})
	installed := e.BootTime.AddDate(0, 0, -96)
	e.mb.Seed(nodes, installed)

	setup := "$! VSI OpenJDK 17 for OpenVMS x86-64: define the java command\r\n" +
		"$ DEFINE/NOLOG JAVA$JAVA_HOME SYS$COMMON:[OPENJDK$17]\r\n" +
		"$ java :== $SYS$COMMON:[OPENJDK$17.BIN]JAVA$JAVA.EXE\r\n$ EXIT\r\n"
	nodes[path.Dir(javaSetup)] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "SYSTEM", Group: "SYSTEM", MTime: installed, Size: 512}
	nodes[javaSetup] = &vfs.Node{Mode: 0o644, Owner: "SYSTEM", Group: "SYSTEM", MTime: installed, Data: []byte(setup), Size: int64(len(setup))}
	if n, ok := nodes["/SYS$SYSROOT/SYSMGR/SYLOGIN.COM"]; ok {
		text := env.ReadNodeText(n)
		if i := strings.LastIndex(text, "$ EXIT"); i >= 0 {
			text = text[:i] + "$ @SYS$COMMON:[OPENJDK$17.COM]OPENJDK$17_SETUP.COM\r\n" + text[i:]
			c := *n
			c.Data, c.Size, c.Source = []byte(text), int64(len(text)), nil
			nodes["/SYS$SYSROOT/SYSMGR/SYLOGIN.COM"] = &c
		}
	}
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mb.Sites() }

func (e *Env) transfer() solaris11.TransferConfig {
	host := strings.ToLower(e.Config.Hostname)
	return solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		Sites:      e.WebSites(),
		LocalHosts: []string{host, host + "." + strings.ToLower(e.Config.Domain), e.Config.IPv4},
	}
}

// download fetches rawURL, answering requests for this node from the local
// Metabase rather than the network.
func (e *Env) download(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return e.transfer().Get(ctx, rawURL, u, userAgent)
}

// offline reports whether rawURL cannot be fetched: there is no network and
// it does not name this node.
func (e *Env) offline(rawURL string) bool {
	if e.Fetcher != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	return err != nil || !e.transfer().IsLocal(u.Hostname())
}

// cmdJava is the java foreign command defined by the OpenJDK setup
// procedure that SYLOGIN.COM runs.
func (s *dclSession) cmdJava(args []string, stdout, stderr io.Writer) int {
	mb := s.env.mb
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-version", "-showversion":
			wprint(stderr, strings.ReplaceAll(mb.JavaVersion, "\n", "\r\n")+"\r\n")
			return 0
		case "--version":
			wprint(stdout, strings.ReplaceAll(strings.Replace(mb.JavaVersion, ` version "`, " ", 1), "\n", "\r\n")+"\r\n")
			return 0
		case "-jar":
			wprintf(stderr, "ERROR metabase.server :: Failed to start embedded Jetty webserver\r\n"+
				"java.io.IOException: Failed to bind to 0.0.0.0/0.0.0.0:%d\r\n"+
				"Caused by: java.net.BindException: address already in use\r\n", metabase.HTTPPort)
			return 1
		}
	}
	wprint(stderr, "Usage: java [options] <mainclass> [args...]\r\n           (to execute a class)\r\n"+
		"   or  java [options] -jar <jarfile> [args...]\r\n           (to execute a jar file)\r\n")
	return 1
}
