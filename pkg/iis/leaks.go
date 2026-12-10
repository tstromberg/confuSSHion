package iis

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Leaks describes files an administrator left in the web root that name
// this machine's own services, with credentials issued by package leak:
// a site backup whose web.config holds the database connection string and
// deployment account, and a sync tool's config.json.
type Leaks struct {
	AppName    string // the backed-up site's name, such as "intranet"
	DeployUser string // the Windows account the backup names for deployment
	DBPort     int    // PostgreSQL's port
}

// Leaked file names in the web root, with the leak each one is.
var leakKinds = map[string]leak.Kind{
	"backup.zip":  leak.KindWebConfig,
	"config.json": leak.KindSPAConfig,
}

func (a *App) webConfig(host, password string) string {
	l := a.Leaks
	return `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="DefaultConnection" connectionString="Host=` + host + `;Port=` + strconv.Itoa(l.DBPort) + `;Database=` + l.AppName +
		`;Username=postgres;Password=` + password + `" providerName="Npgsql" />
  </connectionStrings>
  <appSettings>
    <add key="webpages:Version" value="3.0.0.0" />
    <add key="DeployHost" value="` + host + `" />
    <add key="DeployUser" value="` + l.DeployUser + `" />
    <add key="DeployPassword" value="` + password + `" />
  </appSettings>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <customErrors mode="RemoteOnly" />
  </system.web>
</configuration>
`
}

func (a *App) syncConfig(host, password string) string {
	l := a.Leaks
	return fmt.Sprintf(`{
  "environment": "production",
  "site": %q,
  "database": {
    "host": %q,
    "port": %d,
    "name": %q,
    "user": "postgres",
    "password": %q
  },
  "sync": {
    "protocol": "sftp",
    "host": %q,
    "port": 22,
    "user": %q,
    "password": %q,
    "remotePath": "C:/inetpub/wwwroot"
  }
}
`, l.AppName, host, l.DBPort, l.AppName, password, host, l.DeployUser, password)
}

// leakFile returns the leaked file name in the web root as served to a
// visitor who reached host, with password as every secret.
func (a *App) leakFile(name, host, password string, modified time.Time) []byte {
	if name == "config.json" {
		return []byte(a.syncConfig(host, password))
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{
		{a.Leaks.AppName + "/Web.config", a.webConfig(host, password)},
		{a.Leaks.AppName + "/Default.aspx", `<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Default.aspx.cs" ` +
			`Inherits="` + a.Leaks.AppName + `._Default" %>` + "\r\n"},
		{a.Leaks.AppName + "/Global.asax", `<%@ Application Codebehind="Global.asax.cs" ` +
			`Inherits="` + a.Leaks.AppName + `.Global" Language="C#" %>` + "\r\n"},
	} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: modified})
		if err == nil {
			_, _ = w.Write([]byte(f.body)) //nolint:errcheck // writes to memory
		}
	}
	_ = zw.Close() //nolint:errcheck // writes to memory
	return buf.Bytes()
}

// seedLeaks writes the leaked files as they sit on disk, issued to no one.
func (a *App) seedLeaks(f *webapp.Files) {
	if a.Leaks == nil {
		return
	}
	for name := range leakKinds {
		f.File(webapp.VFSPath(a.DocRoot+`\`+name), f.Owner, f.Group, 0o644, string(a.seededLeak(name)))
	}
}

func (a *App) seededLeak(name string) []byte {
	return a.leakFile(name, strings.ToLower(a.Hostname), leak.Token("", leakKinds[name], a.Started), a.Started)
}

// serveLeak answers a request for a leaked file that is still as seeded,
// issuing a credential to this visitor. A file the visitor changed or
// removed is left to the web root.
func (a *App) serveLeak(r *http.Request, cleanPath string) (webapp.Response, bool) {
	name := strings.ToLower(strings.TrimPrefix(cleanPath, "/"))
	kind, ok := leakKinds[name]
	if a.Leaks == nil || !ok {
		return webapp.Response{}, false
	}
	data, err, hasFS := webapp.ReadFile(r, a.User, webapp.VFSPath(a.DocRoot)+"/"+name)
	if hasFS && (err != nil || !bytes.Equal(data, a.seededLeak(name))) {
		return webapp.Response{}, false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := r.RemoteAddr
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	ct := "application/json"
	if name == "backup.zip" {
		ct = "application/x-zip-compressed"
	}
	return a.staticResp(r, ct, a.leakFile(name, host, leak.Token(ip, kind, time.Now()), a.Started)), true
}
