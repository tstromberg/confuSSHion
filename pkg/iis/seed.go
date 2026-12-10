package iis

import (
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Seed populates the persona's VFS with authentic IIS 10.0, ASP.NET 4.x,
// inetpub, inetsrv, and WinSxS aspnet_webadmin files.
func (a *App) Seed(nodes map[string]*vfs.Node, mtime time.Time) {
	files := webapp.Files{
		Nodes: nodes,
		Owner: "SYSTEM",
		Group: "Administrators",
		MTime: mtime,
	}

	// Web root and default IIS assets.
	files.File(webapp.VFSPath(a.DocRoot+`\iisstart.htm`), "SYSTEM", "Administrators", 0o664, a.defaultPage())
	files.File(webapp.VFSPath(a.DocRoot+`\iisstart.png`), "SYSTEM", "Administrators", 0o644, string(iisStartPNG))
	files.File(webapp.VFSPath(a.DocRoot+`\web.config`), "SYSTEM", "Administrators", 0o640, defaultWebConfig)
	a.seedLeaks(&files)

	// IIS W3C log file and application pool config.
	logDate := a.Started.UTC().Format("060102")
	logHeader := fmt.Sprintf("#Software: Microsoft Internet Information Services 10.0\r\n"+
		"#Version: 1.0\r\n"+
		"#Date: %s\r\n"+
		"#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "+
		"cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n",
		a.Started.UTC().Format("2006-01-02 15:04:05"))
	files.File(webapp.VFSPath(a.LogDir+`\u_ex`+logDate+`.log`), "SYSTEM", "Administrators", 0o644, logHeader)
	files.File(
		webapp.VFSPath(`C:\inetpub\temp\apppools\`+a.AppPool+`\`+a.AppPool+`.config`),
		"SYSTEM", "Administrators", 0o640,
		strings.ReplaceAll(applicationHostConfig, "__APPPOOL__", a.AppPool),
	)

	// IIS binaries and master configuration under System32\inetsrv.
	files.Synthetic(webapp.VFSPath(DefaultWorkerExe), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 48_640)
	files.Synthetic(webapp.VFSPath(`C:\Windows\System32\inetsrv\appcmd.exe`), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 198_144)
	files.File(
		webapp.VFSPath(`C:\Windows\System32\inetsrv\config\applicationHost.config`),
		"SYSTEM", "Administrators", 0o640,
		strings.ReplaceAll(applicationHostConfig, "__APPPOOL__", a.AppPool),
	)

	// Classic .NET Framework 4.0.30319 runtime, compilers, and ASP.NET temp dir.
	const fxDir = `C:\Windows\Microsoft.NET\Framework64\v4.0.30319`
	files.Synthetic(webapp.VFSPath(fxDir+`\vbc.exe`), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 62_976)
	files.Synthetic(webapp.VFSPath(fxDir+`\csc.exe`), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 61_440)
	files.Synthetic(webapp.VFSPath(fxDir+`\aspnet_filter.dll`), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 46_592)
	files.Synthetic(webapp.VFSPath(fxDir+`\webengine4.dll`), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 581_120)
	files.Dir(webapp.VFSPath(fxDir+`\Temporary ASP.NET Files\root`), a.User, "IIS_IUSRS", 0o775)

	// Stock WinSxS aspnet_webadmin default.aspx targeted by NemesIIS scanners.
	files.File(
		webapp.VFSPath(DefaultWinSxSWebAdmin+`\default.aspx`),
		"SYSTEM", "Administrators", 0o644,
		"<%@ page inherits=\"System.Web.Administration.WebAdminPage\" %>\r\n<html><body>ASP.NET Web Site Administration Tool</body></html>\r\n",
	)
}

const defaultWebConfig = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <sessionState cookieless="AutoDetect" />
  </system.web>
  <system.webServer>
    <defaultDocument>
      <files>
        <clear />
        <add value="Default.htm" />
        <add value="Default.asp" />
        <add value="index.htm" />
        <add value="index.html" />
        <add value="iisstart.htm" />
        <add value="default.aspx" />
      </files>
    </defaultDocument>
  </system.webServer>
</configuration>
`

const applicationHostConfig = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="__APPPOOL__" autoStart="true" managedRuntimeVersion="v4.0" managedPipelineMode="Integrated">
        <processModel identityType="ApplicationPoolIdentity" />
      </add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1" serverAutoStart="true">
        <application path="/" applicationPool="__APPPOOL__">
          <virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>
`
