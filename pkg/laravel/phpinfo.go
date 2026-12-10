package laravel

import (
	"fmt"
	"html"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leak"
)

// phpinfoScript is the phpinfo.php someone left in the project directory.
const phpinfoScript = "<?php phpinfo(); ?>\n"

// rootWebConfig is the web.config of a project whose directory, not public/,
// is the IIS site's root: URL Rewrite sends what is neither file nor
// directory to public/index.php, and the wildcard MIME map someone added so
// the static file handler would stop answering 404.3 serves every file,
// .env included. The ".*" spelling is from memory.
const rootWebConfig = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <rewrite>
      <rules>
        <rule name="Laravel" stopProcessing="true">
          <match url="^" ignoreCase="false" />
          <conditions>
            <add input="{REQUEST_FILENAME}" matchType="IsDirectory" ignoreCase="false" negate="true" />
            <add input="{REQUEST_FILENAME}" matchType="IsFile" ignoreCase="false" negate="true" />
          </conditions>
          <action type="Rewrite" url="public/index.php" />
        </rule>
      </rules>
    </rewrite>
    <staticContent>
      <mimeMap fileExtension=".*" mimeType="application/octet-stream" />
    </staticContent>
  </system.webServer>
</configuration>
`

// publicWebConfig is the web.config Laravel ships in public/, as recalled.
const publicWebConfig = `<!--
    Rewrites requires Microsoft URL Rewrite Module for IIS
    Download: https://www.iis.net/downloads/microsoft/url-rewrite
    Debug Help: https://docs.microsoft.com/en-us/iis/extensions/url-rewrite-module/using-failed-request-tracing-to-trace-rewrite-rules
-->
<configuration>
  <system.webServer>
    <rewrite>
      <rules>
        <rule name="Imported Rule 1" stopProcessing="true">
          <match url="^(.*)/$" ignoreCase="false" />
          <conditions>
            <add input="{REQUEST_FILENAME}" matchType="IsDirectory" ignoreCase="false" negate="true" />
          </conditions>
          <action type="Redirect" redirectType="Permanent" url="/{R:1}" />
        </rule>
        <rule name="Imported Rule 2" stopProcessing="true">
          <match url="^" ignoreCase="false" />
          <conditions>
            <add input="{REQUEST_FILENAME}" matchType="IsDirectory" ignoreCase="false" negate="true" />
            <add input="{REQUEST_FILENAME}" matchType="IsFile" ignoreCase="false" negate="true" />
          </conditions>
          <action type="Rewrite" url="index.php" />
        </rule>
      </rules>
    </rewrite>
  </system.webServer>
</configuration>
`

// phpIni is the php.ini PHP loads, trimmed to the directives an
// administrator set, with the Windows build's FastCGI and extension lines.
func (a *App) phpIni() string {
	s := "[PHP]\nengine = On\nshort_open_tag = Off\nprecision = 14\noutput_buffering = 4096\n" +
		"zlib.output_compression = Off\nserialize_precision = -1\ndisable_functions =\ndisable_classes =\n" +
		"zend.enable_gc = On\nexpose_php = On\nmax_execution_time = 30\nmax_input_time = 60\nmemory_limit = 128M\n" +
		"error_reporting = E_ALL & ~E_DEPRECATED & ~E_STRICT\ndisplay_errors = Off\ndisplay_startup_errors = Off\n" +
		"log_errors = On\npost_max_size = 8M\ndefault_charset = \"UTF-8\"\nfile_uploads = On\n" +
		"upload_max_filesize = 2M\nmax_file_uploads = 20\nallow_url_fopen = On\nallow_url_include = Off\n" +
		"default_socket_timeout = 60\n"
	if a.IIS {
		s += "extension_dir = \"ext\"\ncgi.force_redirect = 0\ncgi.fix_pathinfo = 1\nfastcgi.impersonate = 1\n" +
			"extension=curl\nextension=mbstring\nextension=openssl\nextension=pdo_pgsql\nextension=pgsql\n"
		return strings.ReplaceAll(s, "\n", "\r\n")
	}
	return s
}

// phpinfo renders phpinfo() as r's visitor sees it. The environment PHP
// runs with, set in IIS's FastCGI settings or the PHP-FPM pool, carries the
// database password: a credential issued to this visitor.
func (a *App) phpinfo(r *http.Request) string {
	host := requestHost(r)
	env := a.phpEnv(host, leak.Token(remoteIP(r), leak.KindPHPInfo, time.Now()))

	var page strings.Builder
	// row prints k as given, escaped already if need be, as PHP prints
	// $_SERVER['NAME'] with its quotes, and v escaped.
	row := func(k, v string) {
		if v == "" {
			v = "<i>no value</i>"
		} else {
			v = html.EscapeString(v)
		}
		fmt.Fprintf(&page, "<tr><td class=\"e\">%s </td><td class=\"v\">%s </td></tr>\n", k, v)
	}
	directive := func(k, v string) {
		ev := html.EscapeString(v)
		if v == "" {
			ev = "<i>no value</i>"
		}
		fmt.Fprintf(&page, "<tr><td class=\"e\">%s</td><td class=\"v\">%s</td><td class=\"v\">%s</td></tr>\n", k, ev, ev)
	}

	page.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n" +
		"<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n<style type=\"text/css\">\n" + phpinfoCSS + "</style>\n")
	fmt.Fprintf(&page, "<title>PHP %s - phpinfo()</title>"+
		"<meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n", a.PHPVersion)
	fmt.Fprintf(&page, "<body><div class=\"center\">\n<table>\n<tr class=\"h\"><td>\n"+
		"<h1 class=\"p\">PHP Version %s</h1>\n</td></tr>\n</table>\n<table>\n", a.PHPVersion)
	iniDir := path.Dir(strings.ReplaceAll(a.PHPIni, `\`, "/"))
	row("System", a.System)
	if a.IIS {
		// The windows.php.net 8.3 NTS x64 build. Its date is unverified.
		row("Build Date", "Nov 19 2024 23:39:17")
		row("Build System", "Microsoft Windows Server 2019 Datacenter [10.0.17763]")
		row("Compiler", "Visual C++ 2019")
		row("Architecture", "x64")
		row("Server API", "CGI/FastCGI")
		row("Virtual Directory Support", "disabled")
		row("Configuration File (php.ini) Path", "")
		row("Loaded Configuration File", a.PHPIni)
		row("Scan this dir for additional .ini files", "(none)")
		row("Additional .ini files parsed", "(none)")
	} else {
		// Ubuntu 24.04's php8.3-fpm. Its build date is unverified.
		row("Build Date", "Mar 19 2025 10:08:38")
		row("Build System", "Linux")
		row("Build Provider", "Ubuntu")
		row("Server API", "FPM/FastCGI")
		row("Virtual Directory Support", "disabled")
		row("Configuration File (php.ini) Path", iniDir)
		row("Loaded Configuration File", a.PHPIni)
		row("Scan this dir for additional .ini files", iniDir+"/conf.d")
		var parsed []string
		for _, f := range []string{
			"10-opcache.ini", "10-pdo.ini", "15-xml.ini", "20-curl.ini",
			"20-mbstring.ini", "20-pdo_pgsql.ini", "20-pgsql.ini", "20-redis.ini",
		} {
			parsed = append(parsed, iniDir+"/conf.d/"+f)
		}
		row("Additional .ini files parsed", strings.Join(parsed, ",\n"))
	}
	build := "API20230831,NTS"
	if a.IIS {
		build += ",VS16"
	}
	row("PHP API", "20230831")
	row("PHP Extension", "20230831")
	row("Zend Extension", "420230831")
	row("Zend Extension Build", "API4"+strings.TrimPrefix(build, "API"))
	row("PHP Extension Build", build)
	row("Debug Build", "no")
	row("Thread Safety", "disabled")
	row("Zend Memory Manager", "enabled")
	row("Zend Multibyte Support", "provided by mbstring")
	row("IPv6 Support", "enabled")
	row("Registered PHP Streams", "https, ftps, compress.zlib, php, file, glob, data, http, ftp, phar")
	page.WriteString("</table>\n<h2>Configuration</h2>\n<h2><a name=\"module_core\">Core</a></h2>\n<table>\n" +
		"<tr class=\"h\"><th>Directive</th><th>Local Value</th><th>Master Value</th></tr>\n")
	for _, d := range [][2]string{
		{"allow_url_fopen", "On"},
		{"allow_url_include", "Off"},
		{"disable_classes", ""},
		{"disable_functions", ""},
		{"display_errors", "Off"},
		{"display_startup_errors", "Off"},
		{"doc_root", ""},
		{"expose_php", "On"},
		{"file_uploads", "On"},
		{"log_errors", "On"},
		{"max_execution_time", "30"},
		{"max_input_time", "60"},
		{"memory_limit", "128M"},
		{"open_basedir", ""},
		{"post_max_size", "8M"},
		{"short_open_tag", "Off"},
		{"upload_max_filesize", "2M"},
		{"upload_tmp_dir", ""},
	} {
		directive(d[0], d[1])
	}
	page.WriteString("</table>\n<h2>Environment</h2>\n<table>\n<tr class=\"h\"><th>Variable</th><th>Value</th></tr>\n")
	for _, kv := range env {
		row(kv[0], kv[1])
	}
	page.WriteString("</table>\n<h2>PHP Variables</h2>\n<table>\n<tr class=\"h\"><th>Variable</th><th>Value</th></tr>\n")
	for _, kv := range append(env, a.serverVars(r, host)...) {
		row("$_SERVER['"+html.EscapeString(kv[0])+"']", kv[1])
	}
	page.WriteString("</table>\n</div></body></html>")
	return page.String()
}

// phpEnv is the environment PHP runs with: the FastCGI or pool settings,
// carrying the database password, then the worker's own.
func (a *App) phpEnv(host, password string) [][2]string {
	var env [][2]string
	if a.IIS {
		pool := a.User
		env = append(env,
			[2]string{"ALLUSERSPROFILE", `C:\ProgramData`},
			[2]string{"APP_POOL_CONFIG", `C:\inetpub\temp\apppools\` + pool + `\` + pool + ".config"},
			[2]string{"APP_POOL_ID", pool},
			[2]string{"COMPUTERNAME", strings.ToUpper(a.Hostname)},
			[2]string{"ComSpec", `C:\Windows\system32\cmd.exe`},
			[2]string{"OS", "Windows_NT"},
			[2]string{"PATH", `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;` +
				strings.TrimSuffix(a.FPMBin, `\php-cgi.exe`)},
			[2]string{"PHP_FCGI_MAX_REQUESTS", "10000"},
			[2]string{"PROCESSOR_ARCHITECTURE", "AMD64"},
			[2]string{"SystemRoot", `C:\Windows`},
			[2]string{"TEMP", `C:\Windows\TEMP`},
			[2]string{"USERPROFILE", `C:\Windows\system32\config\systemprofile`},
		)
	} else {
		env = append(env,
			[2]string{"PATH", "/usr/local/bin:/usr/bin:/bin"},
			[2]string{"USER", a.User},
			[2]string{"HOME", "/var/www"},
		)
	}
	env = append(env, [2]string{"APP_ENV", "production"})
	if a.DBPort > 0 {
		env = append(env,
			[2]string{"DB_CONNECTION", "pgsql"},
			[2]string{"DB_HOST", host},
			[2]string{"DB_PORT", strconv.Itoa(a.DBPort)},
			[2]string{"DB_DATABASE", a.AppName},
			[2]string{"DB_USERNAME", "postgres"},
			[2]string{"DB_PASSWORD", password},
		)
	}
	return env
}

// serverVars are the request's CGI variables, as $_SERVER holds them.
func (a *App) serverVars(r *http.Request, host string) [][2]string {
	port, scheme := "80", "http"
	if r.TLS != nil {
		port, scheme = "443", "https"
	}
	script := a.native(strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/"))
	software := a.ServerHeader
	if a.IIS {
		software = "Microsoft-IIS/10.0"
	}
	vars := [][2]string{
		{"HTTP_HOST", r.Host},
		{"HTTP_USER_AGENT", r.UserAgent()},
		{"SCRIPT_FILENAME", script},
		{"REDIRECT_STATUS", "200"},
		{"SERVER_NAME", host},
		{"SERVER_PORT", port},
		{"REMOTE_ADDR", remoteIP(r)},
		{"SERVER_SOFTWARE", software},
		{"GATEWAY_INTERFACE", "CGI/1.1"},
		{"REQUEST_SCHEME", scheme},
		{"SERVER_PROTOCOL", r.Proto},
		{"DOCUMENT_ROOT", a.root()},
		{"REQUEST_URI", r.URL.RequestURI()},
		{"SCRIPT_NAME", r.URL.Path},
		{"REQUEST_METHOD", r.Method},
		{"QUERY_STRING", r.URL.RawQuery},
		{"PHP_SELF", r.URL.Path},
		{"REQUEST_TIME", strconv.FormatInt(time.Now().Unix(), 10)},
	}
	if a.IIS {
		vars = append(vars, [2]string{"APPL_PHYSICAL_PATH", a.root() + `\`}, [2]string{"INSTANCE_ID", "1"})
	}
	return vars
}

// phpinfoCSS is the style sheet PHP 8 puts in phpinfo()'s head.
const phpinfoCSS = `body {background-color: #fff; color: #222; font-family: sans-serif;}
pre {margin: 0; font-family: monospace;}
a:link {color: #009; text-decoration: none; background-color: #fff;}
a:hover {text-decoration: underline;}
table {border-collapse: collapse; border: 0; width: 934px; box-shadow: 1px 2px 3px rgba(0, 0, 0, 0.2);}
.center {text-align: center;}
.center table {margin: 1em auto; text-align: left;}
.center th {text-align: center !important;}
td, th {border: 1px solid #666; font-size: 75%; vertical-align: baseline; padding: 4px 5px;}
th {position: sticky; top: 0; background: inherit;}
h1 {font-size: 150%;}
h2 {font-size: 125%;}
h2 a:link, h2 a:visited{color: inherit; background: inherit;}
.p {text-align: left;}
.e {background-color: #ccf; width: 300px; font-weight: bold;}
.h {background-color: #99c; font-weight: bold;}
.v {background-color: #ddd; max-width: 300px; overflow-x: auto; word-wrap: break-word;}
.v i {color: #999;}
img {float: right; border: 0;}
hr {width: 934px; background-color: #ccc; border: 0; height: 1px;}
`
