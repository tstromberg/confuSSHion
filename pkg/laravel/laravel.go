// Package laravel simulates a Laravel 11 application deployed with its
// project directory, not public/, as the web root: files that exist there
// are served as they are (so /.env, /storage/logs/laravel.log and
// /.git/config leak), and every other path goes to public/index.php. It
// runs behind nginx and PHP-FPM, or, with Install.IIS, behind IIS, whose
// URL Rewrite and PHP FastCGI handler send it the requests IIS's static
// file handler does not answer. A phpinfo.php someone left beside it
// shows the environment its PHP runs with.
//
// The leaked files name this host's own services, with credentials issued
// by package leak, so whoever harvests them is led back to the decoy's SSH,
// PostgreSQL, Redis and Docker listeners, where their commands are recorded.
// Requests carrying session cookies are kept as artifacts for analysis.
package laravel

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/leftovers"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the Laravel framework release the application runs.
const Version = "11.31.0"

// Install describes one Laravel deployment on a persona.
type Install struct {
	Started      time.Time
	FPMConf      string // the PHP-FPM master's configuration file
	NginxSite    string // the server block, such as /etc/nginx/sites-enabled/portal
	User         string // the account nginx workers and PHP run as, or IIS's pool identity
	Group        string
	PHPVersion   string // such as "8.3.6"
	ServerHeader string // the Server header, such as "nginx/1.24.0 (Ubuntu)"
	FPMComm      string // PHP's process name: "php-fpm8.3", or "php-cgi.exe" under IIS
	Hostname     string
	AppName      string // the project's name, and its directory under /var/www
	Root         string // the project directory, when not /var/www/AppName: C:\inetpub\wwwroot, say
	FPMBin       string // PHP's binary: /usr/sbin/php-fpm8.3, or php-cgi.exe under IIS
	FPMSocket    string // the pool's socket, such as /run/php/php8.3-fpm.sock
	PHPIni       string // the php.ini PHP loads
	System       string // PHP's php_uname(), as phpinfo() shows it
	DeployUser   string // the account that owns the project and deploys it
	NginxPort    int    // the loopback port nginx listens on behind the front door
	NginxPID     int
	FPMPID       int // the PHP-FPM master, or the first php-cgi.exe under IIS
	WorkerPID    int // under IIS, the w3wp.exe that runs php-cgi.exe
	DBPort       int // PostgreSQL's port, named in the .env
	RedisPort    int // Redis's port, named in the .env when nonzero
	DockerPort   int // the Docker API's port, named in the .env when nonzero
	IIS          bool
}

// App is one simulated Laravel deployment.
type App struct {
	Install
}

// New returns the deployment described by in.
func New(in *Install) *App { return &App{Install: *in} }

// Dir is the project directory the web server serves, as a VFS path.
func (a *App) Dir() string { return webapp.VFSPath(a.root()) }

// root is the project directory as the persona names it.
func (a *App) root() string {
	if a.Root != "" {
		return a.Root
	}
	return "/var/www/" + a.AppName
}

// native names rel, a slash-separated path in the project, as the
// persona's own paths are written.
func (a *App) native(rel string) string {
	if a.IIS {
		return a.root() + `\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return a.root() + "/" + rel
}

// appKey is the deployment's APP_KEY, stable for the host.
func (a *App) appKey() string {
	sum := sha256.Sum256([]byte("laravel app key|" + a.Hostname + "|" + a.AppName))
	return "base64:" + base64.StdEncoding.EncodeToString(sum[:])
}

// seedMarker is the password in the .env stored on disk. Served copies
// carry a credential issued to their visitor instead.
const seedMarker = "LEAKED_CREDENTIAL"

// Env returns the project's .env with password as every secret, naming
// host (the address the visitor reached) for this machine's services.
func (a *App) Env(host, password string) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("APP_NAME=%s", a.AppName)
	w("APP_ENV=production")
	w("APP_KEY=%s", a.appKey())
	w("APP_DEBUG=false")
	w("APP_TIMEZONE=UTC")
	w("APP_URL=http://%s", host)
	w("")
	w("APP_LOCALE=en")
	w("APP_FALLBACK_LOCALE=en")
	w("APP_MAINTENANCE_DRIVER=file")
	w("BCRYPT_ROUNDS=12")
	w("")
	w("LOG_CHANNEL=stack")
	w("LOG_STACK=single")
	w("LOG_LEVEL=error")
	w("")
	if a.DBPort > 0 {
		w("DB_CONNECTION=pgsql")
		w("DB_HOST=%s", host)
		w("DB_PORT=%d", a.DBPort)
		w("DB_DATABASE=%s", a.AppName)
		w("DB_USERNAME=postgres")
		w("DB_PASSWORD=%s", password)
	} else {
		w("DB_CONNECTION=sqlite")
	}
	w("")
	w("SESSION_DRIVER=database")
	w("SESSION_LIFETIME=120")
	w("SESSION_ENCRYPT=false")
	w("SESSION_PATH=/")
	w("SESSION_DOMAIN=null")
	w("")
	w("BROADCAST_CONNECTION=log")
	w("FILESYSTEM_DISK=local")
	if a.RedisPort > 0 {
		w("QUEUE_CONNECTION=redis")
		w("CACHE_STORE=redis")
		w("")
		w("REDIS_CLIENT=phpredis")
		w("REDIS_HOST=%s", host)
		w("REDIS_PASSWORD=null") // the server it names has none
		w("REDIS_PORT=%d", a.RedisPort)
	} else {
		w("QUEUE_CONNECTION=database")
		w("CACHE_STORE=database")
	}
	w("")
	w("MAIL_MAILER=log")
	w("MAIL_FROM_ADDRESS=\"noreply@%s\"", strings.ToLower(a.Hostname))
	w("MAIL_FROM_NAME=\"${APP_NAME}\"")
	w("")
	w("DEPLOY_HOST=%s", host)
	w("DEPLOY_USER=%s", a.DeployUser)
	w("DEPLOY_PASSWORD=%s", password)
	w("DEPLOY_PATH=%s", a.root())
	if a.DockerPort > 0 {
		w("DOCKER_HOST=tcp://%s:%d", host, a.DockerPort)
	}
	w("")
	w("VITE_APP_NAME=\"${APP_NAME}\"")
	return b.String()
}

// files returns the project files served as they are, keyed by path
// relative to Dir, with the .env and its backup holding seedMarker, and the
// phpinfo.php someone left behind.
func (a *App) files() map[string]string {
	files := map[string]string{
		".env":         a.Env("127.0.0.1", seedMarker),
		".env.backup":  a.Env("127.0.0.1", seedMarker),
		".env.example": envExample,
		".gitignore": "/.phpunit.cache\n/node_modules\n/public/build\n/public/hot\n/public/storage\n" +
			"/storage/*.key\n/vendor\n.env\n.env.backup\n.env.production\n" +
			".phpactor.json\n.phpunit.result.cache\nHomestead.json\nHomestead.yaml\nauth.json\n" +
			"npm-debug.log\nyarn-error.log\n/.fleet\n/.idea\n/.vscode\n",
		".git/HEAD":                "ref: refs/heads/main\n",
		".git/config":              a.gitConfig(),
		".git/description":         "Unnamed repository; edit this file 'description' to name the repository.\n",
		"composer.json":            a.composerJSON(),
		"package.json":             packageJSON,
		"artisan":                  artisan,
		"storage/logs/laravel.log": a.laravelLog(),
		"phpinfo.php":              phpinfoScript,
	}
	if a.IIS {
		files["web.config"] = rootWebConfig
		files["public/web.config"] = publicWebConfig
	}
	return files
}

func (a *App) gitConfig() string {
	return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n" +
		"[remote \"origin\"]\n\turl = " + a.DeployUser + "@" + strings.ToLower(a.Hostname) + ":repos/" + a.AppName + ".git\n" +
		"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
}

func (*App) composerJSON() string {
	return `{
    "name": "laravel/laravel",
    "type": "project",
    "description": "The skeleton application for the Laravel framework.",
    "keywords": ["laravel", "framework"],
    "license": "MIT",
    "require": {
        "php": "^8.2",
        "laravel/framework": "^11.31",
        "laravel/tinker": "^2.9"
    },
    "require-dev": {
        "fakerphp/faker": "^1.23",
        "laravel/pail": "^1.1",
        "laravel/pint": "^1.13",
        "laravel/sail": "^1.26",
        "mockery/mockery": "^1.6",
        "nunomaduro/collision": "^8.1",
        "phpunit/phpunit": "^11.0.1"
    },
    "autoload": {
        "psr-4": {
            "App\\": "app/",
            "Database\\Factories\\": "database/factories/",
            "Database\\Seeders\\": "database/seeders/"
        }
    },
    "config": {
        "optimize-autoloader": true,
        "preferred-install": "dist",
        "sort-packages": true
    },
    "minimum-stability": "stable",
    "prefer-stable": true
}
`
}

func (a *App) laravelLog() string {
	// The log is JSON-escaped, so a Windows path's separators double.
	src := func(rel string) string { return strings.ReplaceAll(a.native(rel), `\`, `\\`) }
	day := a.Started.AddDate(0, 0, -3).UTC()
	ts := func(d time.Duration) string { return day.Add(d).Format("2006-01-02 15:04:05") }
	return "[" + ts(9*time.Hour+12*time.Minute) + "] production.ERROR: Route [login] not defined. " + //nolint:unqueryvet // a logged query
		"{\"exception\":\"[object] (Symfony\\\\Component\\\\Routing\\\\Exception\\\\RouteNotFoundException(code: 0): Route [login] not defined. at " +
		src("vendor/laravel/framework/src/Illuminate/Routing/UrlGenerator.php") + ":517)\"}\n" +
		"[" + ts(14*time.Hour+3*time.Minute) + "] production.ERROR: SQLSTATE[08006] [7] connection to server at \"127.0.0.1\", port 5432 failed: " +
		"FATAL:  password authentication failed for user \"postgres\" " +
		"(Connection: pgsql, SQL: select * from \"sessions\" where \"id\" = ? limit 1) " +
		"{\"exception\":\"[object] (Illuminate\\\\Database\\\\QueryException(code: 7): at " +
		src("vendor/laravel/framework/src/Illuminate/Database/Connection.php") + ":825)\"}\n"
}

// Seed writes the project into nodes.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: a.DeployUser, Group: a.Group, MTime: installed}
	for _, d := range []string{
		"", "/app", "/bootstrap", "/config", "/database", "/public", "/resources", "/routes",
		"/storage", "/storage/app", "/storage/framework", "/storage/logs", "/vendor", "/.git",
	} {
		f.Dir(a.Dir()+d, a.DeployUser, a.Group, 0o775)
	}
	for rel, content := range a.files() {
		var mode fs.FileMode = 0o664
		if rel == "artisan" {
			mode = 0o775
		}
		f.File(a.Dir()+"/"+rel, a.DeployUser, a.Group, mode, content)
	}
	f.File(a.Dir()+"/public/index.php", a.DeployUser, a.Group, 0o664, indexPHP)

	if a.IIS {
		dir := path.Dir(webapp.VFSPath(a.FPMBin))
		f.Synthetic(webapp.VFSPath(a.FPMBin), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 61_440)
		f.Synthetic(dir+"/php.exe", "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 140_288)
		f.Synthetic(dir+"/php8ts.dll", "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 9_201_664)
		f.File(webapp.VFSPath(a.PHPIni), "SYSTEM", "Administrators", 0o644, a.phpIni())
		return
	}
	root := webapp.RootGroup(nodes)
	f.Synthetic("/usr/sbin/nginx", "root", root, 0o755, []byte("\x7fELF\x02\x01\x01"), 1_265_976)
	f.Synthetic(a.FPMBin, "root", root, 0o755, []byte("\x7fELF\x02\x01\x01"), 5_694_456)
	f.File(a.NginxSite, "root", root, 0o644, a.nginxSite())
	if _, ok := nodes[a.PHPIni]; !ok && a.PHPIni != "" {
		f.File(a.PHPIni, "root", root, 0o644, a.phpIni())
	}
}

// nginxSite is the server block that serves the project directory itself,
// the deployment mistake that exposes the .env.
func (a *App) nginxSite() string {
	return "server {\n" +
		"    listen 127.0.0.1:" + strconv.Itoa(a.NginxPort) + ";\n" +
		"    server_name _;\n" +
		"    root " + a.Dir() + ";\n\n" +
		"    index index.php;\n" +
		"    charset utf-8;\n\n" +
		"    location / {\n        try_files $uri $uri/ /public/index.php?$query_string;\n    }\n\n" +
		"    location ~ \\.php$ {\n        fastcgi_pass unix:" + a.FPMSocket + ";\n" +
		"        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;\n        include fastcgi_params;\n    }\n" +
		"}\n"
}

// Daemons returns nginx and the PHP-FPM master. nginx listens on loopback
// behind the front door, so it holds no public port. Under IIS, they are
// the php-cgi.exe processes IIS's FastCGI module keeps for the site.
func (a *App) Daemons() []webapp.Daemon {
	if a.IIS {
		ds := make([]webapp.Daemon, 2)
		for i := range ds {
			ds[i] = webapp.Daemon{
				PID: a.FPMPID + 4*i, PPID: a.WorkerPID, User: a.User, Comm: "php-cgi.exe", Args: `"` + a.FPMBin + `"`,
				Started: a.Started.Add(time.Duration(i) * 7 * time.Minute), CPU: time.Duration(23-9*i) * time.Second,
				RSSKB: 31_208 - 2_116*i, VSZKB: 18_940,
			}
		}
		return ds
	}
	return []webapp.Daemon{
		{
			PID: a.NginxPID, PPID: 1, User: "root", Comm: "nginx", Args: "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
			Started: a.Started, CPU: 2 * time.Second, RSSKB: 6_144, VSZKB: 55_212, Ports: []int{a.NginxPort},
		},
		{
			PID: a.NginxPID + 1, PPID: a.NginxPID, User: a.User, Comm: "nginx", Args: "nginx: worker process",
			Started: a.Started, CPU: 9 * time.Second, RSSKB: 7_960, VSZKB: 56_460,
		},
		{
			PID: a.FPMPID, PPID: 1, User: "root", Comm: a.FPMComm, Args: "php-fpm: master process (" + a.FPMConf + ")",
			Started: a.Started, CPU: 4 * time.Second, RSSKB: 21_400, VSZKB: 218_900,
		},
		{
			PID: a.FPMPID + 1, PPID: a.FPMPID, User: a.User, Comm: a.FPMComm, Args: "php-fpm: pool www",
			Started: a.Started, CPU: 31 * time.Second, RSSKB: 48_720, VSZKB: 221_340,
		},
	}
}

// Respond implements webapp.App.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	a.keepEvidence(r, run)
	if size := max(r.ContentLength, int64(len(body))); size > 1<<20 && !a.IIS { // nginx's own limit
		const status = "413 Request Entity Too Large"
		resp := a.reply(http.StatusRequestEntityTooLarge, "text/html", "<html>\r\n<head><title>"+status+"</title></head>\r\n<body>\r\n<center><h1>"+
			status+"</h1></center>\r\n<hr><center>"+a.ServerHeader+"</center>\r\n</body>\r\n</html>\r\n", false)
		resp.Header["Connection"] = []string{"close"}
		return resp
	}
	if resp, ok := leftovers.Respond(r, body, a.User, run); ok {
		return resp
	}
	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if resp, ok := a.static(r, rel); ok {
		return resp
	}
	switch {
	case strings.HasSuffix(clean, ".php") && clean != "/index.php" && a.script(r, rel) == phpinfoScript:
		// A plain PHP script: PHP's X-Powered-By, but no Laravel cookies.
		resp := a.reply(http.StatusOK, "text/html; charset=UTF-8", a.phpinfo(r), false)
		resp.Header["X-Powered-By"] = append([]string{"PHP/" + a.PHPVersion}, resp.Header["X-Powered-By"]...)
		return resp
	case strings.HasSuffix(clean, ".php") && clean != "/index.php" && !a.IIS:
		// nginx hands *.php to PHP-FPM, which finds no such script. Under
		// IIS, URL Rewrite sends a missing script to index.php instead.
		return a.reply(http.StatusNotFound, "text/html; charset=UTF-8", "File not found.\n", false)
	case clean == "/" || clean == "/index.php":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return a.reply(419, "text/html; charset=UTF-8", errorPage("419", "Page Expired"), true)
		}
		return a.reply(http.StatusOK, "text/html; charset=UTF-8", fmt.Sprintf(welcomeTemplate, a.PHPVersion), true)
	default:
		return a.reply(http.StatusNotFound, "text/html; charset=UTF-8", errorPage("404", "Not Found"), true)
	}
}

// script returns the project file rel as r's visitor finds it, or "".
func (a *App) script(r *http.Request, rel string) string {
	data, err, hasFS := webapp.ReadFile(r, a.User, a.Dir()+"/"+rel)
	if !hasFS {
		return a.files()[rel]
	}
	if err != nil {
		return ""
	}
	return string(data)
}

// Issue returns data, a project file as stored, as it is served to r: the
// .env as seeded is rendered for this visitor, and a copy they changed is
// served as is. IIS's static file handler serves through it.
func (a *App) Issue(r *http.Request, data []byte) []byte {
	if !bytes.Contains(data, []byte(seedMarker)) {
		return data
	}
	return []byte(a.Env(requestHost(r), leak.Token(remoteIP(r), leak.KindEnv, time.Now())))
}

// static serves a file that exists in the project directory.
func (a *App) static(r *http.Request, rel string) (webapp.Response, bool) {
	if rel == "" || strings.HasSuffix(rel, ".php") {
		return webapp.Response{}, false
	}
	data, err, hasFS := webapp.ReadFile(r, a.User, a.Dir()+"/"+rel)
	if !hasFS {
		content, ok := a.files()[rel]
		if !ok {
			return webapp.Response{}, false
		}
		data, err = []byte(content), nil
	}
	if err != nil {
		return webapp.Response{}, false
	}
	content := string(a.Issue(r, data))
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(rel, ".json"):
		ct = "application/json"
	case strings.HasSuffix(rel, ".log"), strings.HasSuffix(rel, ".md"):
		ct = "text/plain"
	default:
	}
	resp := a.reply(http.StatusOK, ct, content, false)
	resp.Header["Last-Modified"] = []string{a.Started.UTC().Format(http.TimeFormat)}
	resp.Header["ETag"] = []string{fmt.Sprintf(`"%x-%x"`, a.Started.Unix(), len(content))}
	resp.Header["Accept-Ranges"] = []string{"bytes"}
	return resp, true
}

// keepEvidence records requests that carry Laravel's session cookies,
// keeping their raw values as an artifact for offline analysis. The
// request's body is already kept with its request record.
func (a *App) keepEvidence(r *http.Request, run webapp.Runner) {
	var parts []string
	for _, c := range r.Cookies() {
		if c.Name == "XSRF-TOKEN" || strings.HasSuffix(c.Name, "_session") {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	if v := r.Header.Get("X-Xsrf-Token"); v != "" {
		parts = append(parts, "X-XSRF-TOKEN: "+v)
	}
	if len(parts) == 0 {
		return
	}
	webapp.RecordArtifact(r, "laravel-cookies.txt", []byte(strings.Join(parts, "\n")))
	webapp.RecordSubmission(r, run, "laravel-request", a.User, r.Method+" "+r.URL.RequestURI())
}

// reply builds a response as the web server and PHP send it; app
// responses carry Laravel's session cookies. IIS adds its own X-Powered-By.
func (a *App) reply(status int, contentType, body string, app bool) webapp.Response {
	h := http.Header{
		"Server":       {a.ServerHeader},
		"Content-Type": {contentType},
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
	}
	if a.IIS {
		h["X-Powered-By"] = []string{"ASP.NET"}
	}
	if app {
		exp := time.Now().UTC().Add(2 * time.Hour).Format("Mon, 02 Jan 2006 15:04:05 GMT")
		sess := strings.ToLower(strings.ReplaceAll(a.AppName, " ", "_")) + "_session"
		h["X-Powered-By"] = append([]string{"PHP/" + a.PHPVersion}, h["X-Powered-By"]...)
		h["Cache-Control"] = []string{"no-cache, private"}
		h["Set-Cookie"] = []string{
			"XSRF-TOKEN=" + opaqueCookie() + "; expires=" + exp + "; Max-Age=7200; path=/; samesite=lax",
			sess + "=" + opaqueCookie() + "; expires=" + exp + "; Max-Age=7200; path=/; httponly; samesite=lax",
		}
	}
	return webapp.Response{Status: status, Body: []byte(body), Header: h}
}

// opaqueCookie returns a value shaped like an encrypted Laravel cookie.
func opaqueCookie() string {
	seed := sha256.Sum256([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
	iv := base64.StdEncoding.EncodeToString(seed[:16])
	val := base64.StdEncoding.EncodeToString(append(seed[16:], seed[:24]...))
	mac := fmt.Sprintf("%x", sha256.Sum256(seed[:]))
	j := fmt.Sprintf(`{"iv":%q,"value":%q,"mac":%q,"tag":""}`, iv, val, mac)
	return strings.NewReplacer("=", "%3D", "+", "%2B", "/", "%2F").Replace(base64.StdEncoding.EncodeToString([]byte(j)))
}

func requestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return "127.0.0.1"
	}
	return host
}

func remoteIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

//nolint:revive // Laravel's markup, line for line
func errorPage(code, msg string) string {
	return "<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n" +
		"        <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\n" +
		"        <title>" + html.EscapeString(msg) + "</title>\n    </head>\n" +
		"    <body class=\"antialiased\">\n        <div class=\"relative flex items-top justify-center min-h-screen bg-gray-100 sm:items-center sm:pt-0\">\n" +
		"            <div class=\"max-w-xl mx-auto sm:px-6 lg:px-8\">\n                <div class=\"flex items-center pt-8 sm:justify-start sm:pt-0\">\n" +
		"                    <div class=\"px-4 text-lg text-gray-500 border-r border-gray-400 tracking-wider\">\n                        " + code + "                    </div>\n\n" +
		"                    <div class=\"ml-4 text-lg text-gray-500 uppercase tracking-wider\">\n                        " + html.EscapeString(msg) + "                    </div>\n" +
		"                </div>\n            </div>\n        </div>\n    </body>\n</html>\n"
}
