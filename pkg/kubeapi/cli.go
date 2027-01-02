package kubeapi

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const kubeconfigFile = "/etc/rancher/k3s/k3s.yaml"

// Command returns k3s, which is also kubectl, crictl and ctr by those names.
func (a *App) Command() shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		name, args := path.Base(p.Args[0]), p.Args[1:]
		if name != "kubectl" && name != "crictl" && name != "ctr" {
			name = "k3s"
			if len(args) > 0 && (args[0] == "kubectl" || args[0] == "crictl" || args[0] == "ctr") {
				name, args = args[0], args[1:]
			}
		}
		c := &cli{a: a, p: p, tool: name}
		defer c.runLater()
		switch name {
		case "kubectl":
			return c.kubectl(ctx, args)
		case "crictl":
			return c.crictl(ctx, args)
		case "ctr":
			return c.ctr(ctx, args)
		default:
			return c.k3s(ctx, args)
		}
	}
}

// releaseName finds the version in the address a kubectl was downloaded from.
var releaseName = regexp.MustCompile(`\bv?1\.\d{2}\.\d{1,2}\b`)

// Kubectl runs p as a kubectl that was downloaded from source, which may not
// be known, rather than one that came with the cluster.
func (a *App) Kubectl(ctx context.Context, p *shell.Proc, source string) int {
	c := &cli{a: a, p: p, tool: "kubectl", release: "v1.34.9"}
	if v := releaseName.FindString(source); v != "" {
		c.release = "v" + strings.TrimPrefix(v, "v")
	}
	defer c.runLater()
	return c.kubectl(ctx, p.Args[1:])
}

// cli is one run of a command line client.
type cli struct {
	a    *App
	p    *shell.Proc
	host *vfs.FS // the node's files, if p is not on it
	tool string
	verb string // such as "get" or "create secret"
	opts map[string][]string
	args []string
	tail []string // what follows "--", nil if nothing does
	ns   string
	cert *x509.Certificate
	conf object // the kubeconfig file
	// bearer is the token to use instead of cert.
	bearer string
	file   string // where conf is from
	// release is the version of a kubectl that is not the cluster's own.
	release string
	muted   bool     // the server's warnings are not shown
	later   []func() // what the node is to run once the user has the answer
}

// flag is a command line option.
type flag struct {
	name   string
	letter string
	preset string // its value when it is not given, which tells its type
}

func (f flag) boolean() bool { return f.preset == "true" || f.preset == "false" }

var (
	integral = regexp.MustCompile(`^-?\d+$`)
	duration = regexp.MustCompile(`^(\d+[hms])+$`)
)

// check reports what is wrong with a value for f.
func (f flag) check(val string) error {
	var err error
	what := ""
	switch {
	case f.boolean():
		_, err = strconv.ParseBool(val)
		what = "strconv.ParseBool: parsing " + strconv.Quote(val) + ": invalid syntax"
	case integral.MatchString(f.preset):
		_, err = strconv.ParseInt(val, 0, 64)
		what = "strconv.ParseInt: parsing " + strconv.Quote(val) + ": invalid syntax"
	case duration.MatchString(f.preset):
		if _, err = time.ParseDuration(val); err != nil {
			what = err.Error()
		}
	default:
	}
	if err == nil {
		return nil
	}
	name := "--" + f.name
	if f.letter != "" {
		name = "-" + f.letter + ", " + name
	}
	return fmt.Errorf("invalid argument %q for %q flag: %s", val, name, what)
}

// flagsOf adds the options a help text lists to known, by name and letter.
func flagsOf(help string, known map[string]flag) {
	for line := range strings.Lines(help) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-") || !strings.HasSuffix(line, ":") {
			continue
		}
		spec := line
		letter := ""
		if short, long, ok := strings.Cut(line, ", "); ok && len(short) == 2 {
			letter, spec = short[1:], long
		}
		name, def, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(spec, "--"), ":"), "=")
		if !ok {
			continue
		}
		f := flag{name, letter, def}
		known[name] = f
		if letter != "" {
			known[letter] = f
		}
	}
}

func (c *cli) errorf(format string, args ...any) int {
	c.p.Errorf("error: "+format, args...)
	return 1
}

// misuse reports a mistake in the command line, as kubectl does.
func (c *cli) misuse(format string, args ...any) int {
	c.p.Errorf("error: "+format+"\nSee 'kubectl %s -h' for help and examples", append(args, c.verb)...)
	return 1
}

func (c *cli) opt(name string) string {
	if v := c.opts[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func (c *cli) on(name string) bool { return c.opts[name] != nil && c.opt(name) != "false" }

// list returns the values of an option that takes several, separated by
// commas or by repeating it.
func (c *cli) list(name string) []string {
	var out []string
	for _, v := range c.opts[name] {
		out = append(out, strings.Split(v, ",")...)
	}
	return out
}

func (c *cli) help(words string) string {
	text := strings.NewReplacer("{{node}}", c.a.Hostname, "{{ip}}", c.a.IP, "{{arch}}", c.a.Arch).
		Replace(string(c.a.rel.read("help/" + strings.ReplaceAll(strings.TrimSpace(c.tool+" "+words), " ", "_"))))
	home := cmp.Or(c.p.Env["HOME"], "/root")
	return strings.ReplaceAll(c.a.own.Replace(text), "/root/.kube", path.Join(home, ".kube"))
}

// verbAliases are other names of subcommands.
var verbAliases = map[string]string{
	"create cm": "create configmap", "create ns": "create namespace", "create deploy": "create deployment", "create sa": "create serviceaccount",
	"create svc": "create service", "create ing": "create ingress", "create cj": "create cronjob", "create pdb": "create poddisruptionbudget",
	"create pc": "create priorityclass", "create resourcequota": "create quota", "top nodes": "top node", "top no": "top node",
	"top pods": "top pod", "top po": "top pod",
}

// parse reads the command line into c and returns an exit status, or -1 to
// carry on.
func (c *cli) parse(args []string) int {
	c.opts = map[string][]string{}
	known := map[string]flag{"h": {"help", "h", "false"}, "help": {"help", "h", "false"}}
	flagsOf(c.help("options"), known)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			c.tail = append([]string{}, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			c.word(a, known)
			continue
		}
		name, val, given := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "--") {
			// Letters may share a dash, the last one's value following it.
			rest := a[1:]
			for rest != "" {
				f, ok := known[rest[:1]]
				if !ok {
					return c.misused(fmt.Errorf("unknown shorthand flag: %q in %s", rest[0], a))
				}
				rest = rest[1:]
				if f.boolean() {
					v, set := strings.CutPrefix(rest, "=")
					if !set {
						c.opts[f.name] = append(c.opts[f.name], "true")
						continue
					}
					c.opts[f.name] = append(c.opts[f.name], v)
					break
				}
				val = strings.TrimPrefix(rest, "=")
				if rest == "" {
					if i++; i >= len(args) {
						return c.misused(fmt.Errorf("flag needs an argument: %q in %s", a[len(a)-1], a))
					}
					val = args[i]
				}
				c.opts[f.name] = append(c.opts[f.name], val)
				break
			}
			continue
		}
		f, ok := known[name]
		switch {
		case !ok || len(name) == 1:
			return c.misused(fmt.Errorf("unknown flag: --%s", name))
		case given:
		case name == "dry-run":
			val = "client"
		case f.boolean():
			val = "true"
		default:
			if i++; i >= len(args) {
				return c.misused(fmt.Errorf("flag needs an argument: --%s", name))
			}
			val = args[i]
		}
		c.opts[f.name] = append(c.opts[f.name], val)
	}
	for _, f := range known {
		if f.name == "dry-run" || f.name == "request-timeout" {
			continue
		}
		for _, val := range c.opts[f.name] {
			if err := f.check(val); err != nil {
				return c.misused(err)
			}
		}
	}
	return -1
}

// misused prints what is wrong with the arguments.
func (c *cli) misused(err error) int {
	c.p.Errorf("error: %v\nSee 'kubectl%s --help' for usage.", err, strings.TrimRight(" "+c.verb, " "))
	return 1
}

// word takes the next argument that is no option, which may be part of the
// command's name and so bring options of its own.
func (c *cli) word(a string, known map[string]flag) {
	if len(c.args) == 0 {
		next := strings.TrimSpace(c.verb + " " + a)
		next = cmp.Or(verbAliases[next], next)
		if text := c.help(next); text != "" && next != "options" {
			c.verb = next
			flagsOf(text, known)
			return
		}
	}
	c.args = append(c.args, a)
}

// kubectl runs kubectl with args.
func (c *cli) kubectl(ctx context.Context, args []string) int {
	if status := c.parse(args); status >= 0 {
		return status
	}
	switch {
	case c.verb == "" && len(c.args) > 0 && c.args[0] == "options":
		c.p.Printf("%s", c.help("options"))
		return 0
	case c.verb == "" && len(c.args) > 0 && c.args[0] != "help":
		c.p.Errorf("error: unknown command %q for \"kubectl\"", c.args[0])
		if near := c.nearest(c.args[0]); len(near) > 0 {
			c.p.Errorf("\nDid you mean this?\n\t%s", strings.Join(near, "\n\t"))
		}
		return 1
	case c.verb == "":
		if len(c.args) > 1 {
			c.verb = strings.Join(c.args[1:], " ")
		}
		c.p.Printf("%s", c.help(c.verb))
		return 0
	case c.on("help"):
		c.p.Printf("%s", c.help(c.verb))
		return 0
	}
	if (c.verb == "port-forward" || c.verb == "edit") && len(c.args) > 0 {
		if status := c.connect(ctx); status >= 0 {
			return status
		}
		args := c.args
		if c.verb == "port-forward" {
			args = args[:1]
			if !strings.Contains(args[0], "/") {
				args = []string{"pod", args[0]}
			}
		}
		_, o, err := c.one(ctx, args)
		if err != nil {
			return c.fail(err)
		}
		if c.verb == "edit" {
			c.p.Errorf("Edit cancelled, no changes made.")
			return 0
		}
		return c.forward(ctx, o)
	}
	runs := map[string]func(context.Context) int{
		"get": c.get, "describe": c.describe, "create": c.createFiles, "apply": c.apply, "replace": c.replace, "delete": c.delete, "run": c.run,
		"exec":   c.exec,
		"attach": c.exec, "logs": c.logs, "cp": c.copy, "scale": c.scale, "label": c.label, "annotate": c.label, "patch": c.patch, "expose": c.expose,
		"version": c.version, "cluster-info": c.clusterInfo, "api-resources": c.apiResources, "api-versions": c.apiVersions,
		"cordon": c.cordon, "uncordon": c.cordon, "drain": c.cordon, "taint": c.taint, "wait": c.wait, "events": c.events, "debug": c.debug,
		"auth can-i": c.canI, "auth whoami": c.whoami, "top node": c.top, "top pod": c.top, "set image": c.setImage, "create token": c.token,
		"rollout status": c.rollout, "rollout restart": c.rollout, "rollout undo": c.rollout, "rollout history": c.rollout,
		"config view": c.config, "config current-context": c.config, "config get-contexts": c.config, "config get-clusters": c.config,
		"config get-users": c.config, "config use-context": c.config, "config set-context": c.config,
	}
	run := runs[c.verb]
	kind, child := strings.CutPrefix(c.verb, "create ")
	switch {
	case child && run == nil && c.generator(ctx, kind) != nil:
		run = func(ctx context.Context) int { return c.generate(ctx, kind) }
	case run == nil && len(c.args) == 0 && strings.Contains(c.help(c.verb), "Available Commands:"):
		c.p.Printf("%s", c.help(c.verb))
		return 1
	case run == nil && len(c.args) > 0 && strings.Contains(c.help(c.verb), "Available Commands:"):
		return c.misuse("unknown command %q", c.args[0])
	case run == nil:
		return c.p.Delegate(ctx)
	default:
	}
	if status := c.connect(ctx); status >= 0 {
		return status
	}
	return run(ctx)
}

// nearest returns the commands spelled much like word.
func (c *cli) nearest(word string) []string {
	var out []string
	for line := range strings.Lines(c.help("")) {
		name, _, ok := strings.Cut(strings.TrimPrefix(line, "  "), " ")
		if ok && strings.HasPrefix(line, "  ") && line[2] != ' ' && (distance(word, name) <= 2 || strings.HasPrefix(name, word)) {
			out = append(out, name)
		}
	}
	return out
}

// distance is how many letters to change to turn x into y.
func distance(x, y string) int {
	row := make([]int, len(y)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(x) {
		last := row[0]
		row[0] = i + 1
		for j := range len(y) {
			cost := last
			if x[i] != y[j] {
				cost++
			}
			last = row[j+1]
			row[j+1] = min(cost, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(y)]
}

// connect reads the kubeconfig and finds the server and credentials to use,
// returning an exit status or -1.
func (c *cli) connect(ctx context.Context) int {
	file := cmp.Or(c.opt("kubeconfig"), c.p.Env["KUBECONFIG"])
	named := file != ""
	switch {
	case named:
	case c.release != "":
		file = path.Join(cmp.Or(c.p.Env["HOME"], "/"), ".kube/config")
	default:
		file = kubeconfigFile // where k3s's own kubectl looks
	}
	c.file = c.p.Abs(file)
	raw, err := c.p.Sh.FS.ReadFile(c.file)
	switch {
	case errors.Is(err, vfs.ErrPerm):
		if !named && c.release == "" {
			c.p.Errorf("time=%q level=warning msg=\"Unable to read %s, please start server with --write-kubeconfig-mode or --write-kubeconfig-group "+
				"to modify kube config permissions\"", c.now().Format(time.RFC3339), file)
		}
		return c.errorf("error loading config file %q: open %s: permission denied", file, file)
	case err != nil && c.opt("kubeconfig") != "":
		return c.errorf("stat %s: no such file or directory", file)
	case err != nil:
		raw = nil
	default:
	}
	docs, err := decodeYAML(raw)
	if err != nil {
		return c.errorf("error loading config file %q: %v", file, err)
	}
	if len(docs) > 0 {
		c.conf, _ = docs[0].(object)
	}
	named2 := func(list, name, field string) object {
		for _, x := range items(c.conf, list) {
			if str(x, "name") == name {
				return sub(x, field)
			}
		}
		return nil
	}
	context := cmp.Or(c.opt("context"), str(c.conf, "current-context"))
	cur := named2("contexts", context, "context")
	if cur == nil && c.opt("context") != "" {
		c.p.Errorf("Error in configuration: context was not found for specified context: %s", context)
		return 1
	}
	cluster := named2("clusters", cmp.Or(c.opt("cluster"), str(cur, "cluster")), "cluster")
	inside := object{}
	if len(docs) == 0 && c.release != "" && c.opt("server") == "" {
		inside = c.inside()
	}
	c.ns = cmp.Or(c.opt("namespace"), str(cur, "namespace"), str(inside, "namespace"), "default")
	server := cmp.Or(c.opt("server"), str(cluster, "server"), str(inside, "server"), "http://localhost:8080")
	if !strings.Contains(server, "://") {
		server = "http://" + server
	}
	who := named2("users", cmp.Or(c.opt("user"), str(cur, "user")), "user")
	c.bearer = cmp.Or(c.opt("token"), str(who, "token"), str(inside, "token"))
	if name := str(who, "tokenFile"); c.bearer == "" && name != "" {
		text, err := c.p.Sh.FS.ReadFile(c.p.Abs(name))
		if err != nil {
			return c.errorf("open %s: no such file or directory", name)
		}
		c.bearer = strings.TrimSpace(string(text))
	}
	trusted := c.on("insecure-skip-tls-verify") || truth(cluster, "insecure-skip-tls-verify") || len(inside) > 0
	authority := str(cluster, "certificate-authority-data")
	if name := cmp.Or(c.opt("certificate-authority"), str(cluster, "certificate-authority")); name != "" {
		text, err := c.p.Sh.FS.ReadFile(c.p.Abs(name))
		if err != nil {
			return c.errorf("unable to read certificate-authority %s for %s due to open %s: no such file or directory", name, str(cur, "cluster"), name)
		}
		authority = string(text)
	}
	if text, err := base64.StdEncoding.DecodeString(str(who, "client-certificate-data")); err == nil && c.bearer == "" {
		if block, _ := pem.Decode(text); block != nil {
			c.cert, _ = x509.ParseCertificate(block.Bytes) //nolint:errcheck // without one, the client is anonymous
		}
	}
	if strings.HasPrefix(c.verb, "config ") || c.verb == "version" && c.on("client") {
		return -1
	}
	return c.reach(ctx, server, trusted || authority != "")
}

// inside returns where the API server is and how to ask it, as a pod's
// kubectl finds out when it has no configuration.
func (c *cli) inside() object {
	host, port := c.p.Env["KUBERNETES_SERVICE_HOST"], c.p.Env["KUBERNETES_SERVICE_PORT"]
	token, err := c.p.Sh.FS.ReadFile(tokenDir + "/token")
	if host == "" || port == "" || err != nil {
		return nil
	}
	o := object{"server": "https://" + net.JoinHostPort(host, port), "token": strings.TrimSpace(string(token)), "namespace": c.p.Env["POD_NAMESPACE"]}
	if ns, err := c.p.Sh.FS.ReadFile(tokenDir + "/namespace"); err == nil && o["namespace"] == "" {
		o["namespace"] = strings.TrimSpace(string(ns))
	}
	return o
}

// reach reports why server cannot be reached, unless it is this cluster's.
// It is trusted if the client was told whose certificates to accept.
func (c *cli) reach(ctx context.Context, server string, trusted bool) int {
	u, err := url.Parse(server)
	if err != nil {
		return c.errorf("parse %q: invalid URL", server)
	}
	host, port := u.Hostname(), cmp.Or(u.Port(), map[string]string{"http": "80"}[u.Scheme], "443")
	local := host == "127.0.0.1" || host == "localhost" || host == "::1" || c.a.EKS == nil && (host == c.a.IP || host == c.a.Hostname)
	api := c.a.EKS == nil && local && port == strconv.Itoa(Port) || c.a.named(host) && port == "443"
	node := port == strconv.Itoa(KubeletPort) && (c.a.EKS == nil && local || c.a.EKS != nil && (host == c.a.IP || host == c.a.Hostname))
	// Most commands first try, five times, to learn what the server has.
	unhandled := func(err string) {
		if c.verb == "version" { // which has its own to tell, and tries once
			c.opts["client"] = []string{"true"}
			c.version(ctx)
			return
		}
		for range 5 {
			c.klog("memcache.go:265", "Unhandled Error", "err="+strconv.Quote("couldn't get current server API group list: "+err))
		}
	}
	wait := cmp.Or(c.opt("request-timeout"), "32s")
	get := fmt.Sprintf("Get \"%s/api?timeout=%s\": ", strings.TrimSuffix(server, "/"), wait)
	address := net.JoinHostPort(map[bool]string{true: "127.0.0.1", false: host}[host == "localhost"], port)
	switch {
	case u.Scheme == "https" && c.cert == nil && c.bearer == "" && c.opt("username") == "":
		c.p.Printf("Please enter Username: Please enter Password: ")
		return c.errorf("error reading input for Password")
	case u.Scheme == "https" && (api || node) && !trusted:
		const why = "tls: failed to verify certificate: x509: certificate signed by unknown authority"
		unhandled(get + why)
		c.p.Errorf("Unable to connect to the server: %s", why)
	case u.Scheme == "https" && api:
		return -1
	case u.Scheme == "https" && node:
		const missing = "the server could not find the requested resource"
		unhandled(missing)
		c.p.Errorf("Error from server (NotFound): %s", missing)
	case local && !api:
		unhandled(get + "dial tcp " + address + ": connect: connection refused")
		c.p.Errorf("The connection to the server %s:%s was refused - did you specify the right host or port?", host, port)
	case local:
		c.p.Errorf("Error from server (BadRequest): Unable to list \"/v1, Resource=pods\": the server rejected our request for an unknown reason (get pods)")
	default:
		d, err := time.ParseDuration(wait)
		if err != nil {
			d = 30 * time.Second
		}
		c.pause(ctx, min(5*d, 30*time.Second))
		why := "dial tcp " + address + ": i/o timeout"
		if c.opt("request-timeout") != "" {
			why = "context deadline exceeded"
		}
		unhandled(get + why)
		c.p.Errorf("Unable to connect to the server: %s", why)
	}
	return 1
}

func (c *cli) pause(ctx context.Context, d time.Duration) {
	c.runLater()
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// apiError is an error the API server answered with.
type apiError struct{ doc object }

func (e *apiError) Error() string {
	kind, name := str(e.doc, "details", "kind"), str(e.doc, "details", "name")
	if str(e.doc, "reason") == "Invalid" && kind+name != "" {
		var why []string
		for _, cause := range items(e.doc, "details", "causes") {
			why = append(why, str(cause, "field")+": "+str(cause, "message"))
		}
		switch len(why) {
		case 0:
			return fmt.Sprintf("The %s %q is invalid", kind, name)
		case 1:
			return fmt.Sprintf("The %s %q is invalid: %s", kind, name, why[0])
		default:
			return fmt.Sprintf("The %s %q is invalid: \n* %s", kind, name, strings.Join(why, "\n* "))
		}
	}
	if str(e.doc, "reason") == "" { // no server said so
		return str(e.doc, "message")
	}
	return fmt.Sprintf("Error from server (%s): %s", str(e.doc, "reason"), str(e.doc, "message"))
}

// within notes what was being done when the server answered err.
func within(err error, doing string) error {
	var refused *apiError
	if errors.As(err, &refused) && str(refused.doc, "reason") != "Invalid" {
		doc := clone(refused.doc)
		doc["message"] = doing + ": " + str(doc, "message")
		return &apiError{doc}
	}
	return err
}

func isNotFound(err error) bool {
	var refused *apiError
	return errors.As(err, &refused) && str(refused.doc, "reason") == "NotFound"
}

// fail prints what went wrong and returns the exit status.
func (c *cli) fail(errs ...error) int {
	if len(errs) == 0 {
		return 0
	}
	for _, err := range errs {
		var refused *apiError
		if len(errs) > 1 || errors.As(err, &refused) {
			c.p.Errorf("%v", err)
		} else {
			c.p.Errorf("error: %v", err)
		}
	}
	return 1
}

// request returns a request to the API server, which runs containers'
// commands as part of this session.
func (c *cli) request(ctx context.Context, method, target string, body []byte) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, "https://127.0.0.1:"+strconv.Itoa(Port)+target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	peer, _ := c.p.Sh.FS.Meta(env.MetaPeer)
	r.RemoteAddr = cmp.Or(peer, "127.0.0.1:40112")
	r.TLS = &tls.ConnectionState{}
	if c.cert != nil {
		r.TLS.PeerCertificates = []*x509.Certificate{c.cert}
	}
	if c.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	if who := c.opt("as"); who != "" {
		r.Header.Set("Impersonate-User", who)
		r.Header["Impersonate-Group"] = c.opts["as-group"]
	}
	r.Header.Set("User-Agent", "kubectl/"+cmp.Or(c.release, c.a.dist.version)+" (linux/"+c.a.Arch+") kubernetes/"+c.a.dist.commit[:7])
	return c.attach(r), nil
}

// attach returns r as a request whose containers run in c's session.
func (c *cli) attach(r *http.Request) *http.Request {
	ctx := r.Context()
	r = webapp.WithContainerRunner(r, func(ctx context.Context, _, _, cmd string, cfg *env.ContainerConfig) webapp.Result {
		return c.runContainer(ctx, cmd, cfg)
	})
	r = webapp.WithArtifactRecorder(r, func(f webapp.Artifact) {
		c.p.Sh.FS.CaptureSample(path.Base(f.Name), "", f.Data)
	})
	later, _ := clock.Detached(r.Context())
	r = webapp.WithLater(r, func(f func(*http.Request)) { c.later = append(c.later, func() { f(r.WithContext(later)) }) })
	return webapp.WithTerminal(r, func(_ *http.Request, t *webapp.Terminal) int { return c.terminal(ctx, t) })
}

// ForProc implements webapp.ProcServer.
func (a *App) ForProc(p *shell.Proc, r *http.Request) (req *http.Request, finish func()) {
	c := &cli{a: a, p: p}
	return c.attach(r), c.runLater
}

// inner is a listener of the cluster as programs in a container reach it.
type inner struct {
	webapp.App

	a    *App
	node *vfs.FS
}

// RequestProtocol implements webapp.ProtocolNamer.
func (inner) RequestProtocol() string { return Protocol }

// ForProc implements webapp.ProcServer.
func (w inner) ForProc(p *shell.Proc, r *http.Request) (req *http.Request, finish func()) {
	c := &cli{a: w.a, p: p, host: w.node}
	return c.attach(r), c.runLater
}

// SitesWithin returns sites as containers on the node whose files are node's
// reach them.
func (a *App) SitesWithin(node *vfs.FS, sites []webapp.Site) []webapp.Site {
	out := slices.Clone(sites)
	for i, s := range out {
		if _, ok := s.App.(webapp.ProcServer); ok {
			out[i].App = inner{App: s.App, a: a, node: node}
		}
	}
	return out
}

// runLater runs the commands of the containers started so far.
func (c *cli) runLater() {
	for len(c.later) > 0 {
		f := c.later[0]
		c.later = c.later[1:]
		f()
	}
}

// idle is a runner for what only needs recording, which the session does.
func idle(string, string, string) (stdout, stderr string) { return "", "" }

// call sends a request and decodes the answer.
func (c *cli) call(ctx context.Context, method, target, kind string, body any) (any, error) {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return nil, fmt.Errorf("encode: %w", err)
		}
	}
	r, err := c.request(ctx, method, target, raw)
	if err != nil {
		return nil, err
	}
	if method == http.MethodGet {
		r.Header.Set("Accept", cmp.Or(kind, "application/json"))
	} else {
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", cmp.Or(kind, "application/json"))
	}
	resp := c.a.Respond(r, raw, idle)
	for _, p := range resp.Packages {
		if c.p.Sh.FS.OnPackage != nil {
			c.p.Sh.FS.OnPackage(p)
		}
	}
	for _, w := range resp.Header["Warning"] {
		if _, said, ok := strings.Cut(w, `"`); ok && !c.muted {
			c.p.Errorf("Warning: %s", strings.ReplaceAll(strings.TrimSuffix(said, `"`), `\"`, `"`))
		}
	}
	doc, err := decodeJSON(resp.Body)
	switch {
	case err != nil && resp.Status < 300:
		return string(resp.Body), nil
	case err != nil:
		return nil, errors.New(strings.TrimSpace(string(resp.Body)))
	case resp.Status >= 300:
		o, _ := doc.(object)
		return nil, &apiError{o}
	default:
		return doc, nil
	}
}

// pathOf returns where r's objects, or the one called name, are.
func pathOf(r *resource, ns, name string) string {
	p := "/apis/" + r.apiVersion()
	if r.group == "" {
		p = "/api/" + r.version
	}
	if r.namespaced && ns != "" {
		p += "/namespaces/" + url.PathEscape(ns)
	}
	p += "/" + r.name
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

// fetch returns the object of r called name.
func (c *cli) fetch(ctx context.Context, r *resource, name string) (object, error) {
	doc, err := c.call(ctx, http.MethodGet, pathOf(r, c.ns, name), "", nil)
	o, _ := doc.(object)
	return o, err
}

// fetchAll returns the objects of r in the namespaces asked for.
func (c *cli) fetchAll(ctx context.Context, r *resource, ns, labels string) ([]any, error) {
	q := url.Values{}
	if labels != "" {
		q.Set("labelSelector", labels)
	}
	doc, err := c.call(ctx, http.MethodGet, pathOf(r, ns, "")+"?"+q.Encode(), "", nil)
	return items(doc, "items"), err
}

// resource returns the resource a user calls name, or nil.
func (c *cli) resource(name string) *resource {
	name = strings.ToLower(name)
	base, group, _ := strings.Cut(name, ".")
	for _, r := range c.a.rel.resources {
		if strings.Contains(r.name, "/") || group != "" && group != r.group && group != r.version+"."+r.group {
			continue
		}
		if base == r.name || base == r.singular || strings.EqualFold(base, r.kind) || slices.Contains(r.short, base) {
			return r
		}
	}
	return nil
}

func unknownKind(name string) error {
	return fmt.Errorf("the server doesn't have a resource type %q", name)
}

// target is a resource and the names of objects of it; none for all.
type target struct {
	res   *resource
	names []string
}

// targets reads arguments such as pods, pod/NAME or deploy,svc NAME.
func (c *cli) targets(args []string) ([]target, error) {
	var out []target
	if len(args) == 0 {
		return nil, nil
	}
	if strings.Contains(args[0], "/") {
		for _, a := range args {
			kind, name, ok := strings.Cut(a, "/")
			r := c.resource(kind)
			switch {
			case !ok:
				return nil, errors.New("there is no need to specify a resource type as a separate argument when passing arguments in resource/name form " +
					"(e.g. 'kubectl get resource/<resource_name>' instead of 'kubectl get resource resource/<resource_name>'")
			case r == nil:
				return nil, unknownKind(kind)
			case name == "":
				return nil, errors.New("arguments in resource/name form must have a single resource and name")
			default:
			}
			if n := len(out); n > 0 && out[n-1].res == r {
				out[n-1].names = append(out[n-1].names, name)
			} else {
				out = append(out, target{r, []string{name}})
			}
		}
		return out, nil
	}
	for kind := range strings.SplitSeq(args[0], ",") {
		if kind == "all" {
			for _, r := range c.a.rel.resources {
				if slices.Contains(r.categories, "all") && !slices.ContainsFunc(out, func(t target) bool { return t.res.name == r.name }) {
					out = append(out, target{r, nil})
				}
			}
			continue
		}
		r := c.resource(kind)
		if r == nil {
			return nil, unknownKind(kind)
		}
		out = append(out, target{r, args[1:]})
	}
	return out, nil
}

// one returns the single object a command such as rollout works on.
func (c *cli) one(ctx context.Context, args []string) (*resource, object, error) {
	ts, err := c.targets(args)
	switch {
	case err != nil:
		return nil, nil, err
	case len(ts) == 0 || len(ts[0].names) == 0:
		return nil, nil, errors.New("required resource not specified")
	default:
	}
	o, err := c.fetch(ctx, ts[0].res, ts[0].names[0])
	return ts[0].res, o, err
}

// tabs aligns columns as kubectl does.
func tabs(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 6, 4, 3, ' ', 0) }

func tabwriterAt(w io.Writer, minWidth int) *tabwriter.Writer {
	return tabwriter.NewWriter(w, minWidth, minWidth, 3, ' ', 0)
}

// flush writes what w aligned.
func flush(w *tabwriter.Writer) {
	_ = w.Flush() //nolint:errcheck // a shell's output
}

// put prints to an aligned table.
func put(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, format, args...) //nolint:errcheck // a shell's output
}

// nameOf is an object's name with its resource, such as deployment.apps/web.
func nameOf(r *resource, name string) string { return groupKind(r) + "/" + name }

func groupKind(r *resource) string {
	if r.group == "" {
		return r.singular
	}
	return r.singular + "." + r.group
}

const formats = "custom-columns,custom-columns-file,go-template,go-template-file,json,jsonpath,jsonpath-as-json,jsonpath-file,name,template,templatefile,wide,yaml"

// get is kubectl get.
func (c *cli) get(ctx context.Context) int {
	format, spec, _ := strings.Cut(c.opt("output"), "=")
	if format != "" && !slices.Contains(strings.Split(formats, ","), format) {
		return c.errorf("unable to match a printer suitable for the output format %q, allowed formats are: %s", format, formats)
	}
	if strings.Contains(format, "template") || strings.HasSuffix(format, "-file") || format == "jsonpath-as-json" {
		return c.p.Delegate(ctx)
	}
	if raw := c.opt("raw"); raw != "" {
		doc, err := c.call(ctx, http.MethodGet, raw, "", nil)
		if err != nil {
			return c.fail(err)
		}
		text, ok := doc.(string)
		if !ok {
			if r, err := c.request(ctx, http.MethodGet, raw, nil); err == nil {
				text = string(c.a.Respond(r, nil, idle).Body)
			}
		}
		c.p.Printf("%s", text)
		return 0
	}
	ts, err := c.targets(c.args)
	if err != nil {
		return c.fail(err)
	}
	if files := c.list("filename"); len(files) > 0 {
		docs, errs := c.manifests(ctx, files)
		if len(errs) > 0 {
			return c.fail(errs...)
		}
		for _, d := range docs {
			ts = append(ts, target{d.res, []string{str(d.obj, "metadata", "name")}})
		}
	}
	if len(ts) == 0 {
		c.p.Errorf("You must specify the type of resource to get. Use \"kubectl api-resources\" for a complete list of supported resources.\n\n" +
			"error: Required resource not specified.\nUse \"kubectl explain <resource>\" for a detailed description of that resource (e.g. kubectl explain pods).\n" +
			"See 'kubectl get -h' for help and examples")
		return 1
	}
	if format != "" && format != "wide" {
		return c.printObjects(ctx, ts, format, spec)
	}
	return c.printTables(ctx, ts, format == "wide")
}

// where returns the namespace to list, empty for all.
func (c *cli) where() string {
	if c.on("all-namespaces") {
		return ""
	}
	return c.ns
}

// selectors returns the query that narrows a list as asked.
func (c *cli) selectors() string {
	q := url.Values{}
	if s := c.opt("selector"); s != "" {
		q.Set("labelSelector", s)
	}
	if s := c.opt("field-selector"); s != "" {
		q.Set("fieldSelector", s)
	}
	return q.Encode()
}

func (c *cli) printTables(ctx context.Context, ts []target, wide bool) int {
	const accept = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"
	all := c.on("all-namespaces")
	var errs []error
	shown := 0
	for _, t := range ts {
		var rows []any
		var columns []any
		paths := []string{pathOf(t.res, c.where(), "") + "?includeObject=Object&" + c.selectors()}
		if len(t.names) > 0 {
			paths = nil
			for _, n := range t.names {
				paths = append(paths, pathOf(t.res, c.ns, n)+"?includeObject=Object")
			}
		}
		for _, p := range paths {
			doc, err := c.call(ctx, http.MethodGet, p, accept, nil)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			rows, columns = append(rows, items(doc, "rows")...), items(doc, "columnDefinitions")
		}
		if len(rows) == 0 {
			continue
		}
		if by := c.opt("sort-by"); by != "" {
			if err := sortBy(rows, by); err != nil {
				return c.fail(err)
			}
		}
		if shown++; shown > 1 {
			c.p.Printf("\n")
		}
		w := tabs(c.p.Stdout)
		cells := make([]string, 0, len(columns)+2)
		if all && t.res.namespaced {
			cells = append(cells, "NAMESPACE")
		}
		for _, col := range columns {
			if wide || integer(col, 0, "priority") == 0 {
				cells = append(cells, strings.ToUpper(str(col, "name")))
			}
		}
		for _, l := range c.list("label-columns") {
			cells = append(cells, strings.ToUpper(path.Base(l)))
		}
		if c.on("show-labels") {
			cells = append(cells, "LABELS")
		}
		if !c.on("no-headers") {
			put(w, "%s\n", strings.Join(cells, "\t"))
		}
		for _, row := range rows {
			o := sub(row, "object")
			cells = cells[:0]
			if all && t.res.namespaced {
				cells = append(cells, str(o, "metadata", "namespace"))
			}
			for i, col := range columns {
				if !wide && integer(col, 0, "priority") != 0 {
					continue
				}
				text := cellText(at(row, "cells"), i)
				if i == 0 && (len(ts) > 1 || c.on("show-kind")) {
					text = nameOf(t.res, text)
				}
				cells = append(cells, text)
			}
			for _, l := range c.list("label-columns") {
				cells = append(cells, str(o, "metadata", "labels", l))
			}
			if c.on("show-labels") {
				cells = append(cells, none(labelText(sub(o, "metadata", "labels"))))
			}
			put(w, "%s\n", strings.Join(cells, "\t"))
		}
		flush(w)
	}
	if shown == 0 && len(errs) == 0 && !c.on("ignore-not-found") {
		if all || !slices.ContainsFunc(ts, func(t target) bool { return t.res.namespaced }) {
			c.p.Errorf("No resources found")
		} else {
			c.p.Errorf("No resources found in %s namespace.", c.ns)
		}
	}
	if (c.on("watch") || c.on("watch-only")) && c.p.Terminal() {
		<-ctx.Done() // nothing changes that the client did not change
	}
	return c.fail(errs...)
}

// cellText returns cell i of a table's row, up to the end of its first line.
func cellText(cells any, i int) string {
	list, _ := cells.([]any)
	if i >= len(list) || list[i] == nil {
		return "<none>"
	}
	text := fmt.Sprint(list[i])
	if end := strings.IndexAny(text, "\f\n\r"); end >= 0 {
		text = text[:end] + "..."
	}
	return text
}

// sortBy orders the rows of a table by a field of their objects.
func sortBy(rows []any, by string) error {
	by = strings.Trim(by, "{}")
	find, err := parsePath("{." + strings.TrimPrefix(by, ".") + "}")
	if err != nil {
		return err
	}
	value := func(row any) string { return find.text(at(row, "object")) }
	slices.SortStableFunc(rows, func(x, y any) int {
		a, b := value(x), value(y)
		m, err1 := strconv.ParseFloat(a, 64)
		n, err2 := strconv.ParseFloat(b, 64)
		if err1 == nil && err2 == nil {
			return cmp.Compare(m, n)
		}
		return strings.Compare(a, b)
	})
	return nil
}

func (c *cli) printObjects(ctx context.Context, ts []target, format, spec string) int {
	var found []any
	var names []string
	var errs []error
	single := len(ts) == 1 && len(ts[0].names) == 1
	for _, t := range ts {
		var list []any
		if len(t.names) == 0 {
			doc, err := c.call(ctx, http.MethodGet, pathOf(t.res, c.where(), "")+"?"+c.selectors(), "", nil)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, x := range items(doc, "items") { // which leave out their kind
				if o, ok := x.(object); ok {
					o["apiVersion"], o["kind"] = t.res.apiVersion(), t.res.kind
					list = append(list, o)
				}
			}
		}
		for _, n := range t.names {
			o, err := c.fetch(ctx, t.res, n)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			list = append(list, o)
		}
		for _, o := range list {
			if !c.on("show-managed-fields") {
				delete(sub(o, "metadata"), "managedFields")
			}
			names = append(names, nameOf(t.res, str(o, "metadata", "name")))
		}
		found = append(found, list...)
	}
	if single && len(errs) > 0 {
		return c.fail(errs...)
	}
	var doc any = object{"apiVersion": "v1", "kind": "List", "items": append([]any{}, found...), "metadata": object{"resourceVersion": ""}}
	if single {
		doc = found[0]
	}
	switch format {
	case "name":
		for _, n := range names {
			c.p.Printf("%s\n", n)
		}
	case "jsonpath":
		t, err := parsePath(spec)
		if err != nil {
			return c.fail(err)
		}
		c.p.Printf("%s", t.text(doc))
	case "custom-columns":
		return cmp.Or(c.customColumns(found, spec), c.fail(errs...))
	default:
		c.print(doc, format)
	}
	return c.fail(errs...)
}

// print writes doc as JSON or YAML.
func (c *cli) print(doc any, format string) {
	raw, err := json.MarshalIndent(doc, "", "    ")
	if err == nil && format == "yaml" {
		raw, err = toYAML(raw)
	} else {
		raw = append(raw, '\n')
	}
	if err == nil {
		c.p.Printf("%s", raw)
	}
}

func (c *cli) customColumns(list []any, spec string) int {
	if spec == "" {
		return c.errorf("custom-columns format specified but no custom columns given")
	}
	var heads []string
	var finds []*jsonPath
	for col := range strings.SplitSeq(spec, ",") {
		head, field, ok := strings.Cut(col, ":")
		if !ok {
			return c.errorf("unexpected custom-columns spec: %s, expected <header>:<json-path-expr>", col)
		}
		find, err := parsePath("{." + strings.TrimPrefix(strings.Trim(field, "{}"), ".") + "}")
		if err != nil {
			return c.fail(err)
		}
		heads, finds = append(heads, head), append(finds, find)
	}
	w := tabs(c.p.Stdout)
	if !c.on("no-headers") {
		put(w, "%s\n", strings.Join(heads, "\t"))
	}
	for _, o := range list {
		cells := make([]string, len(finds))
		for i, f := range finds {
			cells[i] = none(strings.Join(f.values(o), ","))
		}
		put(w, "%s\n", strings.Join(cells, "\t"))
	}
	flush(w)
	return 0
}

// runContainer runs cmd in a container of this cluster, or on the node if
// cfg is nil.
func (c *cli) runContainer(ctx context.Context, cmd string, cfg *env.ContainerConfig) webapp.Result {
	var out, errs bytes.Buffer
	sh := c.enter(cfg, false)
	if sh == nil {
		return webapp.Result{ExitCode: 137}
	}
	var in io.Reader = strings.NewReader("")
	if cfg != nil && cfg.Stdin != nil {
		in = bytes.NewReader(cfg.Stdin)
	}
	sh.Stdin, sh.Stdout, sh.Stderr = in, &out, &errs
	ctx, cancel := clock.WithBudget(ctx, time.Minute)
	defer cancel()
	status := sh.RunCommand(ctx, cmd)
	return webapp.Result{Stdout: out.String(), Stderr: errs.String(), ExitCode: status}
}

// enter returns a shell in a container, or root's on the node, that has the
// user's terminal if asked to. It is nil if containers start each other
// without end.
func (c *cli) enter(cfg *env.ContainerConfig, terminal bool) *shell.Shell {
	id := shell.Identity{User: "root", Group: "root", Dir: "/", Env: map[string]string{
		"HOME": "/root", "USER": "root", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}}
	var view *env.ContainerView
	if cfg != nil && c.a.View != nil {
		view = c.a.View(cmp.Or(c.host, c.p.Sh.FS), cfg)
	}
	if view == nil {
		return c.p.As(id)
	}
	id.Env, id.Dir = view.Env, cmp.Or(cfg.WorkDir, "/")
	sh := c.p.As(id)
	fsys := *sh.FS // with the session's hooks
	fsys.Base, fsys.Over = view.FS.Base, view.FS.Over
	if fsys.OnSampleWrite == nil { // the session's overlay has the hook
		host := c.p.Sh.FS
		fsys.OnSampleWrite = func(p string, data []byte, _ bool) { host.CaptureSample(p, fsys.SourceURL(p), data) }
	}
	if peer, ok := c.p.Sh.FS.Meta(env.MetaPeer); ok {
		fsys.SetMeta(env.MetaPeer, peer)
	}
	inner := shell.NewWithShell(&fsys, view.PID, id.Dir, id.Env, cmp.Or(view.Shell, "/bin/sh"))
	if !c.p.Adopt(inner) {
		return nil
	}
	inner.Cmds, inner.BusyBox = view.Commands, view.BusyBox
	if terminal {
		// Only a shell started from the session's has its terminal.
		sh.FS, sh.Cmds, sh.BusyBox, sh.PID = &fsys, view.Commands, view.BusyBox, view.PID
		return sh
	}
	return inner
}

// terminal gives the user's terminal to a shell in a container.
func (c *cli) terminal(ctx context.Context, t *webapp.Terminal) int {
	name := "/bin/sh"
	if f := strings.Fields(t.Cmd); len(f) > 0 {
		name = f[0]
	}
	return c.enter(t.Container, true).Exec(ctx, name, []string{name})
}
