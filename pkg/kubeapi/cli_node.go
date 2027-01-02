package kubeapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// logLine prints a message as k3s's programs log one.
func (c *cli) logLine(level, msg, more string) {
	c.p.Errorf("time=%q level=%s msg=%q%s", c.now().Format(time.RFC3339), level, msg, more)
}

// now is the time by the host's clock.
func (c *cli) now() time.Time { return time.Now().In(env.LocalZone(c.p)) }

// klog prints an error as Kubernetes's logging library does.
func (c *cli) klog(from, msg, more string) {
	c.p.Errorf("E%s %7d %s] %q %s", c.now().Format("0102 15:04:05.000000"), c.p.PID, from, msg, more)
}

// runtimeError prints what crictl logs of a failed call to containerd.
func (c *cli) runtimeError(what, desc, more string) string {
	err := "rpc error: code = NotFound desc = " + desc
	c.klog("log.go:32", what+" from runtime service failed", "err="+strconv.Quote(err)+" "+more)
	return err
}

func (c *cli) root() bool { return c.p.Sh.FS.User == "root" }

// k3s runs k3s itself.
func (c *cli) k3s(ctx context.Context, args []string) int {
	release := fmt.Sprintf("k3s version %s (%s)\ngo version %s\n", c.a.dist.version, c.a.dist.commit[:8], c.a.dist.golang)
	words := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
	switch {
	case slices.Contains(args, "--version") || slices.Contains(args, "-v"):
		c.p.Printf("%s", release)
		return 0
	case len(words) == 0 || words[0] == "help" || words[0] == "h":
		c.p.Printf("%s", c.help(strings.Join(words[min(1, len(words)):], " ")))
		return 0
	case slices.Contains(args, "--help") || slices.Contains(args, "-h"):
		c.p.Printf("%s", c.help(words[0]))
		return 0
	default:
	}
	rest := strings.Join(words[1:], " ")
	switch words[0] {
	case "server", "agent":
		if !c.root() {
			c.logLine("fatal", "Error: must run as root unless --rootless is specified", "")
			return 1
		}
		c.logLine("info", "Starting k3s "+c.a.dist.version+" ("+c.a.dist.commit[:8]+")", "")
		c.logLine("fatal", "Error: listen tcp :6443: bind: address already in use", "")
		return 1
	case "token":
		if rest == "list" || rest == "" {
			c.p.Printf("TOKEN     TTL       EXPIRES   USAGES    DESCRIPTION   EXTRA GROUPS\n")
			return 0
		}
		return c.p.Delegate(ctx)
	case "secrets-encrypt":
		if rest != "status" {
			return c.p.Delegate(ctx)
		}
		if !c.root() {
			c.logLine("fatal", "Error: open "+cmp.Or(c.p.Env["HOME"], "/")+"/.rancher/k3s/server/token: no such file or directory", "")
			return 1
		}
		c.p.Printf("Encryption Status: Disabled, no configuration file found\n")
		return 0
	case "etcd-snapshot":
		for _, f := range []string{"write-kubeconfig-mode", "disable", "disable", "kube-apiserver-arg", "kubelet-arg", "kubelet-arg"} {
			c.logLine("warning", "Unknown flag --"+f+" found in config.yaml, skipping\n", "")
		}
		c.logLine("fatal", "Error: see server log for details: etcd datastore disabled", "")
		return 1
	case "check-config", "certificate", "completion":
		return c.p.Delegate(ctx)
	default:
		c.p.Errorf("No help topic for '%s'", words[0])
		return 3
	}
}

// held is a container the node's runtime has.
type held struct {
	pod     object
	created time.Time
	id      string
	name    string
	image   string // as the pod names it
	state   string
	attempt int64
}

// node calls f with the cluster as this client sees it.
func (c *cli) node(ctx context.Context, f func(rq *request, v view) *status) error {
	r, err := c.request(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return err
	}
	rq := c.a.request(r, nil, idle)
	if st := rq.with(false, func(v view) *status { return f(rq, v) }); st != nil {
		return errors.New(st.message)
	}
	return nil
}

// containers returns the containers on the node, the latest first.
func (c *cli) containers(ctx context.Context) []held {
	var out []held
	err := c.node(ctx, func(_ *request, v view) *status {
		for _, pod := range v.list("pods", "") {
			for _, cs := range items(pod, "status", "containerStatuses") {
				h := held{pod: pod, name: str(cs, "name"), image: str(cs, "image"), attempt: integer(cs, 0, "restartCount")}
				_, h.id, _ = strings.Cut(str(cs, "containerID"), "://")
				when := str(cs, "state", "running", "startedAt")
				h.state = "Running"
				if when == "" {
					h.state = "Exited"
					when = cmp.Or(str(cs, "state", "terminated", "startedAt"), str(cs, "lastState", "terminated", "startedAt"))
				}
				if h.id == "" || when == "" {
					continue
				}
				h.created, _ = time.Parse(time.RFC3339, when) //nolint:errcheck // stored as such
				out = append(out, h)
			}
		}
		return nil
	})
	if err != nil {
		return nil
	}
	slices.SortStableFunc(out, func(x, y held) int { return y.created.Compare(x.created) })
	return out
}

// images returns the images the node holds, each once.
func (c *cli) images(ctx context.Context) []image {
	var out []image
	err := c.node(ctx, func(_ *request, v view) *status {
		seen := map[string]bool{}
		add := func(ref string) {
			if im := c.a.resolve(ref); !seen[im.id] {
				seen[im.id] = true
				out = append(out, im)
			}
		}
		add(c.a.dist.pause)
		for _, pod := range v.list("pods", "") {
			for _, ct := range items(pod, "spec", "containers") {
				if ref := str(ct, "image"); c.a.unpullable(ref) == "" {
					add(ref)
				}
			}
		}
		for ref, at := range v.cl.pulled {
			if !at.After(v.now) && c.a.unpullable(ref) == "" {
				add(ref)
			}
		}
		return nil
	})
	if err != nil {
		return nil
	}
	slices.SortFunc(out, func(x, y image) int { return cmp.Or(strings.Compare(x.repo, y.repo), strings.Compare(x.tag, y.tag)) })
	return out
}

// size formats bytes as Docker's units package does.
func size(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "kB", "MB"} {
		if f < 1000 {
			return strconv.FormatFloat(f, 'g', 3, 64) + u
		}
		f /= 1000
	}
	return strconv.FormatFloat(f, 'g', 3, 64) + "GB"
}

// ago says roughly how long since t, as Docker's units package does.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	n := func(x float64, unit string) string { return strconv.Itoa(int(x)) + " " + unit + " ago" }
	switch {
	case d < time.Second:
		return "Less than a second ago"
	case d < 2*time.Second:
		return "1 second ago"
	case d < time.Minute:
		return n(d.Seconds(), "seconds")
	case d < 2*time.Minute:
		return "About a minute ago"
	case d < time.Hour:
		return n(d.Minutes(), "minutes")
	case d.Hours()+0.5 < 2:
		return "About an hour ago"
	case d < 48*time.Hour:
		return n(d.Hours()+0.5, "hours")
	case d < 14*24*time.Hour:
		return n(d.Hours()/24, "days")
	case d < 60*24*time.Hour:
		return n(d.Hours()/24/7, "weeks")
	case d < 2*365*24*time.Hour:
		return n(d.Hours()/24/30, "months")
	default:
		return n(d.Hours()/24/365, "years")
	}
}

// pull has the node fetch an image, and reports whether it can.
func (c *cli) pull(ctx context.Context, ref string) error {
	r, err := c.request(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return err
	}
	rq := c.a.request(r, nil, idle)
	if why := c.a.unpullable(ref); why != "" {
		return errors.New(why)
	}
	if !dockerapi.ValidRef(dockerapi.NormalizeRef(ref)) {
		return fmt.Errorf("failed to resolve reference %q: object required", ref)
	}
	had := false
	_ = rq.with(true, func(v view) *status { // the image is pulled whatever else fails
		if had = v.hasImage(ref); !had {
			v.cl.pulled[fullRef(ref)] = v.now
		}
		return nil
	})
	if !had {
		c.pause(ctx, min(20*time.Second, 900*time.Millisecond+time.Duration(c.a.resolve(ref).size/18_000)*time.Millisecond))
	}
	rq.fetched(ref)
	for _, p := range rq.packages {
		if c.p.Sh.FS.OnPackage != nil {
			c.p.Sh.FS.OnPackage(p)
		}
	}
	return nil
}

// crictl runs crictl with args.
func (c *cli) crictl(ctx context.Context, args []string) int {
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v") {
		c.p.Printf("crictl github.com/k3s-io/containerd/v2 v1.34.0-k3s2 \n")
		return 0
	}
	if !c.root() {
		c.logLine("warning", "Failed to stat "+dataDir+"/agent/etc/crictl.yaml: permission denied", "")
		missing := dataDir + "/data/" + c.a.dist.bundle + "/bin/crictl.yaml"
		c.logLine("warning", `Config "" does not exist, trying next: "`+missing+`"`, "")
		c.logLine("fatal", "load config file: stat "+missing+": no such file or directory", "")
		return 1
	}
	flags := map[string]bool{}
	var words []string
	value := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case len(words) > 0 && words[0] == "exec" && len(words) > 1, !strings.HasPrefix(a, "-"):
			words = append(words, a)
		case slices.Contains([]string{
			"--name", "--pod", "-p", "--namespace", "--tail", "--state", "-s", "-o", "--output", "--label", "-r",
			"--timeout", "-t", "--runtime-endpoint", "-c",
		}, a) &&
			(len(words) == 0 || words[0] != "exec"):
			if i++; i < len(args) && a == "--tail" {
				value = args[i]
			}
		default:
			for f := range strings.SplitSeq(strings.TrimLeft(a, "-"), "") {
				if !strings.HasPrefix(a, "--") {
					flags[f] = true
				}
			}
			flags[strings.TrimLeft(a, "-")] = true
		}
	}
	if len(words) == 0 {
		c.p.Printf("%s", c.help(""))
		return 0
	}
	if flags["help"] || flags["h"] {
		c.p.Printf("%s", c.help(words[0]))
		return 0
	}
	quiet, all := flags["q"] || flags["quiet"], flags["a"] || flags["all"]
	now := time.Now().UTC()
	w := tabwriterAt(c.p.Stdout, 20)
	switch words[0] {
	case "version":
		c.p.Printf("Version:  0.1.0\nRuntimeName:  containerd\nRuntimeVersion:  %s\nRuntimeApiVersion:  v1\n", "v"+c.a.dist.containerd)
	case "ps":
		if !quiet {
			put(w, "CONTAINER\tIMAGE\tCREATED\tSTATE\tNAME\tATTEMPT\tPOD ID\tPOD\tNAMESPACE\n")
		}
		for _, h := range c.containers(ctx) {
			if h.state != "Running" && !all {
				continue
			}
			if quiet {
				c.p.Printf("%s\n", h.id)
				continue
			}
			put(w, "%.13s\t%s\t%s\t%s\t%s\t%d\t%.13s\t%s\t%s\n", h.id, strings.TrimPrefix(c.a.resolve(h.image).id, "sha256:")[:13],
				ago(now, h.created), h.state,
				h.name, h.attempt, c.a.sandboxID(h.pod), str(h.pod, "metadata", "name"), str(h.pod, "metadata", "namespace"))
		}
		flush(w)
	case "pods":
		if !quiet {
			put(w, "POD ID\tCREATED\tSTATE\tNAME\tNAMESPACE\tATTEMPT\tRUNTIME\n")
		}
		err := c.node(ctx, func(_ *request, v view) *status {
			pods := v.list("pods", "")
			slices.SortStableFunc(pods, func(x, y object) int {
				return strings.Compare(str(y, "status", "startTime"), str(x, "status", "startTime"))
			})
			for _, p := range pods {
				id := c.a.sandboxID(p)
				if quiet {
					c.p.Printf("%s\n", id)
					continue
				}
				state := "Ready"
				if phase := str(p, "status", "phase"); phase == "Succeeded" || phase == "Failed" {
					state = "NotReady"
				}
				began, err := time.Parse(time.RFC3339, str(p, "status", "startTime"))
				if err != nil {
					began = now
				}
				put(w, "%.13s\t%s\t%s\t%s\t%s\t0\t(default)\n", id, ago(now, began), state, str(p, "metadata", "name"),
					str(p, "metadata", "namespace"))
			}
			return nil
		})
		if err != nil {
			return c.fail(err)
		}
		flush(w)
	case "images", "image", "img":
		if !quiet {
			put(w, "IMAGE\tTAG\tIMAGE ID\tSIZE\n")
		}
		for _, im := range c.images(ctx) {
			if quiet {
				c.p.Printf("%s\n", im.id)
				continue
			}
			put(w, "%s\t%s\t%s\t%s\n", im.repo, cmp.Or(im.tag, noneText), strings.TrimPrefix(im.id, "sha256:")[:13], size(im.size))
		}
		flush(w)
	case "pull":
		if len(words) != 2 {
			c.logLine("fatal", "image reference argument required", "")
			return 1
		}
		if err := c.pull(ctx, words[1]); err != nil {
			c.logLine("fatal", "pulling image: "+err.Error(), "")
			return 1
		}
		c.p.Printf("Image is up to date for %s\n", c.a.resolve(words[1]).id)
	case "rmi":
		if len(words) == 1 {
			c.logLine("fatal", "at least one image name or ID is required", "")
			return 1
		}
		for _, ref := range words[1:] {
			found := slices.ContainsFunc(c.images(ctx), func(im image) bool {
				return im.id == c.a.resolve(ref).id || strings.HasPrefix(im.id, "sha256:"+ref)
			})
			if !found {
				c.p.Errorf("no such image %s", ref)
				return 1
			}
			_ = c.node(ctx, func(_ *request, v view) *status { // it only fails to build the cluster
				delete(v.cl.pulled, fullRef(ref))
				return nil
			})
			c.p.Printf("Deleted: %s\n", fullRef(ref))
		}
	case "exec", "logs", "inspect", "stop", "rm":
		return c.crictlOn(ctx, words, flags, value)
	default:
		if c.help(words[0]) == "" {
			c.p.Errorf("No help topic for '%s'", words[0])
			return 3
		}
		return c.p.Delegate(ctx)
	}
	return 0
}

// crictlOn does something with a container.
func (c *cli) crictlOn(ctx context.Context, words []string, flags map[string]bool, tail string) int {
	if len(words) < 2 {
		c.logLine("fatal", "ID cannot be empty", "")
		return 1
	}
	all := c.containers(ctx)
	i := slices.IndexFunc(all, func(h held) bool { return strings.HasPrefix(h.id, words[1]) })
	if i < 0 {
		id := "containerID=" + strconv.Quote(words[1])
		if words[0] == "exec" {
			argv, err := json.Marshal(words[2:])
			if err != nil {
				return 1
			}
			c.p.Errorf("execing command in container %s: %s", words[1],
				c.runtimeError("Exec cmd", "failed to find container "+strconv.Quote(words[1])+" in store: not found", id+" cmd="+string(argv)))
			return 1
		}
		why := c.runtimeError("ContainerStatus", "an error occurred when try to find container "+strconv.Quote(words[1])+": not found", id)
		if words[0] == "inspect" {
			why = "get the status of containers: get container status: " + why
		}
		c.logLine("fatal", why, "")
		return 1
	}
	h := all[i]
	c.ns = str(h.pod, "metadata", "namespace")
	name := str(h.pod, "metadata", "name")
	c.opts = map[string][]string{}
	if tail != "" {
		c.opts["tail"] = []string{tail}
	}
	switch words[0] {
	case "exec":
		ct, st := pickContainer(h.pod, h.name)
		if st != nil || len(words) < 3 {
			return c.p.Delegate(ctx)
		}
		return c.execIn(ctx, h.pod, ct, words[2:], flags["i"], flags["t"])
	case "logs":
		c.cert = c.a.adminCert()
		return c.printLog(ctx, name, h.name, "")
	case "stop", "rm":
		if words[0] == "rm" && h.state == "Running" && !flags["f"] && !flags["force"] {
			c.p.Errorf("container %q is running, please stop it first", h.id)
			return 1
		}
		c.p.Printf("%s\n", words[1])
		return 0
	default:
		return c.p.Delegate(ctx)
	}
}

// ctr runs ctr with args.
func (c *cli) ctr(ctx context.Context, args []string) int {
	// K3s sets the namespace for its own client.
	ns, sock, v := "k8s.io", "/run/k3s/containerd/containerd.sock", "v"+c.a.dist.containerd
	revision, golang := "", c.a.dist.golang
	if c.a.EKS != nil {
		ns, sock, v = cmp.Or(c.p.Env["CONTAINERD_NAMESPACE"], "default"), "/run/containerd/containerd.sock", c.a.dist.containerd
		revision, golang = eksContainerdRevision, "go1.23.8"
	}
	for len(args) > 1 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-n" || args[0] == "--namespace" || args[0] == "-a" || args[0] == "--address" {
			if args[0][1] == 'n' || args[0] == "--namespace" {
				ns = args[1]
			}
			args = args[1:]
		}
		args = args[1:]
	}
	var flags, words []string
	for i, a := range args {
		if len(words) > 0 && words[0] == "run" {
			words = append(words, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
		} else {
			words = append(words, a)
		}
	}
	if len(words) == 0 {
		c.p.Printf("%s", c.help(""))
		return 0
	}
	alias := map[string]string{
		"i": "images", "image": "images", "c": "containers", "container": "containers", "t": "tasks", "task": "tasks", "ns": "namespaces",
		"namespace": "namespaces",
		"plugin":    "plugins", "r": "run",
	}
	tool := cmp.Or(alias[words[0]], words[0])
	if c.help(tool) == "" {
		c.p.Errorf("No help topic for '%s'", words[0])
		return 3
	}
	if slices.Contains(flags, "--help") || slices.Contains(flags, "-h") || len(words) == 1 && tool != "version" && tool != "run" {
		c.p.Printf("%s", c.help(tool))
		return 0
	}
	if tool == "version" {
		c.p.Printf("Client:\n  Version:  %s\n  Revision: %s\n  Go version: %s\n\n", v, revision, golang)
	}
	if !c.root() {
		refused := `connection error: desc = "transport: Error while dialing: dial unix ` + sock + `: connect: permission denied"`
		c.logLine("warning", "Failed to check deprecations", " error="+strconv.Quote(refused))
		what := ""
		switch {
		case tool == "version":
			what = "rpc error: code = Unavailable desc = "
		case tool == "images" && words[1] == "ls":
			what = "failed to list images: "
		default:
		}
		c.p.Errorf("ctr: %s%s", what, refused)
		return 1
	}
	quiet := slices.Contains(flags, "-q") || slices.Contains(flags, "--quiet")
	w := tabwriterAt(c.p.Stdout, 1)
	switch tool {
	case "version":
		c.p.Printf("Server:\n  Version:  %s\n  Revision: %s\n  UUID: %s\n", v, revision, c.a.uid("containerd"))
	case "namespaces":
		put(w, "NAME\tLABELS\t\nk8s.io\t\t\n")
		if quiet {
			c.p.Printf("k8s.io\n")
			return 0
		}
		flush(w)
	case "images":
		return c.ctrImages(ctx, ns, words, flags, quiet)
	case "containers", "tasks":
		if words[1] != "ls" && words[1] != "list" {
			return c.p.Delegate(ctx)
		}
		c.ctrList(ctx, tool, ns, quiet)
	case "run":
		return c.ctrRun(ctx, words[1:])
	default:
		return c.p.Delegate(ctx)
	}
	return 0
}

func (c *cli) ctrList(ctx context.Context, tool, ns string, quiet bool) {
	w := tabwriterAt(c.p.Stdout, 4)
	if !quiet {
		if tool == "tasks" {
			put(w, "TASK\tPID\tSTATUS\t\n")
		} else {
			put(w, "CONTAINER\tIMAGE\tRUNTIME\t\n")
		}
	}
	if ns == "k8s.io" {
		pids := map[string]int{}
		for _, d := range c.a.Daemons() {
			pids[d.Args] = d.PID
		}
		type row struct {
			id, image string
			running   bool
		}
		var rows []row
		seen := map[string]bool{}
		for _, h := range c.containers(ctx) {
			rows = append(rows, row{h.id, fullRef(h.image), h.state == "Running"})
			if box := c.a.sandboxID(h.pod); !seen[box] {
				seen[box] = true
				rows = append(rows, row{box, fullRef(c.a.dist.pause), h.state == "Running"})
			}
		}
		slices.SortFunc(rows, func(x, y row) int { return strings.Compare(x.id, y.id) })
		for i, r := range rows {
			switch {
			case tool == "tasks" && !r.running:
			case quiet:
				c.p.Printf("%s\n", r.id)
			case tool == "tasks":
				put(w, "%s\t%d\tRUNNING\t\n", r.id, c.a.PID+620+i*49)
			default:
				put(w, "%s\t%s\tio.containerd.runc.v2\t\n", r.id, r.image)
			}
		}
	}
	flush(w)
}

func (c *cli) ctrImages(ctx context.Context, ns string, words, flags []string, quiet bool) int {
	switch words[1] {
	case "ls", "list":
		rows := map[string]image{}
		if ns == "k8s.io" {
			for _, im := range c.images(ctx) {
				if im.tag != "" {
					rows[im.repo+":"+im.tag] = im
				}
				rows[im.repo+"@"+im.digest], rows[im.id] = im, im
			}
		}
		refs := slices.Sorted(maps.Keys(rows))
		if quiet {
			for _, ref := range refs {
				c.p.Printf("%s\n", ref)
			}
			return 0
		}
		w := tabwriterAt(c.p.Stdout, 1)
		put(w, "REF\tTYPE\tDIGEST\tSIZE\tPLATFORMS\tLABELS\t\n")
		for _, ref := range refs {
			im := rows[ref]
			kind := "application/vnd.oci.image.index.v1+json"
			if im.docker {
				kind = "application/vnd.docker.distribution.manifest.list.v2+json"
			}
			put(w, "%s\t%s\t%s\t%s\t%s\tio.cri-containerd.image=managed\t\n", ref, kind, im.digest, binarySize(im.size, 3), im.platforms)
		}
		flush(w)
	case "pull":
		if len(words) < 3 {
			c.p.Errorf("ctr: please provide an image reference to pull")
			return 1
		}
		ref := words[len(words)-1]
		if !strings.Contains(ref, "/") || !strings.ContainsAny(path.Base(ref), ":@") {
			c.p.Errorf("ctr: failed to resolve image: object required")
			return 1
		}
		began := time.Now()
		if err := c.pull(ctx, ref); err != nil {
			c.p.Errorf("ctr: %v", err)
			return 1
		}
		im := c.a.resolve(ref)
		c.pulled(ref, &im, time.Since(began))
	case "rm", "remove", "delete", "del":
		for _, ref := range words[2:] {
			_ = c.node(ctx, func(_ *request, v view) *status { // it only fails to build the cluster
				delete(v.cl.pulled, fullRef(ref))
				return nil
			})
			c.p.Printf("%s\n", ref)
		}
	default:
		return c.p.Delegate(ctx)
	}
	return 0
}

// binarySize formats bytes as ctr does, with units of the given width.
func binarySize(n int64, width int) string {
	f, unit := float64(n), "B"
	for _, u := range []string{"KiB", "MiB", "GiB"} {
		if f < 1024 {
			break
		}
		f, unit = f/1024, u
	}
	return fmt.Sprintf("%.1f %-*s", f, width, unit)
}

// pulled draws the last frame of ctr's progress in fetching an image, which
// it draws again and again as parts of it arrive.
func (c *cli) pulled(ref string, im *image, took time.Duration) {
	line := func(tree, what, id, status string) {
		c.p.Printf("%-40s\t%-11s\t|\x1b[32m%s\x1b[0m|\t\n", tree+what+" ("+id+")", status, strings.Repeat("+", 38))
	}
	part := func(name string, i int) string { return hashText(name + strconv.Itoa(i) + im.digest)[:12] }
	kind := "application/vnd.oci.image.index.v1+json"
	if im.docker {
		kind = "application/vnd.docker.distribution.manifest.list.v2+json"
	}
	c.p.Printf("%-40s\tfetching image content\t\n", ref)
	line("└──", "index", strings.TrimPrefix(im.digest, "sha256:")[:12], "complete")
	platforms := strings.Split(im.platforms, ",")
	for i, p := range platforms {
		tree, below := "   ├──", "   │  "
		if i == len(platforms)-1 {
			tree, below = "   └──", "      "
		}
		line(tree, "manifest", part("manifest", i), "complete")
		if strings.HasPrefix(p, "linux/"+c.a.Arch) {
			line(below+"├──", "config", strings.TrimPrefix(im.id, "sha256:")[:12], "complete")
			line(below+"└──", "layer", part("layer", i), "extracted")
			continue
		}
		line(below+"└──", "config", part("config", i), "complete")
	}
	c.p.Printf("%s %s\nCompleted pull from OCI Registry (%s)\telapsed: %.1f s\ttotal:  %s\t(%s/s)\t\n", kind, im.digest, ref, took.Seconds(),
		strings.TrimSuffix(binarySize(im.size, 0), "B"), binarySize(int64(float64(im.size)/max(took.Seconds(), 0.1)), 0))
}

// ctrRun is ctr run.
func (c *cli) ctrRun(ctx context.Context, args []string) int {
	cfg := &env.ContainerConfig{}
	detach, tty := false, false
	takes := []string{
		"--runtime", "--snapshotter", "--env", "--mount", "--label", "--user", "--cwd", "--gpus", "--memory-limit", "--cpus", "--hostname",
		"--with-ns", "--cap-add",
		"--pid-file", "--platform", "--annotation", "--device", "--config", "--log-uri", "--seccomp-profile", "--apparmor-profile", "--env-file",
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, val, given := strings.Cut(args[0], "=")
		args = args[1:]
		if !given && slices.Contains(takes, name) && len(args) > 0 {
			val, args = args[0], args[1:]
		}
		switch name {
		case "--privileged":
			cfg.Privileged = true
		case "--net-host":
			cfg.HostNetwork = true
		case "-d", "--detach":
			detach = true
		case "-t", "--tty":
			tty = true
		case "--cwd":
			cfg.WorkDir = val
		case "--env":
			cfg.Env = append(cfg.Env, val)
		case "--with-ns":
			cfg.HostPID = cfg.HostPID || strings.HasPrefix(val, "pid:")
		case "--mount":
			m := env.ContainerMount{}
			for part := range strings.SplitSeq(val, ",") {
				k, v, _ := strings.Cut(part, "=")
				switch k {
				case "src", "source":
					m.Source = v
				case "dst", "destination", "target":
					m.Target = v
				case "options":
					m.ReadOnly = slices.Contains(strings.Split(v, ":"), "ro")
				default:
				}
			}
			cfg.Mounts = append(cfg.Mounts, m)
		default:
		}
	}
	if len(args) < 2 {
		c.p.Errorf("ctr: %s must be specified", map[bool]string{true: "image ref", false: "container id"}[len(args) == 0])
		return 1
	}
	ref, id, argv := args[0], args[1], args[2:]
	if !slices.ContainsFunc(c.images(ctx), func(im image) bool { return im.id == c.a.resolve(ref).id }) || fullRef(ref) != ref {
		c.p.Errorf("ctr: image %q: not found", ref)
		return 1
	}
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	cfg.Image, cfg.Hostname, cfg.Argv = dockerapi.NormalizeRef(ref), c.a.Hostname, argv
	if shellless(ref) {
		c.p.Errorf("ctr: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: %s", notFoundBy(argv[0]))
		return 1
	}
	if interactive(argv) && tty && c.p.Terminal() {
		return c.terminal(ctx, &webapp.Terminal{Container: cfg, Cmd: argv[0]})
	}
	if c.p.Stdin != nil && !c.p.Terminal() {
		cfg.Stdin, _ = io.ReadAll(io.LimitReader(c.p.Stdin, maxStdin)) //nolint:errcheck // the command gets what there is
	}
	if detach {
		ctx, _ = clock.Detached(ctx)
	}
	res := c.runContainer(ctx, commandLine(argv), cfg)
	if absent(argv, &res) {
		c.p.Errorf("ctr: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: %s", notFoundBy(argv[0]))
		return 1
	}
	if detach {
		_ = id
		return 0
	}
	c.p.Printf("%s", res.Stdout)
	if res.Stderr != "" {
		_, _ = io.WriteString(c.p.Stderr, res.Stderr) //nolint:errcheck // a shell's output
	}
	return res.ExitCode
}
