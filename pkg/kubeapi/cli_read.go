package kubeapi

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (c *cli) version(context.Context) int {
	var info object
	if doc, err := decodeJSON([]byte(c.a.personalize(string(c.a.rel.read("disc/version.json"))))); err == nil {
		info, _ = doc.(object)
	}
	client := object{}
	for k, v := range info {
		if !strings.HasPrefix(k, "emulation") && !strings.HasPrefix(k, "minCompat") {
			client[k] = v
		}
	}
	if c.release != "" {
		client["gitVersion"], client["minor"] = c.release, strings.Split(c.release, ".")[1]
	}
	switch f := c.opt("output"); f {
	case "json", "yaml":
		doc := object{"clientVersion": client, "kustomizeVersion": "v5.7.1"}
		if !c.on("client") {
			doc["serverVersion"] = info
		}
		if f == "yaml" {
			c.print(doc, f)
			break
		}
		c.p.Printf("%s\n", versionJSON(doc))
	case "":
		c.p.Printf("Client Version: %s\nKustomize Version: v5.7.1\n", cmp.Or(c.release, c.a.dist.version))
		if !c.on("client") {
			c.p.Printf("Server Version: %s\n", c.a.dist.version)
		}
	default:
		return c.errorf("--output must be 'yaml' or 'json'")
	}
	return 0
}

// versionJSON encodes versions with their fields in the order Go's structs
// have them.
func versionJSON(doc object) string {
	var b strings.Builder
	b.WriteString("{\n")
	first := true
	for _, side := range []string{"clientVersion", "kustomizeVersion", "serverVersion"} {
		v, ok := doc[side]
		if !ok {
			continue
		}
		if !first {
			b.WriteString(",\n")
		}
		first = false
		o, ok := v.(object)
		if !ok {
			fmt.Fprintf(&b, "  %q: %q", side, v)
			continue
		}
		fmt.Fprintf(&b, "  %q: {", side)
		sep := "\n"
		for _, k := range []string{
			"major", "minor", "emulationMajor", "emulationMinor", "minCompatibilityMajor", "minCompatibilityMinor",
			"gitVersion", "gitCommit", "gitTreeState", "buildDate", "goVersion", "compiler", "platform",
		} {
			if x := str(o, k); x != "" {
				fmt.Fprintf(&b, "%s    %q: %q", sep, k, x)
				sep = ",\n"
			}
		}
		b.WriteString("\n  }")
	}
	b.WriteString("\n}")
	return b.String()
}

func (c *cli) clusterInfo(ctx context.Context) int {
	if len(c.args) > 0 {
		return c.p.Delegate(ctx)
	}
	color := func(text, code string) string {
		if c.p.Terminal() {
			return "\x1b[" + code + "m" + text + "\x1b[0m"
		}
		return text
	}
	server := "https://127.0.0.1:" + strconv.Itoa(Port)
	if c.a.EKS != nil {
		server = "https://" + eksServiceIP + ":443"
	}
	found, err := c.fetchAll(ctx, c.a.rel.lookup("v1", "services"), "kube-system", "kubernetes.io/cluster-service=true")
	if err != nil {
		return c.fail(err)
	}
	c.p.Printf("%s is running at %s\n", color("Kubernetes control plane", "0;32"), color(server, "0;33"))
	for _, svc := range found {
		name := str(svc, "metadata", "name")
		shown := cmp.Or(str(svc, "metadata", "labels", "kubernetes.io/name"), name)
		where := name
		if ports := items(svc, "spec", "ports"); len(ports) > 0 {
			port := str(ports[0], "name")
			if port != "" {
				where = name + ":" + port
			}
			if port == "https" || fmt.Sprint(at(ports[0], "port")) == "443" {
				where = "https:" + name + ":" + port
			}
		}
		c.p.Printf("%s is running at %s\n", color(shown, "0;32"), color(server+"/api/v1/namespaces/kube-system/services/"+where+"/proxy", "0;33"))
	}
	c.p.Printf("\nTo further debug and diagnose cluster problems, use 'kubectl cluster-info dump'.\n")
	return 0
}

func (c *cli) apiResources(context.Context) int {
	w := tabs(c.p.Stdout)
	format := c.opt("output")
	if !c.on("no-headers") && format != "name" {
		put(w, "NAME\tSHORTNAMES\tAPIVERSION\tNAMESPACED\tKIND")
		if format == "wide" {
			put(w, "\tVERBS\tCATEGORIES")
		}
		put(w, "\n")
	}
	seen := map[string]bool{}
	list := slices.Clone(c.a.rel.resources)
	slices.SortStableFunc(list, func(x, y *resource) int {
		return cmp.Or(strings.Compare(x.group, y.group), strings.Compare(x.name, y.name))
	})
	for _, r := range list {
		group, filter := c.opts["api-group"], c.opts["namespaced"]
		if strings.Contains(r.name, "/") || len(r.verbs) == 0 || seen[r.qualified()] || group != nil && c.opt("api-group") != r.group ||
			filter != nil && c.on("namespaced") != r.namespaced {
			continue
		}
		seen[r.qualified()] = true
		if verbs := c.list("verbs"); slices.ContainsFunc(verbs, func(v string) bool { return !slices.Contains(r.verbs, v) }) {
			continue
		}
		if format == "name" {
			c.p.Printf("%s\n", r.qualified())
			continue
		}
		version := r.apiVersion()
		if r.name == "horizontalpodautoscalers" {
			version = "autoscaling/v2"
		}
		put(w, "%s\t%s\t%s\t%v\t%s", r.name, strings.Join(r.short, ","), version, r.namespaced, r.kind)
		if format == "wide" {
			put(w, "\t%s\t%s", strings.Join(r.verbs, ","), strings.Join(r.categories, ","))
		}
		put(w, "\n")
	}
	flush(w)
	return 0
}

func (c *cli) apiVersions(context.Context) int {
	seen := map[string]bool{}
	for _, r := range c.a.rel.resources {
		seen[r.apiVersion()] = true
	}
	for _, v := range slices.Sorted(maps.Keys(seen)) {
		c.p.Printf("%s\n", v)
	}
	return 0
}

func (c *cli) canI(ctx context.Context) int {
	if c.on("list") {
		return c.allRules(ctx)
	}
	if len(c.args) < 2 {
		return c.errorf("you must specify two arguments: verb resource or verb resource/resourceName.\nSee 'kubectl auth can-i -h' for help and examples.")
	}
	verb, what := c.args[0], c.args[1]
	spec := object{}
	if strings.HasPrefix(what, "/") {
		spec["nonResourceAttributes"] = object{"verb": verb, "path": what}
	} else {
		kind, name, _ := strings.Cut(what, "/")
		attr := object{"verb": verb, "resource": kind, "name": name, "subresource": c.opt("subresource")}
		r := c.resource(kind)
		switch {
		case r != nil:
			attr["resource"], attr["group"] = r.name, r.group
			if r.namespaced && !c.on("all-namespaces") {
				attr["namespace"] = c.ns
			} else if !r.namespaced {
				c.p.Errorf("Warning: resource '%s' is not namespace scoped\n", kind)
			}
		case kind != "*":
			c.p.Errorf("Warning: the server doesn't have a resource type '%s'\n", kind)
			attr["namespace"] = c.ns
		default:
		}
		spec["resourceAttributes"] = attr
	}
	doc, err := c.call(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "",
		object{"kind": "SelfSubjectAccessReview", "apiVersion": "authorization.k8s.io/v1", "spec": spec})
	if err != nil {
		return c.fail(err)
	}
	answer, status := "no", 1
	if truth(doc, "status", "allowed") {
		answer, status = "yes", 0
	}
	if !c.on("quiet") {
		c.p.Printf("%s\n", answer)
	}
	return status
}

func (c *cli) allRules(ctx context.Context) int {
	doc, err := c.call(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", "",
		object{"kind": "SelfSubjectRulesReview", "apiVersion": "authorization.k8s.io/v1", "spec": object{"namespace": c.ns}})
	if err != nil {
		return c.fail(err)
	}
	w := tabs(c.p.Stdout)
	if !c.on("no-headers") {
		put(w, "Resources\tNon-Resource URLs\tResource Names\tVerbs\n")
	}
	type row struct{ group, res, urls, names, verbs string }
	var rows []row
	for _, r := range items(doc, "status", "resourceRules") {
		groups := texts(items(r, "apiGroups"))
		if len(groups) == 0 {
			groups = []string{""}
		}
		for _, g := range groups {
			for _, res := range texts(items(r, "resources")) {
				if g != "" {
					res += "." + g
				}
				rows = append(rows, row{g, res, "[]", fmt.Sprint(texts(items(r, "resourceNames"))), fmt.Sprint(texts(items(r, "verbs")))})
			}
		}
	}
	for _, r := range items(doc, "status", "nonResourceRules") {
		for _, u := range texts(items(r, "nonResourceURLs")) {
			rows = append(rows, row{"~", "", "[" + u + "]", "[]", fmt.Sprint(texts(items(r, "verbs")))})
		}
	}
	// What may do anything comes first.
	slices.SortStableFunc(rows, func(x, y row) int {
		return cmp.Or(cmp.Compare(boolInt(x.verbs != "[*]"), boolInt(y.verbs != "[*]")), strings.Compare(x.group, y.group),
			strings.Compare(x.res, y.res), strings.Compare(x.urls, y.urls))
	})
	for _, r := range rows {
		put(w, "%s\t%s\t%s\t%s\n", r.res, r.urls, r.names, r.verbs)
	}
	flush(w)
	return 0
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (c *cli) whoami(ctx context.Context) int {
	doc, err := c.call(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews", "",
		object{"kind": "SelfSubjectReview", "apiVersion": "authentication.k8s.io/v1"})
	if err != nil {
		return c.fail(err)
	}
	if f := c.opt("output"); f == "json" || f == "yaml" {
		c.print(doc, f)
		return 0
	}
	who := sub(doc, "status", "userInfo")
	w := tabs(c.p.Stdout)
	put(w, "ATTRIBUTE\tVALUE\nUsername\t%s\n", str(who, "username"))
	if uid := str(who, "uid"); uid != "" {
		put(w, "UID\t%s\n", uid)
	}
	put(w, "Groups\t%v\n", texts(items(who, "groups")))
	for _, k := range slices.Sorted(maps.Keys(sub(who, "extra"))) {
		put(w, "Extra: %s\t%v\n", k, texts(items(who, "extra", k)))
	}
	flush(w)
	return 0
}

// parseUsage returns a metric such as 5000000n or 1200Ki in milli-CPUs or
// bytes.
func parseUsage(s string) int64 {
	digits := strings.TrimRight(s, "numkKMGi")
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0
	}
	switch s[len(digits):] {
	case "n":
		return (n + 999_999) / 1_000_000
	case "u":
		return (n + 999) / 1000
	case "Ki":
		return n << 10
	case "Mi":
		return n << 20
	case "Gi":
		return n << 30
	case "":
		return n * 1000
	default:
		return n
	}
}

func (c *cli) top(ctx context.Context) int {
	nodes := c.verb == "top node"
	r := c.a.rel.lookup("metrics.k8s.io/v1beta1", "pods")
	if len(c.args) > 0 && !nodes {
		if _, err := c.fetch(ctx, c.a.rel.lookup("v1", "pods"), c.args[0]); err != nil {
			return c.fail(err)
		}
	}
	if nodes {
		r = c.a.rel.lookup("metrics.k8s.io/v1beta1", "nodes")
	}
	var list []any
	var err error
	if len(c.args) > 0 {
		var o object
		o, err = c.fetch(ctx, r, c.args[0])
		list = []any{o}
	} else {
		list, err = c.fetchAll(ctx, r, c.where(), c.opt("selector"))
	}
	if err != nil {
		return c.fail(err)
	}
	if len(list) == 0 {
		c.p.Errorf("No resources found in %s namespace.", c.ns)
		return 0
	}
	all := c.on("all-namespaces")
	w := tabs(c.p.Stdout)
	head := []string{"NAME", "CPU(cores)", "MEMORY(bytes)"}
	switch {
	case nodes:
		head = []string{"NAME", "CPU(cores)", "CPU(%)", "MEMORY(bytes)", "MEMORY(%)"}
	case c.on("containers"):
		head = []string{"POD", "NAME", "CPU(cores)", "MEMORY(bytes)"}
	default:
	}
	if all && !nodes {
		head = append([]string{"NAMESPACE"}, head...)
	}
	if !c.on("no-headers") {
		put(w, "%s\t\n", strings.Join(head, "\t"))
	}
	for _, x := range list {
		name := str(x, "metadata", "name")
		if nodes {
			cpu, mem := parseUsage(str(x, "usage", "cpu")), parseUsage(str(x, "usage", "memory"))
			put(w, "%s\t%dm\t%d%%\t%dMi\t%d%%\t\n", name, cpu, cpu/int64(10*max(c.a.NCPU, 1)), mem>>20, mem*100/max(c.a.MemTotal, 1))
			continue
		}
		var cpu, mem int64
		if all {
			name = str(x, "metadata", "namespace") + "\t" + name
		}
		for _, ct := range items(x, "containers") {
			u, m := parseUsage(str(ct, "usage", "cpu")), parseUsage(str(ct, "usage", "memory"))
			if cpu, mem = cpu+u, mem+m; c.on("containers") {
				put(w, "%s\t%s\t%dm\t%dMi\t\n", name, str(ct, "name"), u, m>>20)
			}
		}
		if !c.on("containers") {
			put(w, "%s\t%dm\t%dMi\t\n", name, cpu, mem>>20)
		}
	}
	flush(w)
	return 0
}

func (c *cli) cordon(ctx context.Context) int {
	if len(c.args) == 0 {
		return c.misuse("USAGE: %s NODE [flags]", c.verb)
	}
	r := c.a.rel.lookup("v1", "nodes")
	off := c.verb != "uncordon"
	for _, name := range c.args {
		o, err := c.fetch(ctx, r, name)
		if err != nil {
			return c.fail(err)
		}
		done := c.verb + "ed"
		if off {
			done = "cordoned"
		}
		if truth(o, "spec", "unschedulable") == off {
			done = "already " + done
		} else {
			var spec any
			if off {
				spec = true
			}
			if _, err := c.change(ctx, r, name, object{"spec": object{"unschedulable": spec}}, "kubectl-"+c.verb); err != nil {
				return c.fail(err)
			}
		}
		c.p.Printf("node/%s %s\n", name, done)
		if c.verb == "drain" {
			if status := c.evict(ctx, name); status != 0 {
				return status
			}
		}
	}
	return 0
}

// evict removes the pods that run on a node to drain it.
func (c *cli) evict(ctx context.Context, node string) int {
	res := c.a.rel.lookup("v1", "pods")
	pods, err := c.fetchAll(ctx, res, "", "")
	if err != nil {
		return c.fail(err)
	}
	var local, bare []string
	for _, p := range pods {
		who := str(p, "metadata", "namespace") + "/" + str(p, "metadata", "name")
		if slices.ContainsFunc(items(p, "spec", "volumes"), func(v any) bool { return at(v, "emptyDir") != nil }) && !c.on("delete-emptydir-data") {
			local = append(local, who)
		}
		if len(items(p, "metadata", "ownerReferences")) == 0 && !c.on("force") {
			bare = append(bare, who)
		}
	}
	var why []string
	if len(local) > 0 {
		why = append(why, "cannot delete Pods with local storage (use --delete-emptydir-data to override): "+strings.Join(local, ", "))
	}
	if len(bare) > 0 {
		why = append(why, "cannot delete cannot delete Pods that declare no controller (use --force to override): "+strings.Join(bare, ", "))
	}
	if len(why) > 0 {
		all := strings.Join(why, ", ")
		if len(why) > 1 {
			all = "[" + all + "]"
		}
		c.p.Errorf("error: unable to drain node %q due to error: %s, continuing command...\nThere are pending nodes to be drained:\n %s\n%s",
			node, all, node, strings.Join(why, "\n"))
		return 1
	}
	for _, p := range pods {
		c.p.Printf("evicting pod %s/%s\n", str(p, "metadata", "namespace"), str(p, "metadata", "name"))
	}
	for _, p := range pods {
		c.ns = str(p, "metadata", "namespace")
		if err := c.erase(ctx, res, str(p, "metadata", "name")); err != nil {
			return c.fail(err)
		}
		c.p.Printf("pod/%s evicted\n", str(p, "metadata", "name"))
	}
	c.p.Printf("node/%s drained\n", node)
	return 0
}

func (c *cli) taint(ctx context.Context) int {
	if len(c.args) < 3 {
		return c.errorf("at least one taint update is required")
	}
	r := c.resource(c.args[0])
	if r == nil || r.name != "nodes" {
		return c.errorf("invalid resource type %s, only node(s) is supported", c.args[0])
	}
	name := c.args[1]
	o, err := c.fetch(ctx, r, name)
	if err != nil {
		return c.fail(err)
	}
	taints := slices.Clone(items(o, "spec", "taints"))
	done := "tainted"
	for _, a := range c.args[2:] {
		spec, gone := strings.CutSuffix(a, "-")
		kv, effect, _ := strings.Cut(spec, ":")
		k, v, _ := strings.Cut(kv, "=")
		n := len(taints)
		taints = slices.DeleteFunc(taints, func(t any) bool {
			return str(t, "key") == k && (effect == "" || str(t, "effect") == effect)
		})
		switch {
		case gone && len(taints) == n:
			return c.errorf("taint %q not found", spec)
		case gone:
			done = "untainted"
		case effect != "NoSchedule" && effect != "PreferNoSchedule" && effect != "NoExecute":
			return c.errorf("invalid taint spec: %v, unsupported taint effect", a)
		default:
			t := object{"key": k, "effect": effect}
			if v != "" {
				t["value"] = v
			}
			taints = append(taints, t)
		}
	}
	var list any = taints
	if len(taints) == 0 {
		list = nil
	}
	if _, err := c.call(ctx, http.MethodPatch, pathOf(r, "", name), merging, object{"spec": object{"taints": list}}); err != nil {
		return c.fail(err)
	}
	c.p.Printf("node/%s %s\n", name, done)
	return 0
}

func (c *cli) wait(ctx context.Context) int {
	cond, want, _ := strings.Cut(strings.TrimPrefix(c.opt("for"), "condition="), "=")
	if c.opt("for") == "" {
		return c.errorf("--for must be set")
	}
	ts, err := c.targets(c.args)
	if err != nil {
		return c.fail(err)
	}
	limit, err := time.ParseDuration(cmp.Or(c.opt("timeout"), "30s"))
	if err != nil || limit > time.Minute {
		limit = time.Minute
	}
	status := 0
	for _, t := range ts {
		names := t.names
		if len(names) == 0 {
			found, err := c.fetchAll(ctx, t.res, c.where(), c.opt("selector"))
			if err != nil {
				return c.fail(err)
			}
			for _, o := range found {
				names = append(names, str(o, "metadata", "name"))
			}
		}
		if len(names) == 0 {
			return c.errorf("no matching resources found")
		}
		for _, n := range names {
			met := false
			for end := time.Now().Add(limit); !met && time.Now().Before(end) && ctx.Err() == nil; {
				o, err := c.fetch(ctx, t.res, n)
				switch {
				case cond == "delete" && isNotFound(err):
					met = true
				case err != nil:
					return c.fail(err)
				case strings.HasPrefix(cond, "jsonpath"):
					p, err := parsePath(strings.Trim(want[:max(strings.LastIndexByte(want, '='), 0)], "'"))
					met = err == nil && p.text(o) == want[strings.LastIndexByte(want, '=')+1:]
				default:
					met = slices.ContainsFunc(items(o, "status", "conditions"), func(x any) bool {
						return strings.EqualFold(str(x, "type"), cond) && strings.EqualFold(str(x, "status"), cmp.Or(want, "True"))
					})
				}
				if !met {
					c.pause(ctx, 500*time.Millisecond)
				}
			}
			if !met {
				c.p.Errorf("error: timed out waiting for the condition on %s/%s", t.res.name, n)
				status = 1
				continue
			}
			c.p.Printf("%s condition met\n", nameOf(t.res, n))
		}
	}
	return status
}

func (c *cli) events(ctx context.Context) int {
	list, err := c.fetchAll(ctx, c.a.rel.lookup("v1", "events"), c.where(), "")
	if err != nil {
		return c.fail(err)
	}
	if len(list) == 0 {
		c.p.Errorf("No events found in %s namespace.", c.ns)
		return 0
	}
	slices.SortStableFunc(list, func(x, y any) int { return strings.Compare(str(x, "lastTimestamp"), str(y, "lastTimestamp")) })
	w := tabs(c.p.Stdout)
	all := ""
	if c.on("all-namespaces") {
		all = "NAMESPACE\t"
	}
	if !c.on("no-headers") {
		put(w, "%sLAST SEEN\tTYPE\tREASON\tOBJECT\tMESSAGE\n", all)
	}
	for _, e := range list {
		if all != "" {
			put(w, "%s\t", str(e, "metadata", "namespace"))
		}
		put(w, "%s\t%s\t%s\t%s/%s\t%s\n", eventAge(e, time.Now().UTC()), str(e, "type"), str(e, "reason"),
			str(e, "involvedObject", "kind"), str(e, "involvedObject", "name"), strings.TrimSpace(str(e, "message")))
	}
	flush(w)
	return 0
}

// eventAge is when an event last happened, and how often since when.
func eventAge(e any, now time.Time) string {
	last := since(now, cmp.Or(str(e, "lastTimestamp"), str(e, "eventTime")))
	if n := integer(e, 1, "count"); n > 1 {
		return fmt.Sprintf("%s (x%d over %s)", last, n, since(now, str(e, "firstTimestamp")))
	}
	return last
}

func (c *cli) setImage(ctx context.Context) int {
	var what []string
	images := object{}
	for _, a := range c.args {
		if k, v, ok := strings.Cut(a, "="); ok {
			images[k] = v
		} else {
			what = append(what, a)
		}
	}
	if len(images) == 0 {
		return c.errorf("at least one image update is required")
	}
	r, o, err := c.one(ctx, what)
	if err != nil {
		return c.fail(err)
	}
	base := []string{"spec", "template", "spec", "containers"}
	if r.name == "pods" {
		base = []string{"spec", "containers"}
	}
	var cts []any
	changed := false
	for _, ct := range items(o, base...) {
		name := str(ct, "name")
		im, ok := images[name]
		if !ok {
			im, ok = images["*"]
		}
		if ok {
			cts = append(cts, object{"name": name, "image": im})
			changed = changed || im != str(ct, "image")
			delete(images, name)
			delete(images, "*")
		}
	}
	for name := range images {
		return c.errorf("unable to find container named %q", name)
	}
	if !changed {
		return 0
	}
	patch := object{}
	ensure(patch, base[:len(base)-1]...)["containers"] = cts
	if o, err = c.change(ctx, r, str(o, "metadata", "name"), patch, "kubectl-set"); err != nil {
		return c.fail(err)
	}
	c.said(r, o, "image updated")
	return 0
}

func (c *cli) rollout(ctx context.Context) int {
	if len(c.args) == 0 {
		return c.errorf("required resource not specified")
	}
	r, o, err := c.one(ctx, c.args)
	if err != nil {
		return c.fail(err)
	}
	name := str(o, "metadata", "name")
	if r.name != "deployments" && r.name != "daemonsets" && r.name != "statefulsets" {
		return c.errorf("no history viewer has been implemented for %q", r.kind)
	}
	switch c.verb {
	case "rollout restart":
		if _, err := c.change(ctx, r, name, object{"spec": object{"template": object{"metadata": object{"annotations": object{
			"kubectl.kubernetes.io/restartedAt": stamp(time.Now()),
		}}}}}, "kubectl-rollout"); err != nil {
			return c.fail(err)
		}
		c.said(r, o, "restarted")
	case "rollout undo", "rollout history":
		if r.name != "deployments" {
			return c.p.Delegate(ctx)
		}
		return c.history(ctx, r, o)
	default:
		said := ""
		for range 120 {
			want, updated := integer(o, 1, "spec", "replicas"), integer(o, 0, "status", "updatedReplicas")
			total, ready := integer(o, 0, "status", "replicas"), integer(o, 0, "status", "availableReplicas")
			var msg string
			switch {
			case r.name != "deployments" || updated >= want && total <= updated && ready >= updated:
				if r.name == "deployments" {
					c.p.Printf("deployment %q successfully rolled out\n", name)
				} else {
					c.p.Printf("%s rolling update complete %d pods at revision %s...\n", r.singular, want, str(o, "status", "updateRevision"))
				}
				return 0
			case updated < want:
				msg = fmt.Sprintf("Waiting for deployment %q rollout to finish: %d out of %d new replicas have been updated...\n", name, updated,
					want)
			case total > updated:
				msg = fmt.Sprintf("Waiting for deployment %q rollout to finish: %d old replicas are pending termination...\n", name, total-updated)
			default:
				msg = fmt.Sprintf("Waiting for deployment %q rollout to finish: %d of %d updated replicas are available...\n", name, ready, updated)
			}
			if msg != said {
				c.p.Printf("%s", msg)
				said = msg
			}
			c.pause(ctx, 500*time.Millisecond)
			if ctx.Err() != nil || c.opt("watch") == "false" {
				return 0
			}
			if o, err = c.fetch(ctx, r, name); err != nil {
				return c.fail(err)
			}
		}
		return c.errorf("timed out waiting for the condition")
	}
	return 0
}

// history shows a deployment's revisions, or returns to an earlier one.
func (c *cli) history(ctx context.Context, r *resource, o object) int {
	name := str(o, "metadata", "name")
	sets, err := c.fetchAll(ctx, c.a.rel.lookup("apps/v1", "replicasets"), c.ns, labelText(sub(o, "spec", "selector", "matchLabels")))
	if err != nil {
		return c.fail(err)
	}
	const note = "deployment.kubernetes.io/revision"
	revision := func(x any) int {
		n, _ := strconv.Atoi(str(x, "metadata", "annotations", note)) //nolint:errcheck // zero sorts first
		return n
	}
	slices.SortFunc(sets, func(x, y any) int { return cmp.Compare(revision(x), revision(y)) })
	if c.verb == "rollout history" {
		c.p.Printf("%s \n", nameOf(r, name))
		w := tabsNarrow(c.p.Stdout)
		put(w, "REVISION\tCHANGE-CAUSE\n")
		for _, s := range sets {
			put(w, "%d\t%s\n", revision(s), none(str(s, "metadata", "annotations", "kubernetes.io/change-cause")))
		}
		flush(w)
		c.p.Printf("\n")
		return 0
	}
	want, _ := strconv.Atoi(c.opt("to-revision")) //nolint:errcheck // zero is the one before
	var to any
	for i, s := range sets {
		if want != 0 && revision(s) == want || want == 0 && i == len(sets)-2 {
			to = s
		}
	}
	if to == nil && want == 0 {
		return c.errorf("no rollout history found for deployment %q", name)
	}
	if to == nil {
		return c.errorf("unable to find specified revision %d in history", want)
	}
	tmpl := clone(sub(to, "spec", "template"))
	delete(sub(tmpl, "metadata", "labels"), "pod-template-hash")
	if _, err := c.call(ctx, http.MethodPatch, pathOf(r, c.ns, name), "application/json-patch+json",
		[]any{object{"op": "replace", "path": "/spec/template", "value": tmpl}}); err != nil {
		return c.fail(err)
	}
	c.said(r, o, "rolled back")
	return 0
}

// config answers from the kubeconfig file.
func (c *cli) config(context.Context) int {
	names := func(list string) []string {
		var out []string
		for _, x := range items(c.conf, list) {
			out = append(out, str(x, "name"))
		}
		return out
	}
	w := tabs(c.p.Stdout)
	switch c.verb {
	case "config view":
		doc := clone(c.conf)
		if doc == nil {
			doc = object{"apiVersion": "v1", "clusters": nil, "contexts": nil, "current-context": "", "kind": "Config", "users": nil}
		}
		if !c.on("raw") {
			for list, hide := range map[string][]string{
				"clusters": {"cluster", "certificate-authority-data"},
				"users":    {"user", "client-certificate-data", "client-key-data", "token", "password"},
			} {
				for _, x := range items(doc, list) {
					in := sub(x, hide[0])
					for _, k := range hide[1:] {
						if _, ok := in[k]; ok {
							in[k] = "DATA+OMITTED"
							if k == "token" || k == "password" {
								in[k] = "REDACTED"
							}
						}
					}
				}
			}
		}
		delete(doc, "preferences")
		c.print(doc, cmp.Or(c.opt("output"), "yaml"))
	case "config current-context":
		cur := str(c.conf, "current-context")
		if cur == "" {
			return c.errorf("current-context is not set")
		}
		c.p.Printf("%s\n", cur)
	case "config get-clusters", "config get-users":
		c.p.Printf("NAME\n%s\n", strings.Join(names(strings.TrimPrefix(c.verb, "config get-")), "\n"))
	case "config get-contexts":
		put(w, "CURRENT\tNAME\tCLUSTER\tAUTHINFO\tNAMESPACE\n")
		for _, x := range items(c.conf, "contexts") {
			mark := ""
			if str(x, "name") == str(c.conf, "current-context") {
				mark = "*"
			}
			put(w, "%s\t%s\t%s\t%s\t%s\n", mark, str(x, "name"), str(x, "context", "cluster"), str(x, "context", "user"),
				str(x, "context", "namespace"))
		}
		flush(w)
	default: // use-context and set-context
		name := str(c.conf, "current-context")
		if len(c.args) > 0 {
			name = c.args[0]
		}
		done := "Context %q modified.\n"
		if c.verb == "config use-context" {
			if !slices.Contains(names("contexts"), name) {
				return c.errorf("no context exists with the name: %q", name)
			}
			c.conf["current-context"], done = name, "Switched to context %q.\n"
		}
		for _, x := range items(c.conf, "contexts") {
			if ns := c.opt("namespace"); ns != "" && str(x, "name") == name && c.verb == "config set-context" {
				sub(x, "context")["namespace"] = ns
			}
		}
		raw, err := json.Marshal(c.conf)
		if err == nil {
			raw, err = toYAML(raw)
		}
		if err == nil {
			err = c.p.Sh.FS.WriteFile(c.file, raw, 0o600, false)
		}
		if err != nil {
			return c.errorf("open %s.lock: permission denied", c.file)
		}
		c.p.Printf(done, name)
	}
	return 0
}
