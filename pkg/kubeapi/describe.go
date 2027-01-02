package kubeapi

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

const (
	unset         = "<unset>"
	noneText      = "<none>"
	maxAnnotation = 140
)

// tabsNarrow aligns columns as kubectl describe does.
func tabsNarrow(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 8, 2, ' ', 0) }

// describer writes one object's description.
type describer struct {
	w   *tabwriter.Writer
	c   *cli
	o   object
	now time.Time
}

func (d *describer) f(format string, args ...any) { put(d.w, format, args...) }

// describe is kubectl describe.
func (c *cli) describe(ctx context.Context) int {
	ts, err := c.targets(c.args)
	if err != nil {
		return c.fail(err)
	}
	if files := c.list("filename"); len(files) > 0 {
		found, errs := c.manifests(ctx, files)
		if len(errs) > 0 {
			return c.fail(errs...)
		}
		for _, m := range found {
			ts = append(ts, target{m.res, []string{str(m.obj, "metadata", "name")}})
		}
	}
	if len(ts) == 0 {
		return c.errorf("You must specify the type of resource to describe. Use \"kubectl api-resources\" for a complete list of supported resources.")
	}
	var errs []error
	shown := 0
	show := func(r *resource, o any, after string) bool {
		x, _ := o.(object)
		x = clone(x)
		x["apiVersion"], x["kind"] = r.apiVersion(), r.kind
		describe := describers[r.qualified()]
		if describe == nil {
			if r.typ != nil {
				return false // it has a description of its own, not modeled here
			}
			describe = (*describer).generic
		}
		if shown++; shown > 1 && after == "" {
			c.p.Printf("\n\n")
		}
		d := &describer{w: tabsNarrow(c.p.Stdout), c: c, o: x, now: time.Now().UTC()}
		describe(d, ctx)
		flush(d.w)
		c.p.Printf("%s", after)
		return true
	}
	for _, t := range ts {
		if len(t.names) == 0 {
			list, err := c.fetchAll(ctx, t.res, c.where(), c.opt("selector"))
			if err != nil {
				errs = append(errs, err)
			}
			for _, o := range list {
				if !show(t.res, o, "") {
					return c.p.Delegate(ctx)
				}
			}
			continue
		}
		for _, n := range t.names {
			o, err := c.fetch(ctx, t.res, n)
			if err == nil {
				if !show(t.res, o, "") {
					return c.p.Delegate(ctx)
				}
				continue
			}
			// A name may be only the start of one.
			found := false
			if list, listErr := c.fetchAll(ctx, t.res, c.ns, ""); listErr == nil && isNotFound(err) {
				for _, o := range list {
					if strings.HasPrefix(str(o, "metadata", "name"), n) && show(t.res, o, "\n") {
						found = true
					}
				}
			}
			if !found {
				errs = append(errs, err)
			}
		}
	}
	if shown == 0 && len(errs) == 0 {
		if c.on("all-namespaces") || !ts[0].res.namespaced {
			c.p.Errorf("No resources found")
		} else {
			c.p.Errorf("No resources found in %s namespace.", c.ns)
		}
	}
	return c.fail(errs...)
}

var describers map[string]func(*describer, context.Context)

func init() { //nolint:gochecknoinits // describers use each other
	describers = map[string]func(*describer, context.Context){
		"pods": (*describer).pod, "nodes": (*describer).node, "services": (*describer).service, "secrets": (*describer).secret,
		"configmaps": (*describer).configMap, "namespaces": (*describer).namespace, "serviceaccounts": (*describer).serviceAccount,
		"deployments.apps": (*describer).deployment, "replicasets.apps": (*describer).replicaSet, "statefulsets.apps": (*describer).statefulSet,
		"daemonsets.apps": (*describer).daemonSet, "jobs.batch": (*describer).job, "cronjobs.batch": (*describer).cronJob,
		"roles.rbac.authorization.k8s.io": (*describer).role, "clusterroles.rbac.authorization.k8s.io": (*describer).role,
		"rolebindings.rbac.authorization.k8s.io": (*describer).binding, "clusterrolebindings.rbac.authorization.k8s.io": (*describer).binding,
		"storageclasses.storage.k8s.io": (*describer).storageClass,
	}
}

// when formats a time as describe does.
func (d *describer) when(text string) string {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return unset
	}
	return t.In(env.LocalZone(d.c.p)).Format(time.RFC1123Z)
}

// labels writes labels, or a selector, one a line.
func (d *describer) labels(indent, title string, labels object) {
	d.f("%s%s:\t", indent, title)
	if len(labels) == 0 {
		d.f("<none>\n")
		return
	}
	for i, k := range slices.Sorted(maps.Keys(labels)) {
		if i > 0 {
			d.f("%s\t", indent)
		}
		d.f("%s=%v\n", k, labels[k])
	}
}

func (d *describer) annotations(title string, notes object) {
	d.f("%s:\t", title)
	notes = maps.Clone(notes)
	delete(notes, appliedNote)
	if len(notes) == 0 {
		d.f("<none>\n")
		return
	}
	for i, k := range slices.Sorted(maps.Keys(notes)) {
		if i > 0 {
			d.f("\t")
		}
		v := strings.TrimSuffix(fmt.Sprint(notes[k]), "\n")
		if len(k)+len(v)+2 <= maxAnnotation && !strings.Contains(v, "\n") {
			d.f("%s: %s\n", k, v)
			continue
		}
		d.f("%s:\n", k)
		for line := range strings.SplitSeq(v, "\n") {
			if len(line) > maxAnnotation-2 {
				line = line[:maxAnnotation-2] + "..."
			}
			d.f("\t  %s\n", line)
		}
	}
}

// head writes the fields descriptions begin with.
func (d *describer) head(namespaced bool) {
	d.f("Name:\t%s\n", str(d.o, "metadata", "name"))
	if namespaced {
		d.f("Namespace:\t%s\n", str(d.o, "metadata", "namespace"))
	}
}

func (d *describer) marks() {
	d.labels("", "Labels", sub(d.o, "metadata", "labels"))
	d.annotations("Annotations", sub(d.o, "metadata", "annotations"))
}

func (d *describer) events(ctx context.Context) {
	q := url.Values{"fieldSelector": {"involvedObject.uid=" + str(d.o, "metadata", "uid")}}
	if str(d.o, "kind") == "Node" { // whose events name it as their UID
		q.Set("fieldSelector", "involvedObject.kind=Node,involvedObject.name="+str(d.o, "metadata", "name"))
	}
	doc, err := d.c.call(ctx, http.MethodGet, pathOf(d.c.a.rel.lookup("v1", "events"), str(d.o, "metadata", "namespace"), "")+"?"+q.Encode(), "", nil)
	list := items(doc, "items")
	if err != nil || len(list) == 0 {
		d.f("Events:\t<none>\n")
		return
	}
	slices.SortStableFunc(list, func(x, y any) int { return strings.Compare(str(x, "lastTimestamp"), str(y, "lastTimestamp")) })
	d.f("Events:\n  Type\tReason\tAge\tFrom\tMessage\n  ----\t------\t----\t----\t-------\n")
	for _, e := range list {
		from := cmp.Or(str(e, "source", "component"), str(e, "reportingComponent"))
		d.f("  %s\t%s\t%s\t%s\t%s\n", str(e, "type"), str(e, "reason"), eventAge(e, d.now), from, strings.TrimSpace(str(e, "message")))
	}
}

func (d *describer) controller() {
	for _, ref := range items(d.o, "metadata", "ownerReferences") {
		if truth(ref, "controller") {
			d.f("Controlled By:\t%s/%s\n", str(ref, "kind"), str(ref, "name"))
		}
	}
}

func (d *describer) pod(ctx context.Context) {
	o := d.o
	spec, st := sub(o, "spec"), sub(o, "status")
	d.head(true)
	if p := at(spec, "priority"); p != nil {
		d.f("Priority:\t%v\n", p)
	}
	if s := str(spec, "priorityClassName"); s != "" {
		d.f("Priority Class Name:\t%s\n", s)
	}
	if s := str(spec, "runtimeClassName"); s != "" {
		d.f("Runtime Class Name:\t%s\n", s)
	}
	if s := str(spec, "serviceAccountName"); s != "" {
		d.f("Service Account:\t%s\n", s)
	}
	if n := str(spec, "nodeName"); n != "" {
		d.f("Node:\t%s/%s\n", n, str(st, "hostIP"))
	} else {
		d.f("Node:\t<none>\n")
	}
	if s := str(st, "startTime"); s != "" {
		d.f("Start Time:\t%s\n", d.when(s))
	}
	d.marks()
	if gone := str(o, "metadata", "deletionTimestamp"); gone != "" {
		d.f("Status:\tTerminating (lasts %s)\nTermination Grace Period:\t%vs\n", since(d.now, gone), at(o, "metadata", "deletionGracePeriodSeconds"))
	} else {
		d.f("Status:\t%s\n", str(st, "phase"))
	}
	for _, k := range []string{"Reason", "Message"} {
		if s := str(st, strings.ToLower(k)); s != "" {
			d.f("%s:\t%s\n", k, s)
		}
	}
	d.f("IP:\t%s\n", str(st, "podIP"))
	if ips := items(st, "podIPs"); len(ips) == 0 {
		d.f("IPs:\t<none>\n")
	} else {
		d.f("IPs:\n")
		for _, ip := range ips {
			d.f("  IP:\t%s\n", str(ip, "ip"))
		}
	}
	d.controller()
	if in := items(spec, "initContainers"); len(in) > 0 {
		d.containers("Init Containers", in, items(st, "initContainerStatuses"), "")
	}
	d.containers("Containers", items(spec, "containers"), items(st, "containerStatuses"), "")
	if conds := items(st, "conditions"); len(conds) > 0 {
		d.f("Conditions:\n  Type\tStatus\n")
		for _, c := range conds {
			d.f("  %s \t%s \n", str(c, "type"), str(c, "status"))
		}
	}
	d.volumes(items(spec, "volumes"), "")
	d.f("QoS Class:\t%s\n", str(st, "qosClass"))
	d.labels("", "Node-Selectors", sub(spec, "nodeSelector"))
	d.tolerations(items(spec, "tolerations"), "")
	d.spread(items(spec, "topologySpreadConstraints"), "")
	d.events(ctx)
}

func (d *describer) tolerations(list []any, indent string) {
	d.f("%sTolerations:\t", indent)
	if len(list) == 0 {
		d.f("<none>\n")
		return
	}
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(x, y any) int { return strings.Compare(str(x, "key"), str(y, "key")) })
	for i, t := range list {
		if i > 0 {
			d.f("%s\t", indent)
		}
		text := str(t, "key")
		if v := str(t, "value"); v != "" {
			text += "=" + v
		}
		if e := str(t, "effect"); e != "" {
			text += ":" + e
		}
		if str(t, "operator") == "Exists" && str(t, "value") == "" {
			text = strings.TrimSpace(text + " op=Exists")
		}
		if s := at(t, "tolerationSeconds"); s != nil {
			text += fmt.Sprintf(" for %vs", s)
		}
		d.f("%s\n", text)
	}
}

func (d *describer) spread(list []any, indent string) {
	for i, t := range list {
		if i == 0 {
			d.f("%sTopology Spread Constraints:", indent)
		}
		d.f("\t%s:%s when max skew %v is exceeded", str(t, "topologyKey"), str(t, "whenUnsatisfiable"), at(t, "maxSkew"))
		if sel := sub(t, "labelSelector"); sel != nil {
			d.f(" for selector %s", selectorText(sel))
		}
		d.f("\n")
	}
}

func (d *describer) containers(title string, cts, statuses []any, space string) {
	if len(cts) == 0 {
		d.f("%s%s: <none>\n", space, title)
		return
	}
	d.f("%s%s:\n", space, title)
	deeper := ""
	if space != "" {
		deeper = " "
	}
	for _, ct := range cts {
		var st any
		for _, s := range statuses {
			if str(s, "name") == str(ct, "name") {
				st = s
			}
		}
		d.f("  %s%s:\n", deeper, str(ct, "name"))
		if st != nil {
			d.f("    Container ID:\t%s\n", str(st, "containerID"))
		}
		d.f("    Image:\t%s\n", str(ct, "image"))
		if st != nil {
			d.f("    Image ID:\t%s\n", str(st, "imageID"))
		}
		var ports, host []string
		for _, p := range items(ct, "ports") {
			name := ""
			if n := str(p, "name"); n != "" {
				name = " (" + n + ")"
			}
			proto := "/" + cmp.Or(str(p, "protocol"), "TCP") + name
			ports = append(ports, fmt.Sprint(at(p, "containerPort"))+proto)
			host = append(host, strconv.FormatInt(integer(p, 0, "hostPort"), 10)+proto)
		}
		many := ""
		if len(ports) > 1 {
			many = "s"
		}
		d.f("    Port%s:\t%s\n    Host Port%s:\t%s\n", many, none(strings.Join(ports, ", ")), many, none(strings.Join(host, ", ")))
		for _, k := range []string{"Command", "Args"} {
			if argv := texts(items(ct, strings.ToLower(k))); len(argv) > 0 {
				d.f("    %s:\n", k)
				for _, a := range argv {
					for line := range strings.SplitSeq(a, "\n") {
						d.f("      %s\n", line)
					}
				}
			}
		}
		if st != nil {
			d.state("State", sub(st, "state"))
			if at(st, "lastState", "terminated") != nil {
				d.state("Last State", sub(st, "lastState"))
			}
			ready := "False"
			if truth(st, "ready") {
				ready = "True"
			}
			d.f("    Ready:\t%s\n    Restart Count:\t%d\n", ready, integer(st, 0, "restartCount"))
		}
		for _, k := range []string{"Limits", "Requests"} {
			if r := sub(ct, "resources", strings.ToLower(k)); len(r) > 0 {
				d.f("    %s:\n", k)
				for _, name := range slices.Sorted(maps.Keys(r)) {
					d.f("      %s:\t%v\n", name, r[name])
				}
			}
		}
		for _, k := range []string{"Liveness", "Readiness", "Startup"} {
			if p := sub(ct, strings.ToLower(k)+"Probe"); p != nil {
				d.f("    %s:\t%s\n", k, probeText(p))
			}
		}
		d.environment(ct)
		d.mounts(items(ct, "volumeMounts"))
	}
}

func (d *describer) state(title string, s object) {
	switch {
	case s["running"] != nil:
		d.f("    %s:\tRunning\n      Started:\t%s\n", title, d.when(str(s, "running", "startedAt")))
	case s["terminated"] != nil:
		t := sub(s, "terminated")
		d.f("    %s:\tTerminated\n", title)
		if why := str(t, "reason"); why != "" {
			d.f("      Reason:\t%s\n", why)
		}
		if m := str(t, "message"); m != "" {
			d.f("      Message:\t%s\n", m)
		}
		d.f("      Exit Code:\t%d\n      Started:\t%s\n      Finished:\t%s\n", integer(t, 0, "exitCode"), d.when(str(t, "startedAt")),
			d.when(str(t, "finishedAt")))
	default:
		d.f("    %s:\tWaiting\n", title)
		if why := str(s, "waiting", "reason"); why != "" {
			d.f("      Reason:\t%s\n", why)
		}
	}
}

func probeText(p object) string {
	attrs := fmt.Sprintf("delay=%ds timeout=%ds period=%ds #success=%d #failure=%d", integer(p, 0, "initialDelaySeconds"),
		integer(p, 1, "timeoutSeconds"),
		integer(p, 10, "periodSeconds"), integer(p, 1, "successThreshold"), integer(p, 3, "failureThreshold"))
	switch {
	case p["exec"] != nil:
		return fmt.Sprintf("exec %v %s", texts(items(p, "exec", "command")), attrs)
	case p["httpGet"] != nil:
		h := sub(p, "httpGet")
		return fmt.Sprintf("http-get %s://%s:%v%s %s", strings.ToLower(cmp.Or(str(h, "scheme"), "http")), str(h, "host"), h["port"], str(h, "path"),
			attrs)
	case p["tcpSocket"] != nil:
		return fmt.Sprintf("tcp-socket %s:%v %s", str(p, "tcpSocket", "host"), at(p, "tcpSocket", "port"), attrs)
	default:
		return "unknown " + attrs
	}
}

func (d *describer) environment(ct any) {
	if from := items(ct, "envFrom"); len(from) > 0 {
		d.f("    Environment Variables from:\n")
		for _, e := range from {
			name, kind, opt := str(e, "configMapRef", "name"), "ConfigMap", truth(e, "configMapRef", "optional")
			if s := str(e, "secretRef", "name"); s != "" {
				name, kind, opt = s, "Secret", truth(e, "secretRef", "optional")
			}
			if p := str(e, "prefix"); p != "" {
				kind += " with prefix '" + p + "'"
			}
			d.f("      %s\t%s\tOptional: %v\n", name, kind, opt)
		}
	}
	vars := items(ct, "env")
	if len(vars) == 0 {
		d.f("    Environment:\t<none>\n")
		return
	}
	d.f("    Environment:\n")
	for _, e := range vars {
		name := str(e, "name")
		switch {
		case at(e, "valueFrom", "fieldRef") != nil:
			field := str(e, "valueFrom", "fieldRef", "fieldPath")
			val := ""
			if str(d.o, "kind") == "Pod" {
				val = view{a: d.c.a}.podField(d.o, field)
			}
			d.f("      %s:\t%s (%s:%s)\n", name, val, cmp.Or(str(e, "valueFrom", "fieldRef", "apiVersion"), "v1"), field)
		case at(e, "valueFrom", "secretKeyRef") != nil:
			ref := sub(e, "valueFrom", "secretKeyRef")
			d.f("      %s:\t<set to the key '%s' in secret '%s'>\tOptional: %v\n", name, str(ref, "key"), str(ref, "name"), truth(ref, "optional"))
		case at(e, "valueFrom", "configMapKeyRef") != nil:
			ref := sub(e, "valueFrom", "configMapKeyRef")
			d.f("      %s:\t<set to the key '%s' of config map '%s'>\tOptional: %v\n", name, str(ref, "key"), str(ref, "name"),
				truth(ref, "optional"))
		default:
			for i, line := range strings.Split(str(e, "value"), "\n") {
				if i == 0 {
					d.f("      %s:\t%s\n", name, line)
				} else {
					d.f("      \t%s\n", line)
				}
			}
		}
	}
}

func (d *describer) mounts(list []any) {
	if len(list) == 0 {
		d.f("    Mounts:\t<none>\n")
		return
	}
	d.f("    Mounts:\n")
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(x, y any) int { return strings.Compare(str(x, "mountPath"), str(y, "mountPath")) })
	for _, m := range list {
		how := "rw"
		if truth(m, "readOnly") {
			how = "ro"
		}
		if p := str(m, "subPath"); p != "" {
			how += ",path=" + strconv.Quote(p)
		}
		d.f("      %s from %s (%s)\n", str(m, "mountPath"), str(m, "name"), how)
	}
}

func (d *describer) volumes(list []any, space string) {
	if len(list) == 0 {
		d.f("%sVolumes:\t<none>\n", space)
		return
	}
	d.f("%sVolumes:\n", space)
	deeper := ""
	if space != "" {
		deeper = " "
	}
	for _, v := range list {
		d.f("  %s%s:\n", deeper, str(v, "name"))
		field := func(k string, val any) { d.f("    %s:\t%v\n", k, val) }
		switch {
		case at(v, "hostPath") != nil:
			field("Type", "HostPath (bare host directory volume)")
			field("Path", str(v, "hostPath", "path"))
			field("HostPathType", str(v, "hostPath", "type"))
		case at(v, "emptyDir") != nil:
			field("Type", "EmptyDir (a temporary directory that shares a pod's lifetime)")
			field("Medium", str(v, "emptyDir", "medium"))
			field("SizeLimit", cmp.Or(str(v, "emptyDir", "sizeLimit"), unset))
		case at(v, "secret") != nil:
			field("Type", "Secret (a volume populated by a Secret)")
			field("SecretName", str(v, "secret", "secretName"))
			field("Optional", truth(v, "secret", "optional"))
		case at(v, "configMap") != nil:
			field("Type", "ConfigMap (a volume populated by a ConfigMap)")
			field("Name", str(v, "configMap", "name"))
			field("Optional", truth(v, "configMap", "optional"))
		case at(v, "persistentVolumeClaim") != nil:
			field("Type", "PersistentVolumeClaim (a reference to a PersistentVolumeClaim in the same namespace)")
			field("ClaimName", str(v, "persistentVolumeClaim", "claimName"))
			field("ReadOnly", truth(v, "persistentVolumeClaim", "readOnly"))
		case at(v, "projected") != nil:
			field("Type", "Projected (a volume that contains injected data from multiple sources)")
			for _, s := range items(v, "projected", "sources") {
				switch {
				case at(s, "secret") != nil:
					field("SecretName", str(s, "secret", "name"))
					field("Optional", truth(s, "secret", "optional"))
				case at(s, "configMap") != nil:
					field("ConfigMapName", str(s, "configMap", "name"))
					field("Optional", truth(s, "configMap", "optional"))
				case at(s, "downwardAPI") != nil:
					field("DownwardAPI", true)
				case at(s, "serviceAccountToken") != nil:
					field("TokenExpirationSeconds", at(s, "serviceAccountToken", "expirationSeconds"))
				default:
				}
			}
		default:
			d.f("  <unknown>\n")
		}
	}
}

// template describes the pods a workload makes.
func (d *describer) template(t object) {
	spec := sub(t, "spec")
	d.f("Pod Template:\n")
	d.labels("  ", "Labels", sub(t, "metadata", "labels"))
	if notes := sub(t, "metadata", "annotations"); len(notes) > 0 {
		d.f("  Annotations:\t")
		for i, k := range slices.Sorted(maps.Keys(notes)) {
			if i > 0 {
				d.f("  \t")
			}
			d.f("%s: %v\n", k, notes[k])
		}
	}
	if s := str(spec, "serviceAccountName"); s != "" {
		d.f("  Service Account:\t%s\n", s)
	}
	if in := items(spec, "initContainers"); len(in) > 0 {
		d.containers("Init Containers", in, nil, "  ")
	}
	d.containers("Containers", items(spec, "containers"), nil, "  ")
	d.volumes(items(spec, "volumes"), "  ")
	d.spread(items(spec, "topologySpreadConstraints"), "  ")
	if s := str(spec, "priorityClassName"); s != "" {
		d.f("  Priority Class Name:\t%s\n", s)
	}
	d.labels("  ", "Node-Selectors", sub(spec, "nodeSelector"))
	d.tolerations(items(spec, "tolerations"), "  ")
}

func (d *describer) deployment(ctx context.Context) {
	o := d.o
	spec, st := sub(o, "spec"), sub(o, "status")
	d.head(true)
	d.f("CreationTimestamp:\t%s\n", d.when(str(o, "metadata", "creationTimestamp")))
	d.marks()
	d.f("Selector:\t%s\n", selectorText(sub(spec, "selector")))
	d.f("Replicas:\t%d desired | %d updated | %d total | %d available | %d unavailable\n", integer(spec, 1, "replicas"),
		integer(st, 0, "updatedReplicas"), integer(st, 0, "replicas"), integer(st, 0, "availableReplicas"), integer(st, 0, "unavailableReplicas"))
	d.f("StrategyType:\t%s\nMinReadySeconds:\t%d\n", str(spec, "strategy", "type"), integer(spec, 0, "minReadySeconds"))
	if ru := sub(spec, "strategy", "rollingUpdate"); ru != nil {
		d.f("RollingUpdateStrategy:\t%v max unavailable, %v max surge\n", ru["maxUnavailable"], ru["maxSurge"])
	}
	d.template(sub(spec, "template"))
	if conds := items(st, "conditions"); len(conds) > 0 {
		d.f("Conditions:\n  Type\tStatus\tReason\n  ----\t------\t------\n")
		for _, c := range conds {
			d.f("  %s \t%s\t%s\n", str(c, "type"), str(c, "status"), str(c, "reason"))
		}
	}
	sets, err := d.c.fetchAll(ctx, d.c.a.rel.lookup("apps/v1", "replicasets"), str(o, "metadata", "namespace"),
		labelText(sub(spec, "selector", "matchLabels")))
	if err != nil {
		sets = nil
	}
	const note = "deployment.kubernetes.io/revision"
	var old []string
	current := noneText
	for _, s := range sets {
		text := fmt.Sprintf("%s (%d/%d replicas created)", str(s, "metadata", "name"), integer(s, 0, "status", "replicas"),
			integer(s, 0, "spec", "replicas"))
		if str(s, "metadata", "annotations", note) == str(o, "metadata", "annotations", note) {
			current = text
		} else {
			old = append(old, text)
		}
	}
	d.f("OldReplicaSets:\t%s\nNewReplicaSet:\t%s\n", none(strings.Join(old, ", ")), current)
	d.events(ctx)
}

// pods counts the pods selected by o by phase.
func (d *describer) pods(ctx context.Context, selector object) (running, waiting, succeeded, failed int) {
	list, err := d.c.fetchAll(ctx, d.c.a.rel.lookup("v1", "pods"), str(d.o, "metadata", "namespace"), labelText(sub(selector, "matchLabels")))
	if err != nil {
		return 0, 0, 0, 0
	}
	for _, p := range list {
		switch str(p, "status", "phase") {
		case "Running":
			running++
		case "Succeeded":
			succeeded++
		case "Failed":
			failed++
		default:
			waiting++
		}
	}
	return running, waiting, succeeded, failed
}

func (d *describer) replicaSet(ctx context.Context) {
	spec := sub(d.o, "spec")
	d.head(true)
	d.f("Selector:\t%s\n", selectorText(sub(spec, "selector")))
	d.marks()
	d.controller()
	d.f("Replicas:\t%d current / %d desired\n", integer(d.o, 0, "status", "replicas"), integer(spec, 0, "replicas"))
	d.statuses(ctx, sub(spec, "selector"))
	d.template(sub(spec, "template"))
	d.events(ctx)
}

func (d *describer) statuses(ctx context.Context, selector object) {
	run, wait, done, bad := d.pods(ctx, selector)
	d.f("Pods Status:\t%d Running / %d Waiting / %d Succeeded / %d Failed\n", run, wait, done, bad)
}

func (d *describer) statefulSet(ctx context.Context) {
	spec := sub(d.o, "spec")
	d.head(true)
	d.f("CreationTimestamp:\t%s\nSelector:\t%s\n", d.when(str(d.o, "metadata", "creationTimestamp")), selectorText(sub(spec, "selector")))
	d.marks()
	d.f("Replicas:\t%d desired | %d total\nUpdate Strategy:\t%s\n", integer(spec, 1, "replicas"), integer(d.o, 0, "status", "replicas"),
		str(spec, "updateStrategy", "type"))
	if ru := sub(spec, "updateStrategy", "rollingUpdate"); ru != nil {
		d.f("  Partition:\t%d\n", integer(ru, 0, "partition"))
	}
	d.statuses(ctx, sub(spec, "selector"))
	d.template(sub(spec, "template"))
	claims := items(spec, "volumeClaimTemplates")
	if len(claims) == 0 {
		d.f("Volume Claims:\t<none>\n")
	} else {
		d.f("Volume Claims:\n")
	}
	for _, c := range claims {
		var modes []string
		for _, m := range items(c, "spec", "accessModes") {
			modes = append(modes, fmt.Sprint(m))
		}
		d.f("  Name:\t%s\n  StorageClass:\t%s\n", str(c, "metadata", "name"), str(c, "spec", "storageClassName"))
		d.labels("  ", "Labels", sub(c, "metadata", "labels"))
		d.f("  Annotations:\t<none>\n  Capacity:\t%v\n  Access Modes:\t[%s]\n", at(c, "spec", "resources", "requests", "storage"),
			strings.Join(modes, " "))
	}
	d.events(ctx)
}

func (d *describer) daemonSet(ctx context.Context) {
	spec, st := sub(d.o, "spec"), sub(d.o, "status")
	d.head(true)
	d.f("Selector:\t%s\n", selectorText(sub(spec, "selector")))
	d.labels("", "Node-Selector", sub(spec, "template", "spec", "nodeSelector"))
	d.marks()
	d.f("Desired Number of Nodes Scheduled: %d\nCurrent Number of Nodes Scheduled: %d\nNumber of Nodes Scheduled with Up-to-date Pods: %d\n",
		integer(st, 0, "desiredNumberScheduled"), integer(st, 0, "currentNumberScheduled"), integer(st, 0, "updatedNumberScheduled"))
	d.f("Number of Nodes Scheduled with Available Pods: %d\nNumber of Nodes Misscheduled: %d\n", integer(st, 0, "numberAvailable"),
		integer(st, 0, "numberMisscheduled"))
	d.statuses(ctx, sub(spec, "selector"))
	d.template(sub(spec, "template"))
	d.events(ctx)
}

func (d *describer) job(ctx context.Context) {
	spec, st := sub(d.o, "spec"), sub(d.o, "status")
	d.head(true)
	d.f("Selector:\t%s\n", selectorText(sub(spec, "selector")))
	d.marks()
	d.controller()
	d.f("Parallelism:\t%d\n", integer(spec, 1, "parallelism"))
	if n := at(spec, "completions"); n != nil {
		d.f("Completions:\t%v\n", n)
	} else {
		d.f("Completions:\t<unset>\n")
	}
	d.f("Completion Mode:\t%s\nSuspend:\t%v\nBackoff Limit:\t%d\n", cmp.Or(str(spec, "completionMode"), "NonIndexed"), truth(spec, "suspend"),
		integer(spec, 6, "backoffLimit"))
	if s := at(spec, "ttlSecondsAfterFinished"); s != nil {
		d.f("TTL Seconds After Finished:\t%v\n", s)
	}
	start, end := str(st, "startTime"), str(st, "completionTime")
	if start != "" {
		d.f("Start Time:\t%s\n", d.when(start))
	}
	if end != "" {
		d.f("Completed At:\t%s\n", d.when(end))
		x, err1 := time.Parse(time.RFC3339, start)
		y, err2 := time.Parse(time.RFC3339, end)
		if err1 == nil && err2 == nil {
			d.f("Duration:\t%s\n", humanDuration(y.Sub(x)))
		}
	}
	if s := at(spec, "activeDeadlineSeconds"); s != nil {
		d.f("Active Deadline Seconds:\t%vs\n", s)
	}
	d.f("Pods Statuses:\t%d Active (%d Ready) / %d Succeeded / %d Failed\n", integer(st, 0, "active"), integer(st, 0, "ready"),
		integer(st, 0, "succeeded"), integer(st, 0, "failed"))
	d.template(sub(spec, "template"))
	d.events(ctx)
}

func (d *describer) cronJob(ctx context.Context) {
	spec := sub(d.o, "spec")
	d.head(true)
	d.marks()
	suspend := "False"
	if truth(spec, "suspend") {
		suspend = "True"
	}
	or := func(v any) any {
		if v == nil {
			return unset
		}
		return v
	}
	d.f("Schedule:\t%s\nConcurrency Policy:\t%s\nSuspend:\t%s\n", str(spec, "schedule"), str(spec, "concurrencyPolicy"), suspend)
	d.f("Successful Job History Limit:\t%v\nFailed Job History Limit:\t%v\n", or(spec["successfulJobsHistoryLimit"]),
		or(spec["failedJobsHistoryLimit"]))
	deadline := or(spec["startingDeadlineSeconds"])
	if deadline != unset {
		deadline = fmt.Sprintf("%vs", deadline)
	}
	job := sub(spec, "jobTemplate", "spec")
	sel := unset
	if s := sub(job, "selector"); s != nil {
		sel = selectorText(s)
	}
	d.f("Starting Deadline Seconds:\t%v\nSelector:\t%s\nParallelism:\t%v\nCompletions:\t%v\n", deadline, sel, or(job["parallelism"]),
		or(job["completions"]))
	d.template(sub(job, "template"))
	last := unset
	if s := str(d.o, "status", "lastScheduleTime"); s != "" {
		last = d.when(s)
	}
	var active []string
	for _, j := range items(d.o, "status", "active") {
		active = append(active, str(j, "name"))
	}
	d.f("Last Schedule Time:\t%s\nActive Jobs:\t%s\n", last, none(strings.Join(active, ", ")))
	d.events(ctx)
}

func (d *describer) service(ctx context.Context) {
	o := d.o
	spec := sub(o, "spec")
	d.head(true)
	d.marks()
	d.f("Selector:\t%s\nType:\t%s\n", none(labelText(sub(spec, "selector"))), str(spec, "type"))
	if s := str(spec, "ipFamilyPolicy"); s != "" {
		d.f("IP Family Policy:\t%s\n", s)
	}
	if f := texts(items(spec, "ipFamilies")); len(f) > 0 {
		d.f("IP Families:\t%s\n", strings.Join(f, ","))
	}
	d.f("IP:\t%s\n", str(spec, "clusterIP"))
	if ips := texts(items(spec, "clusterIPs")); len(ips) > 0 {
		d.f("IPs:\t%s\n", strings.Join(ips, ","))
	}
	if ips := texts(items(spec, "externalIPs")); len(ips) > 0 {
		d.f("External IPs:\t%s\n", strings.Join(ips, ","))
	}
	if s := str(spec, "externalName"); s != "" {
		d.f("External Name:\t%s\n", s)
	}
	ns, name := str(o, "metadata", "namespace"), str(o, "metadata", "name")
	d.c.ns, d.c.muted = ns, true // kubectl itself reads the slices
	ends, err := d.c.fetch(ctx, d.c.a.rel.lookup("v1", "endpoints"), name)
	if err != nil {
		ends = nil
	}
	for _, p := range items(spec, "ports") {
		title, proto := cmp.Or(str(p, "name"), unset), cmp.Or(str(p, "protocol"), "TCP")
		d.f("Port:\t%s\t%v/%s\nTargetPort:\t%v/%s\n", title, at(p, "port"), proto, at(p, "targetPort"), proto)
		if n := at(p, "nodePort"); n != nil {
			d.f("NodePort:\t%s\t%v/%s\n", title, n, proto)
		}
		var at2 []string
		for _, s := range items(ends, "subsets") {
			for _, ep := range items(s, "ports") {
				if str(ep, "name") != str(p, "name") {
					continue
				}
				for _, a := range items(s, "addresses") {
					at2 = append(at2, str(a, "ip")+":"+fmt.Sprint(at(ep, "port")))
				}
			}
		}
		more := ""
		if len(at2) > 3 {
			more = fmt.Sprintf(" + %d more...", len(at2)-3)
			at2 = at2[:3]
		}
		d.f("Endpoints:\t%s%s\n", strings.Join(at2, ","), more)
	}
	d.f("Session Affinity:\t%s\n", str(spec, "sessionAffinity"))
	if s := str(spec, "externalTrafficPolicy"); s != "" {
		d.f("External Traffic Policy:\t%s\n", s)
	}
	if s := str(spec, "internalTrafficPolicy"); s != "" {
		d.f("Internal Traffic Policy:\t%s\n", s)
	}
	d.events(ctx)
}

func (d *describer) secret(context.Context) {
	d.head(true)
	d.marks()
	d.f("\nType:\t%s\n\nData\n====\n", str(d.o, "type"))
	data := sub(d.o, "data")
	for _, k := range slices.Sorted(maps.Keys(data)) {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(data[k]))
		if err != nil {
			raw = nil
		}
		if str(d.o, "type") == "kubernetes.io/service-account-token" && k == "token" {
			d.f("%s:\t%s\n", k, raw)
			continue
		}
		d.f("%s:\t%d bytes\n", k, len(raw))
	}
}

func (d *describer) configMap(ctx context.Context) {
	d.head(true)
	d.marks()
	d.f("\nData\n====\n")
	data := sub(d.o, "data")
	for _, k := range slices.Sorted(maps.Keys(data)) {
		d.f("%s:\n----\n%v\n\n", k, data[k])
	}
	d.f("\nBinaryData\n====\n")
	binary := sub(d.o, "binaryData")
	for _, k := range slices.Sorted(maps.Keys(binary)) {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(binary[k]))
		if err != nil {
			raw = nil
		}
		d.f("%s: %d bytes\n", k, len(raw))
	}
	d.f("\n")
	d.events(ctx)
}

func (d *describer) namespace(context.Context) {
	d.head(false)
	d.marks()
	d.f("Status:\t%s\n\nNo resource quota.\n\nNo LimitRange resource.\n", str(d.o, "status", "phase"))
}

func (d *describer) serviceAccount(ctx context.Context) {
	d.head(true)
	d.marks()
	for _, x := range []struct{ title, field string }{{"Image pull secrets", "imagePullSecrets"}, {"Mountable secrets", "secrets"}, {"Tokens", ""}} {
		var names []string
		for _, s := range items(d.o, x.field) {
			names = append(names, str(s, "name"))
		}
		d.f("%s:\t%s\n", x.title, none(strings.Join(names, "\n\t")))
	}
	d.events(ctx)
}

func (d *describer) role(context.Context) {
	d.head(false)
	d.marks()
	d.f("PolicyRule:\n  Resources\tNon-Resource URLs\tResource Names\tVerbs\n  ---------\t-----------------\t--------------\t-----\n")
	var rows []string
	for _, r := range items(d.o, "rules") {
		only := texts(items(r, "resourceNames"))
		if len(only) == 0 {
			only = []string{""}
		}
		verbs := texts(items(r, "verbs"))
		for _, g := range texts(items(r, "apiGroups")) {
			for _, res := range texts(items(r, "resources")) {
				if g != "" {
					res += "." + g
				}
				for _, n := range only {
					rows = append(rows, fmt.Sprintf("  %s\t[]\t[%s]\t%v\n", res, n, verbs))
				}
			}
		}
		for _, u := range texts(items(r, "nonResourceURLs")) {
			rows = append(rows, fmt.Sprintf("  \t[%s]\t[]\t%v\n", u, verbs))
		}
	}
	slices.Sort(rows)
	for _, r := range slices.Compact(rows) {
		d.f("%s", r)
	}
}

func (d *describer) binding(context.Context) {
	d.head(false)
	d.marks()
	d.f("Role:\n  Kind:\t%s\n  Name:\t%s\nSubjects:\n  Kind\tName\tNamespace\n  ----\t----\t---------\n", str(d.o, "roleRef", "kind"),
		str(d.o, "roleRef", "name"))
	for _, s := range items(d.o, "subjects") {
		d.f("  %s\t%s\t%s\n", str(s, "kind"), str(s, "name"), str(s, "namespace"))
	}
}

func (d *describer) storageClass(ctx context.Context) {
	d.head(false)
	isDefault := "No"
	notes := sub(d.o, "metadata", "annotations")
	if str(notes, "storageclass.kubernetes.io/is-default-class") == "true" {
		isDefault = "Yes"
	}
	or := func(s, def string) string { return cmp.Or(s, def) }
	expand := unset
	if v := at(d.o, "allowVolumeExpansion"); v != nil {
		expand = map[bool]string{true: "True", false: "False"}[truth(d.o, "allowVolumeExpansion")]
	}
	d.f("IsDefaultClass:\t%s\nAnnotations:\t%s\nProvisioner:\t%s\nParameters:\t%s\nAllowVolumeExpansion:\t%s\n", isDefault, none(labelText(notes)),
		str(d.o, "provisioner"), none(labelText(sub(d.o, "parameters"))), expand)
	d.f("MountOptions:\t<none>\nReclaimPolicy:\t%s\nVolumeBindingMode:\t%s\n", or(str(d.o, "reclaimPolicy"), "Delete"),
		or(str(d.o, "volumeBindingMode"), unset))
	d.events(ctx)
}

// generic describes a custom resource, field by field.
func (d *describer) generic(ctx context.Context) {
	d.head(true)
	d.marks()
	d.f("API Version:\t%s\nKind:\t%s\n", str(d.o, "apiVersion"), str(d.o, "kind"))
	d.fields(d.o, 0, "")
	d.events(ctx)
}

func (d *describer) fields(o object, level int, at string) {
	indent := strings.Repeat("  ", level)
	for _, k := range slices.Sorted(maps.Keys(o)) {
		where := at + "." + k
		switch where {
		case ".apiVersion", ".kind", ".metadata.name", ".metadata.namespace", ".metadata.labels", ".metadata.annotations", ".metadata.managedFields":
			continue
		default:
		}
		title := titled(k)
		switch v := o[k].(type) {
		case object:
			d.f("%s%s:\n", indent, title)
			d.fields(v, level+1, where)
		case []any:
			d.f("%s%s:\n", indent, title)
			for _, x := range v {
				if m, ok := x.(object); ok {
					d.fields(m, level+1, where)
				} else {
					d.f("%s  %v\n", indent, x)
				}
			}
		default:
			d.f("%s%s:\t%v\n", indent, title, v)
		}
	}
}

// titled splits a field's camel case name into words.
func titled(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case i == 0:
			b.WriteString(strings.ToUpper(string(r)))
		case r >= 'A' && r <= 'Z' && name[i-1] >= 'a' && name[i-1] <= 'z':
			b.WriteString(" " + string(r))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// amount parses a quantity into thousandths.
func amount(v any) int64 {
	text := fmt.Sprint(v)
	digits := strings.TrimRight(text, "mkKMGTi")
	n, err := strconv.ParseFloat(digits, 64)
	if err != nil {
		return 0
	}
	unit := map[string]float64{
		"m": 1, "": 1e3, "k": 1e6, "M": 1e9, "G": 1e12, "Ki": 1e3 * (1 << 10), "Mi": 1e3 * (1 << 20),
		"Gi": 1e3 * (1 << 30),
	}[text[len(digits):]]
	return int64(n * unit)
}

// shown formats a sum of requests: CPUs in thousandths, memory in the
// largest unit that divides it.
func shown(name string, n int64) string {
	switch {
	case n == 0:
		return "0"
	case name == "cpu" && n%1000 != 0:
		return fmt.Sprintf("%dm", n)
	case name == "cpu":
		return strconv.FormatInt(n/1000, 10)
	default:
	}
	n /= 1000
	for _, u := range []struct {
		name string
		size int64
	}{{"Gi", 1 << 30}, {"Mi", 1 << 20}, {"Ki", 1 << 10}} {
		if n%u.size == 0 {
			return strconv.FormatInt(n/u.size, 10) + u.name
		}
	}
	return strconv.FormatInt(n, 10)
}

func (d *describer) node(ctx context.Context) {
	o := d.o
	st := sub(o, "status")
	name := str(o, "metadata", "name")
	d.head(false)
	var roles []string
	for k := range sub(o, "metadata", "labels") {
		if r, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	d.f("Roles:\t%s\n", none(strings.Join(roles, ",")))
	d.marks()
	d.f("CreationTimestamp:\t%s\n", d.when(str(o, "metadata", "creationTimestamp")))
	var taints []string
	for _, t := range items(o, "spec", "taints") {
		text := str(t, "key")
		if v := str(t, "value"); v != "" {
			text += "=" + v
		}
		taints = append(taints, text+":"+str(t, "effect"))
	}
	d.f("Taints:\t%s\nUnschedulable:\t%v\n", none(strings.Join(taints, "\n\t")), truth(o, "spec", "unschedulable"))
	d.c.ns = "kube-node-lease"
	lease, err := d.c.fetch(ctx, d.c.a.rel.lookup("coordination.k8s.io/v1", "leases"), name)
	if err == nil {
		d.f("Lease:\n  HolderIdentity:\t%s\n  AcquireTime:\t<unset>\n  RenewTime:\t%s\n", str(lease, "spec", "holderIdentity"),
			d.when(str(lease, "spec", "renewTime")))
	}
	d.f("Conditions:\n  Type\tStatus\tLastHeartbeatTime\tLastTransitionTime\tReason\tMessage\n  ----\t------\t-----------------\t------------------\t------\t-------\n")
	for _, c := range items(st, "conditions") {
		d.f("  %s \t%s \t%s \t%s \t%s \t%s\n", str(c, "type"), str(c, "status"), d.when(str(c, "lastHeartbeatTime")),
			d.when(str(c, "lastTransitionTime")),
			str(c, "reason"), str(c, "message"))
	}
	d.f("Addresses:\n")
	for _, a := range items(st, "addresses") {
		d.f("  %s:\t%s\n", str(a, "type"), str(a, "address"))
	}
	for _, k := range []string{"Capacity", "Allocatable"} {
		d.f("%s:\n", k)
		r := sub(st, strings.ToLower(k))
		for _, n := range slices.Sorted(maps.Keys(r)) {
			d.f("  %s:\t%v\n", n, r[n])
		}
	}
	info := sub(st, "nodeInfo")
	d.f("System Info:\n")
	for _, f := range [][2]string{
		{"Machine ID", "machineID"},
		{"System UUID", "systemUUID"},
		{"Boot ID", "bootID"},
		{"Kernel Version", "kernelVersion"},
		{"OS Image", "osImage"},
		{"Operating System", "operatingSystem"},
		{"Architecture", "architecture"},
		{"Container Runtime Version", "containerRuntimeVersion"},
		{"Kubelet Version", "kubeletVersion"},
		{"Kube-Proxy Version", "kubeProxyVersion"},
	} {
		d.f("  %s:\t%s\n", f[0], str(info, f[1]))
	}
	if s := str(o, "spec", "podCIDR"); s != "" {
		d.f("PodCIDR:\t%s\nPodCIDRs:\t%s\n", s, strings.Join(texts(items(o, "spec", "podCIDRs")), ","))
	}
	if s := str(o, "spec", "providerID"); s != "" {
		d.f("ProviderID:\t%s\n", s)
	}
	d.allocated(ctx, sub(st, "allocatable"))
	d.events(ctx)
}

// allocated lists a node's pods and what they ask for together.
func (d *describer) allocated(ctx context.Context, allocatable object) {
	pods, err := d.c.fetchAll(ctx, d.c.a.rel.lookup("v1", "pods"), "", "")
	if err != nil {
		return
	}
	pods = slices.DeleteFunc(pods, func(p any) bool {
		phase := str(p, "status", "phase")
		return phase == "Succeeded" || phase == "Failed"
	})
	share := func(name string, n int64) string {
		return fmt.Sprintf("%s (%d%%)", shown(name, n), n*100/max(amount(allocatable[name]), 1))
	}
	asks := func(p any, kind, name string) int64 {
		var n int64
		for _, ct := range items(p, "spec", "containers") {
			if v := at(ct, "resources", kind, name); v != nil {
				n += amount(v)
			}
		}
		return n
	}
	d.f("Non-terminated Pods:\t(%d in total)\n  Namespace\tName\t\tCPU Requests\tCPU Limits\tMemory Requests\tMemory Limits\tAge\n", len(pods))
	d.f("  ---------\t----\t\t------------\t----------\t---------------\t-------------\t---\n")
	totals := map[string]int64{}
	for _, p := range pods {
		var cells []string
		for _, name := range []string{"cpu", "memory"} {
			for _, kind := range []string{"requests", "limits"} {
				n := asks(p, kind, name)
				totals[name+kind] += n
				cells = append(cells, share(name, n))
			}
		}
		d.f("  %s\t%s\t\t%s\t%s\n", str(p, "metadata", "namespace"), str(p, "metadata", "name"), strings.Join(cells, "\t"),
			since(d.now, str(p, "metadata", "creationTimestamp")))
	}
	d.f("Allocated resources:\n  (Total limits may be over 100 percent, i.e., overcommitted.)\n  Resource\tRequests\tLimits\n  --------\t--------\t------\n")
	names := []string{"cpu", "memory", "ephemeral-storage"}
	for _, n := range slices.Sorted(maps.Keys(allocatable)) {
		if strings.HasPrefix(n, "hugepages-") {
			names = append(names, n)
		}
	}
	for _, n := range names {
		d.f("  %s\t%s\t%s\n", n, share(n, totals[n+"requests"]), share(n, totals[n+"limits"]))
	}
}
