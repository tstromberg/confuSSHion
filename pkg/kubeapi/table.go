package kubeapi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// humanDuration formats an age as kubectl shows it.
func humanDuration(d time.Duration) string {
	secs := int(d.Seconds())
	switch {
	case secs < -1:
		return "<invalid>"
	case secs < 0:
		return "0s"
	case secs < 120:
		return fmt.Sprintf("%ds", secs)
	default:
	}
	two := func(big int, unit string, small int, sub string) string {
		if small == 0 {
			return strconv.Itoa(big) + unit
		}
		return strconv.Itoa(big) + unit + strconv.Itoa(small) + sub
	}
	mins, hours := secs/60, secs/3600
	switch {
	case mins < 10:
		return two(mins, "m", secs%60, "s")
	case mins < 180:
		return two(mins, "m", 0, "")
	case hours < 8:
		return two(hours, "h", mins%60, "m")
	case hours < 48:
		return two(hours, "h", 0, "")
	case hours < 192:
		return two(hours/24, "d", hours%24, "h")
	case hours < 24*365*2:
		return two(hours/24, "d", 0, "")
	case hours < 24*365*8:
		return two(hours/24/365, "y", hours/24%365, "d")
	default:
		return two(hours/24/365, "y", 0, "")
	}
}

// since returns how long ago a time of an object was, for a table.
func since(now time.Time, text string) string {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return "<unknown>"
	}
	return humanDuration(now.Sub(t))
}

func none(s string) string { return cmp.Or(s, "<none>") }

// table encodes objects of r as the Table kubectl get asks for.
func (a *App) table(r *resource, list []object, now time.Time, version, next string, left int, headed bool, include string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"kind":"Table","apiVersion":"meta.k8s.io/v1","metadata":` + listMeta(version, next, left) + `,"columnDefinitions":`)
	if headed {
		raw, err := json.Marshal(r.columns)
		if err != nil {
			raw = []byte("null") // strings and numbers encode
		}
		b.Write(raw)
	} else {
		b.WriteString("null")
	}
	b.WriteString(`,"rows":[`)
	for i, o := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		cells := a.cells(r, o, now)
		for len(cells) < len(r.columns) {
			cells = append(cells, "")
		}
		e := encoder{s: a.rel.schema}
		e.any(cells[:len(r.columns)])
		b.WriteString(`{"cells":`)
		b.Write(e.buf.Bytes())
		if r.store() == "pods" {
			switch str(o, "status", "phase") {
			case "Succeeded":
				b.WriteString(`,"conditions":[{"type":"Completed","status":"True","reason":"Succeeded","message":"The pod has completed successfully."}]`)
			case "Failed":
				b.WriteString(`,"conditions":[{"type":"Completed","status":"True","reason":"Failed","message":"The pod failed."}]`)
			default:
			}
		}
		switch include {
		case "None":
		case "Object":
			b.WriteString(`,"object":`)
			b.Write(a.present(r, o))
		default:
			b.WriteString(`,"object":`)
			if r.name == "daemonsets" { // tables are made from a form without it
				o = maps.Clone(o)
				meta := maps.Clone(sub(o, "metadata"))
				notes := maps.Clone(sub(meta, "annotations"))
				delete(notes, "deprecated.daemonset.template.generation")
				if meta["annotations"] = notes; len(notes) == 0 {
					delete(meta, "annotations")
				}
				o["metadata"] = meta
			}
			b.Write(a.partial(o))
		}
		b.WriteByte('}')
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// labelText formats labels or a selector's matchLabels.
func labelText(labels object) string {
	out := make([]string, 0, len(labels))
	for k := range labels {
		out = append(out, k+"="+str(labels, k))
	}
	slices.Sort(out)
	return none(strings.Join(out, ","))
}

func selectorText(sel object) string {
	out := []string{}
	if labels := sub(sel, "matchLabels"); len(labels) > 0 {
		out = append(out, labelText(labels))
	}
	for _, e := range items(sel, "matchExpressions") {
		k := str(e, "key")
		switch str(e, "operator") {
		case "In":
			k += " in (" + strings.Join(texts(items(e, "values")), ",") + ")"
		case "NotIn":
			k += " notin (" + strings.Join(texts(items(e, "values")), ",") + ")"
		case "DoesNotExist":
			k = "!" + k
		default:
		}
		out = append(out, k)
	}
	return none(strings.Join(out, ","))
}

// images returns the names and images of a pod spec's containers.
func images(spec object) (names, refs string) {
	var n, r []string
	for _, ct := range items(spec, "containers") {
		n, r = append(n, str(ct, "name")), append(r, str(ct, "image"))
	}
	return strings.Join(n, ","), strings.Join(r, ",")
}

// names returns the names of a binding's subjects of a kind.
func names(o object, kind string) string {
	var out []string
	for _, s := range items(o, "subjects") {
		if str(s, "kind") != kind {
			continue
		}
		name := str(s, "name")
		if kind == "ServiceAccount" {
			name = str(s, "namespace") + "/" + name
		}
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

// first returns up to three of list, and how many more there are.
func first(list []string) string {
	if len(list) > 3 {
		return strings.Join(list[:3], ",") + fmt.Sprintf(" + %d more...", len(list)-3)
	}
	return none(strings.Join(list, ","))
}

// plain returns what is at path as a cell, or none if it is not set.
func plain(o any, path ...string) any {
	if val := at(o, path...); val != nil {
		return val
	}
	return "<none>"
}

// cells returns o's row: one value for each of r's columns.
func (a *App) cells(r *resource, o object, now time.Time) []any {
	name := str(o, "metadata", "name")
	age := since(now, str(o, "metadata", "creationTimestamp"))
	n := func(path ...string) json.Number { return number(integer(o, 0, path...)) }
	workload := func() []any {
		names, refs := images(sub(o, "spec", "template", "spec"))
		return []any{names, refs, selectorText(sub(o, "spec", "selector"))}
	}
	switch r.store() {
	case "pods":
		if r.group == "metrics.k8s.io" {
			break
		}
		return a.podCells(o, now)
	case "nodes":
		state := "Unknown"
		for _, c := range items(o, "status", "conditions") {
			if str(c, "type") == "Ready" {
				state = map[string]string{"True": "Ready"}[str(c, "status")]
				state = cmp.Or(state, "NotReady")
			}
		}
		if truth(o, "spec", "unschedulable") {
			state += ",SchedulingDisabled"
		}
		var roles []string
		for k := range sub(o, "metadata", "labels") {
			if role, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok {
				roles = append(roles, role)
			}
		}
		slices.Sort(roles)
		ip := ""
		for _, ad := range items(o, "status", "addresses") {
			if str(ad, "type") == "InternalIP" {
				ip = str(ad, "address")
			}
		}
		i := sub(o, "status", "nodeInfo")
		return []any{
			name, state, none(strings.Join(roles, ",")), age, str(i, "kubeletVersion"), none(ip), "<none>",
			str(i, "osImage"), str(i, "kernelVersion"), str(i, "containerRuntimeVersion"),
		}
	case "namespaces":
		return []any{name, str(o, "status", "phase"), age}
	case "services":
		kind := str(o, "spec", "type")
		external := "<none>"
		switch kind {
		case "LoadBalancer":
			external = "<pending>"
		case "ExternalName":
			external = str(o, "spec", "externalName")
		default:
		}
		if ips := texts(items(o, "spec", "externalIPs")); ips != nil {
			external = strings.Join(ips, ",")
		}
		var ports []string
		for _, p := range items(o, "spec", "ports") {
			s := string(number(integer(p, 0, "port")))
			if np := integer(p, 0, "nodePort"); np > 0 {
				s += ":" + string(number(np))
			}
			ports = append(ports, s+"/"+str(p, "protocol"))
		}
		return []any{
			name, kind, none(str(o, "spec", "clusterIP")), external, none(strings.Join(ports, ",")), age,
			labelText(sub(o, "spec", "selector")),
		}
	case "endpoints":
		var all []string
		for _, s := range items(o, "subsets") {
			for _, p := range items(s, "ports") {
				for _, ad := range items(s, "addresses") {
					all = append(all, str(ad, "ip")+":"+string(number(integer(p, 0, "port"))))
				}
			}
		}
		return []any{name, first(all), age}
	case "discovery.k8s.io/endpointslices":
		var ports, ips []string
		for _, p := range items(o, "ports") {
			ports = append(ports, string(number(integer(p, 0, "port"))))
		}
		for _, ep := range items(o, "endpoints") {
			ips = append(ips, texts(items(ep, "addresses"))...)
		}
		unset := func(list []string) string {
			if len(list) == 0 {
				return "<unset>"
			}
			return first(list)
		}
		return []any{name, str(o, "addressType"), unset(ports), unset(ips), age}
	case "configmaps":
		return []any{name, number(int64(len(sub(o, "data")) + len(sub(o, "binaryData")))), age}
	case "secrets":
		return []any{name, str(o, "type"), number(int64(len(sub(o, "data")))), age}
	case "serviceaccounts":
		return []any{name, number(int64(len(items(o, "secrets")))), age}
	case "replicationcontrollers", "apps/replicasets":
		cells := []any{name, n("spec", "replicas"), n("status", "replicas"), n("status", "readyReplicas"), age}
		w := workload()
		if r.name == "replicationcontrollers" {
			w[2] = labelText(sub(o, "spec", "selector"))
		}
		return append(cells, w...)
	case "apps/deployments":
		return append([]any{
			name, string(n("status", "readyReplicas")) + "/" + string(n("spec", "replicas")), n("status", "updatedReplicas"),
			n("status", "availableReplicas"), age,
		}, workload()...)
	case "apps/statefulsets":
		return append([]any{name, string(n("status", "readyReplicas")) + "/" + string(n("spec", "replicas")), age}, workload()[:2]...)
	case "apps/daemonsets":
		return append([]any{
			name, n("status", "desiredNumberScheduled"), n("status", "currentNumberScheduled"), n("status", "numberReady"),
			n("status", "updatedNumberScheduled"), n("status", "numberAvailable"), labelText(sub(o, "spec", "template", "spec", "nodeSelector")), age,
		}, workload()...)
	case "apps/controllerrevisions":
		who := "<none>"
		if ref := owner(o); ref != nil {
			who = strings.ToLower(str(ref, "kind")) + ".apps/" + str(ref, "name")
		}
		return []any{name, who, n("revision"), age}
	case "batch/jobs":
		state := "Running"
		for _, c := range items(o, "status", "conditions") {
			if kind := str(c, "type"); str(c, "status") == "True" && (kind == "Complete" || kind == "Failed") {
				state = kind
			}
		}
		if truth(o, "spec", "suspend") {
			state = "Suspended"
		}
		want := "1"
		if at(o, "spec", "completions") != nil {
			want = string(n("spec", "completions"))
		}
		took := ""
		if began, err := time.Parse(time.RFC3339, str(o, "status", "startTime")); err == nil {
			end, err := time.Parse(time.RFC3339, str(o, "status", "completionTime"))
			if err != nil {
				end = now
			}
			took = humanDuration(end.Sub(began))
		}
		return append([]any{name, state, string(n("status", "succeeded")) + "/" + want, took, age}, workload()...)
	case "batch/cronjobs":
		last := "<none>"
		if t := str(o, "status", "lastScheduleTime"); t != "" {
			last = since(now, t)
		}
		suspend := "False"
		if truth(o, "spec", "suspend") {
			suspend = "True"
		}
		names, refs := images(sub(o, "spec", "jobTemplate", "spec", "template", "spec"))
		return []any{
			name, str(o, "spec", "schedule"), none(str(o, "spec", "timeZone")), suspend, number(int64(len(items(o, "status", "active")))), last, age,
			names, refs, selectorText(sub(o, "spec", "jobTemplate", "spec", "selector")),
		}
	case "events":
		return eventCells(o, now)
	case "componentstatuses":
		c := items(o, "conditions")
		return []any{name, "Healthy", str(c[0], "message"), ""}
	case "rbac.authorization.k8s.io/clusterroles", "rbac.authorization.k8s.io/roles", "apiextensions.k8s.io/customresourcedefinitions",
		"limitranges", "storage.k8s.io/csistoragecapacities":
		return []any{name, str(o, "metadata", "creationTimestamp")}
	case "rbac.authorization.k8s.io/clusterrolebindings", "rbac.authorization.k8s.io/rolebindings":
		return []any{
			name, str(o, "roleRef", "kind") + "/" + str(o, "roleRef", "name"), age, names(o, "User"), names(o, "Group"), names(o, "ServiceAccount"),
		}
	case "persistentvolumeclaims":
		return []any{
			name, str(o, "status", "phase"), str(o, "spec", "volumeName"), str(o, "status", "capacity", "storage"),
			accessModes(items(o, "status", "accessModes")),
			str(o, "spec", "storageClassName"), "<unset>", age, str(o, "spec", "volumeMode"),
		}
	case "persistentvolumes":
		claim := ""
		if ref := sub(o, "spec", "claimRef"); ref != nil {
			claim = str(ref, "namespace") + "/" + str(ref, "name")
		}
		return []any{
			name, str(o, "spec", "capacity", "storage"), accessModes(items(o, "spec", "accessModes")),
			str(o, "spec", "persistentVolumeReclaimPolicy"),
			str(o, "status", "phase"), claim, str(o, "spec", "storageClassName"), "<unset>", str(o, "status", "reason"), age,
			str(o, "spec", "volumeMode"),
		}
	case "storage.k8s.io/storageclasses":
		if str(o, "metadata", "annotations", "storageclass.kubernetes.io/is-default-class") == "true" {
			name += " (default)"
		}
		return []any{name, str(o, "provisioner"), str(o, "reclaimPolicy"), str(o, "volumeBindingMode"), truth(o, "allowVolumeExpansion"), age}
	case "storage.k8s.io/csinodes":
		return []any{name, number(int64(len(items(o, "spec", "drivers")))), age}
	case "apiregistration.k8s.io/apiservices":
		service, ok := "Local", "False"
		if s := sub(o, "spec", "service"); s != nil {
			service = str(s, "namespace") + "/" + str(s, "name")
		}
		for _, c := range items(o, "status", "conditions") {
			if str(c, "type") == "Available" {
				ok = str(c, "status")
			}
		}
		return []any{name, service, ok, age}
	case "flowcontrol.apiserver.k8s.io/flowschemas":
		missing := "?"
		for _, c := range items(o, "status", "conditions") {
			if str(c, "type") == "Dangling" {
				missing = str(c, "status")
			}
		}
		return []any{
			name, str(o, "spec", "priorityLevelConfiguration", "name"), n("spec", "matchingPrecedence"),
			none(str(o, "spec", "distinguisherMethod", "type")), age, missing,
		}
	case "flowcontrol.apiserver.k8s.io/prioritylevelconfigurations":
		limited := sub(o, "spec", "limited")
		queue := sub(limited, "limitResponse", "queuing")
		return []any{
			name, str(o, "spec", "type"), plain(limited, "nominalConcurrencyShares"), plain(queue, "queues"), plain(queue, "handSize"),
			plain(queue, "queueLengthLimit"), age,
		}
	case "coordination.k8s.io/leases":
		return []any{name, str(o, "spec", "holderIdentity"), age}
	case "scheduling.k8s.io/priorityclasses":
		return []any{name, n("value"), truth(o, "globalDefault"), age, str(o, "preemptionPolicy")}
	case "node.k8s.io/runtimeclasses":
		return []any{name, str(o, "handler"), age}
	case "networking.k8s.io/servicecidrs":
		return []any{name, strings.Join(texts(items(o, "spec", "cidrs")), ","), age}
	case "networking.k8s.io/ipaddresses":
		ref := sub(o, "spec", "parentRef")
		who := str(ref, "resource")
		var whoSb428 strings.Builder
		for _, part := range []string{str(ref, "namespace"), str(ref, "name")} {
			if part != "" {
				whoSb428.WriteString("/" + part)
			}
		}
		who += whoSb428.String()
		return []any{name, who, age}
	case "networking.k8s.io/ingresses":
		var hosts []string
		for _, rule := range items(o, "spec", "rules") {
			hosts = append(hosts, cmp.Or(str(rule, "host"), "*"))
		}
		ports := "80"
		if items(o, "spec", "tls") != nil {
			ports = "80, 443"
		}
		return []any{name, none(str(o, "spec", "ingressClassName")), cmp.Or(strings.Join(hosts, ","), "*"), "", ports, age}
	case "networking.k8s.io/networkpolicies":
		return []any{name, selectorText(sub(o, "spec", "podSelector")), age}
	case "networking.k8s.io/ingressclasses":
		return []any{name, str(o, "spec", "controller"), "<none>", age}
	case "admissionregistration.k8s.io/mutatingwebhookconfigurations", "admissionregistration.k8s.io/validatingwebhookconfigurations":
		return []any{name, number(int64(len(items(o, "webhooks")))), age}
	case "k3s.cattle.io/addons":
		return []any{name, str(o, "spec", "source"), str(o, "spec", "checksum")}
	case "podtemplates":
		names, refs := images(sub(o, "template", "spec"))
		return []any{name, names, refs, labelText(sub(o, "template", "metadata", "labels"))}
	default:
	}
	if r.group == "metrics.k8s.io" {
		usage := sub(o, "usage")
		if cts := items(o, "containers"); cts != nil {
			usage = sub(cts[0], "usage")
		}
		return []any{name, str(usage, "cpu"), str(usage, "memory"), str(o, "window")}
	}
	cells := make([]any, len(r.columns))
	for i, c := range r.columns {
		switch {
		case i == 0:
			cells[i] = name
		case c.Name == "Age":
			cells[i] = age
		default:
			cells[i] = "<none>"
		}
	}
	return cells
}

func accessModes(list []any) string {
	out := texts(list)
	for i, m := range out {
		out[i] = map[string]string{"ReadWriteOnce": "RWO", "ReadOnlyMany": "ROX", "ReadWriteMany": "RWX", "ReadWriteOncePod": "RWOP"}[m]
	}
	return strings.Join(out, ",")
}

func eventCells(o object, now time.Time) []any {
	last, began := str(o, "lastTimestamp"), str(o, "firstTimestamp")
	if last == "" {
		last, began = str(o, "eventTime"), str(o, "eventTime")
	}
	ref := sub(o, "involvedObject")
	who := strings.ToLower(str(ref, "kind"))
	if name := str(ref, "name"); name != "" {
		who += "/" + name
	}
	from := str(o, "source", "component")
	if host := str(o, "source", "host"); host != "" {
		from += ", " + host
	}
	if from == "" {
		from = str(o, "reportingComponent")
		if inst := str(o, "reportingInstance"); inst != "" {
			from += ", " + inst
		}
	}
	return []any{
		since(now, last), str(o, "type"), str(o, "reason"), who, str(ref, "fieldPath"), from, strings.TrimSpace(str(o, "message")),
		since(now, began), number(integer(o, 1, "count")), str(o, "metadata", "name"),
	}
}

// podCells is a pod's row, whose status sums up its containers'.
func (*App) podCells(o object, now time.Time) []any {
	state := str(o, "status", "phase")
	if r := str(o, "status", "reason"); r != "" {
		state = r
	}
	if state == "Pending" {
		for _, c := range items(o, "status", "conditions") {
			if str(c, "type") == "PodScheduled" && str(c, "reason") == "SchedulingGated" {
				state = "SchedulingGated"
			}
		}
	}
	ready, restarts := 0, int64(0)
	var last time.Time
	count := func(cs any) {
		restarts += integer(cs, 0, "restartCount")
		if t, err := time.Parse(time.RFC3339, str(cs, "lastState", "terminated", "finishedAt")); err == nil {
			last = later(last, t)
		}
	}
	reason := func(cs any) string {
		if r := str(cs, "state", "waiting", "reason"); r != "" {
			return r
		}
		if term := sub(cs, "state", "terminated"); term != nil {
			return cmp.Or(str(term, "reason"), "ExitCode:"+string(number(integer(term, 0, "exitCode"))))
		}
		return ""
	}
	inits := items(o, "spec", "initContainers")
	initializing := false
	for i, cs := range items(o, "status", "initContainerStatuses") {
		if at(cs, "state", "terminated") != nil && integer(cs, 1, "state", "terminated", "exitCode") == 0 {
			continue
		}
		count(cs)
		initializing = true
		if r := reason(cs); r != "" && r != "PodInitializing" {
			state = "Init:" + r
		} else {
			state = fmt.Sprintf("Init:%d/%d", i, len(inits))
		}
		break
	}
	if !initializing {
		running := false
		list := items(o, "status", "containerStatuses")
		for _, cs := range slices.Backward(list) {
			count(cs)
			if r := reason(cs); r != "" {
				state = r
			} else if truth(cs, "ready") && at(cs, "state", "running") != nil {
				running = true
				ready++
			}
		}
		if state == "Completed" && running {
			state = "NotReady"
			if isReady(o) {
				state = "Running"
			}
		}
	}
	if str(o, "metadata", "deletionTimestamp") != "" {
		state = "Terminating"
	}
	again := strconv.FormatInt(restarts, 10)
	if restarts > 0 && !last.IsZero() {
		again += " (" + humanDuration(now.Sub(last)) + " ago)"
	}
	return []any{
		str(o, "metadata", "name"), fmt.Sprintf("%d/%d", ready, len(items(o, "spec", "containers"))), state, again,
		since(now, str(o, "metadata", "creationTimestamp")), none(str(o, "status", "podIP")), none(str(o, "spec", "nodeName")), "<none>", "<none>",
	}
}

// usage returns what metrics-server has measured of the nodes or pods.
func (v view) usage(what, ns string) []object {
	at := v.now.Truncate(15 * time.Second)
	vary := func(label string, low, span int64) int64 {
		b := v.a.hash("usage|" + label + stamp(at))
		n, err := strconv.ParseInt(b[:8], 16, 64)
		if err != nil {
			return low // hex digits
		}
		return low + n%span
	}
	total := int64(0)
	var pods []object
	for _, p := range v.list("pods", "") {
		if !isReady(p) {
			continue
		}
		name := str(p, "metadata", "name")
		var cts []any
		for _, ct := range items(p, "spec", "containers") {
			cpu, mem := int64(0), int64(300)
			label := name + str(ct, "name")
			switch {
			case strings.HasPrefix(name, "coredns"):
				cpu, mem = 2_300_000, 11_700
			case strings.HasPrefix(name, "metrics-server"):
				cpu, mem = 4_900_000, 19_200
			case strings.HasPrefix(name, "kube-proxy") && v.a.EKS != nil:
				cpu, mem = 410_000, 15_300
			case strings.HasPrefix(name, "aws-node"):
				cpu, mem = 2_900_000, 41_600
				if str(ct, "name") != "aws-node" {
					cpu, mem = 80_000, 20_400
				}
			case v.a.EKS != nil && name == v.a.EKS.Pod:
				cpu, mem = 3_400_000, 219_000 // a Docker daemon runs in it
			case command(ct) == nil:
				cpu, mem = 60_000, 7_900
			default:
			}
			cpu, mem = vary(label, cpu, cpu/5+1), vary(label+"m", mem, 400)
			total += cpu
			cts = append(cts, object{
				"name":  str(ct, "name"),
				"usage": object{"cpu": strconv.FormatInt(cpu, 10) + "n", "memory": strconv.FormatInt(mem, 10) + "Ki"},
			})
		}
		meta := object{"name": name, "namespace": str(p, "metadata", "namespace"), "creationTimestamp": stamp(v.now)}
		if labels := sub(p, "metadata", "labels"); len(labels) > 0 {
			meta["labels"] = labels
		}
		if ns == "" || ns == str(p, "metadata", "namespace") {
			pods = append(pods, object{
				"metadata": meta, "timestamp": stamp(at), "window": fmt.Sprintf("15.%03ds", vary(name+"window", 1, 90)),
				"containers": cts,
			})
		}
	}
	if what == "pods" {
		return pods
	}
	node := v.get(key{"nodes", "", v.a.Hostname})
	if node == nil {
		return nil
	}
	return []object{{
		"metadata":  object{"name": v.a.Hostname, "creationTimestamp": stamp(v.now), "labels": sub(node, "metadata", "labels")},
		"timestamp": stamp(at), "window": fmt.Sprintf("15.%03ds", vary("window", 1, 90)),
		"usage": object{
			"cpu":    strconv.FormatInt(total+vary("cpu", 62_000_000, 30_000_000), 10) + "n",
			"memory": strconv.FormatInt(v.a.MemTotal>>10/5+vary("memory", 300_000, 9000), 10) + "Ki",
		},
	}}
}
