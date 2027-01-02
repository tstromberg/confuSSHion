package kubeapi

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// defaults fills in what the API server does in an object of r before it is
// validated.
func (v view) defaults(r *resource, o object) {
	spec := sub(o, "spec")
	template := func(path ...string) {
		if t := sub(o, path...); t != nil {
			setDefault(t, "metadata", object{})
			podDefaults(ensure(t, "spec"))
		}
	}
	switch r.store() {
	case "pods":
		podDefaults(ensure(o, "spec"))
		setDefault(sub(o, "spec"), "enableServiceLinks", true)
	case "podtemplates":
		template("template")
	case "replicationcontrollers":
		template("spec", "template")
		if spec != nil {
			setDefault(spec, "replicas", number(1))
			if labels := sub(spec, "template", "metadata", "labels"); len(labels) > 0 {
				setDefault(spec, "selector", labels)
				setDefault(ensure(o, "metadata"), "labels", labels)
			}
		}
	case "apps/deployments":
		template("spec", "template")
		spec = ensure(o, "spec")
		setDefault(spec, "replicas", number(1))
		strategy := ensure(spec, "strategy")
		setDefault(strategy, "type", "RollingUpdate")
		if strategy["type"] == "RollingUpdate" {
			ru := ensure(strategy, "rollingUpdate")
			setDefault(ru, "maxUnavailable", "25%")
			setDefault(ru, "maxSurge", "25%")
		}
		setDefault(spec, "revisionHistoryLimit", number(10))
		setDefault(spec, "progressDeadlineSeconds", number(600))
	case "apps/replicasets":
		template("spec", "template")
		setDefault(ensure(o, "spec"), "replicas", number(1))
	case "apps/daemonsets":
		template("spec", "template")
		spec = ensure(o, "spec")
		update := ensure(spec, "updateStrategy")
		setDefault(update, "type", "RollingUpdate")
		if update["type"] == "RollingUpdate" {
			ru := ensure(update, "rollingUpdate")
			setDefault(ru, "maxUnavailable", number(1))
			setDefault(ru, "maxSurge", number(0))
		}
		setDefault(spec, "revisionHistoryLimit", number(10))
	case "apps/statefulsets":
		template("spec", "template")
		spec = ensure(o, "spec")
		setDefault(spec, "replicas", number(1))
		setDefault(spec, "podManagementPolicy", "OrderedReady")
		update := ensure(spec, "updateStrategy")
		setDefault(update, "type", "RollingUpdate")
		if update["type"] == "RollingUpdate" {
			setDefault(ensure(update, "rollingUpdate"), "partition", number(0))
		}
		setDefault(spec, "revisionHistoryLimit", number(10))
		keep := ensure(spec, "persistentVolumeClaimRetentionPolicy")
		setDefault(keep, "whenDeleted", "Retain")
		setDefault(keep, "whenScaled", "Retain")
	case "batch/jobs":
		template("spec", "template")
		jobDefaults(ensure(o, "spec"))
	case "batch/cronjobs":
		template("spec", "jobTemplate", "spec", "template")
		spec = ensure(o, "spec")
		setDefault(ensure(spec, "jobTemplate"), "metadata", object{})
		setDefault(spec, "concurrencyPolicy", "Allow")
		setDefault(spec, "suspend", false)
		setDefault(spec, "successfulJobsHistoryLimit", number(3))
		setDefault(spec, "failedJobsHistoryLimit", number(1))
	case "services":
		serviceDefaults(ensure(o, "spec"))
	case "secrets":
		setDefault(o, "type", "Opaque")
		data := ensure(o, "data")
		for k, s := range sub(o, "stringData") {
			if text, ok := s.(string); ok {
				data[k] = base64.StdEncoding.EncodeToString([]byte(text))
			}
		}
		delete(o, "stringData")
		if len(data) == 0 {
			delete(o, "data")
		}
	case "namespaces":
		name := str(o, "metadata", "name")
		ensure(o, "metadata", "labels")["kubernetes.io/metadata.name"] = name
	case "rbac.authorization.k8s.io/clusterrolebindings", "rbac.authorization.k8s.io/rolebindings":
		for _, s := range items(o, "subjects") {
			if kind := str(s, "kind"); kind == "User" || kind == "Group" {
				setDefault(sub(s), "apiGroup", "rbac.authorization.k8s.io")
			}
		}
		if ref := sub(o, "roleRef"); ref != nil {
			setDefault(ref, "apiGroup", "rbac.authorization.k8s.io")
		}
	case "persistentvolumeclaims":
		setDefault(ensure(o, "spec"), "volumeMode", "Filesystem")
		setDefault(sub(o, "spec"), "storageClassName", "local-path")
		o["status"] = object{"phase": "Pending"}
	case "persistentvolumes":
		spec = ensure(o, "spec")
		setDefault(spec, "persistentVolumeReclaimPolicy", "Retain")
		setDefault(spec, "volumeMode", "Filesystem")
		if h := sub(spec, "hostPath"); h != nil {
			setDefault(h, "type", "")
		}
		o["status"] = object{"phase": "Available", "lastPhaseTransitionTime": stamp(v.now)}
	default:
	}
}

func jobDefaults(spec object) {
	if _, ok := spec["parallelism"]; !ok {
		setDefault(spec, "completions", number(1))
		spec["parallelism"] = number(1)
	}
	setDefault(spec, "backoffLimit", number(6))
	setDefault(spec, "completionMode", "NonIndexed")
	setDefault(spec, "suspend", false)
	setDefault(spec, "manualSelector", false)
	setDefault(spec, "podReplacementPolicy", "TerminatingOrFailed")
}

func serviceDefaults(spec object) {
	setDefault(spec, "sessionAffinity", "None")
	setDefault(spec, "type", "ClusterIP")
	kind := str(spec, "type")
	if kind == "ExternalName" {
		return
	}
	setDefault(spec, "internalTrafficPolicy", "Cluster")
	if kind == "NodePort" || kind == "LoadBalancer" {
		setDefault(spec, "externalTrafficPolicy", "Cluster")
	}
	if kind == "LoadBalancer" {
		setDefault(spec, "allocateLoadBalancerNodePorts", true)
	}
	for _, p := range items(spec, "ports") {
		port := sub(p)
		setDefault(port, "protocol", "TCP")
		if t := port["targetPort"]; t == nil || t == number(0) || t == "" {
			port["targetPort"] = number(integer(port, 0, "port"))
		}
	}
}

func podDefaults(spec object) {
	all, _ := containers(spec)
	for _, c := range all {
		ct := sub(c)
		if ct == nil {
			continue
		}
		setDefault(ct, "resources", object{})
		setDefault(ct, "terminationMessagePath", "/dev/termination-log")
		setDefault(ct, "terminationMessagePolicy", "File")
		if ref := str(ct, "image"); ref != "" {
			policy := "IfNotPresent"
			if strings.HasSuffix(fullRef(ref), ":latest") {
				policy = "Always"
			}
			setDefault(ct, "imagePullPolicy", policy)
		}
		for _, p := range items(ct, "ports") {
			setDefault(sub(p), "protocol", "TCP")
			if truth(spec, "hostNetwork") {
				setDefault(sub(p), "hostPort", at(p, "containerPort"))
			}
		}
		for _, e := range items(ct, "env") {
			if ref := sub(e, "valueFrom", "fieldRef"); ref != nil {
				setDefault(ref, "apiVersion", "v1")
			}
		}
		for name, q := range sub(ct, "resources", "limits") {
			setDefault(ensure(ct, "resources", "requests"), name, q)
		}
		for _, name := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
			probeDefaults(sub(ct, name))
		}
	}
	for _, vol := range items(spec, "volumes") {
		m := sub(vol)
		for _, name := range []string{"configMap", "secret", "projected", "downwardAPI"} {
			if src := sub(m, name); src != nil {
				setDefault(src, "defaultMode", number(420))
			}
		}
		if h := sub(m, "hostPath"); h != nil {
			setDefault(h, "type", "")
		}
		if len(m) == 1 {
			m["emptyDir"] = object{}
		}
	}
	setDefault(spec, "restartPolicy", "Always")
	setDefault(spec, "terminationGracePeriodSeconds", number(30))
	setDefault(spec, "dnsPolicy", "ClusterFirst")
	setDefault(spec, "securityContext", object{})
	setDefault(spec, "schedulerName", "default-scheduler")
	if name := str(spec, "serviceAccountName"); name != "" {
		spec["serviceAccount"] = name
	} else if name := str(spec, "serviceAccount"); name != "" {
		spec["serviceAccountName"] = name
	}
}

func probeDefaults(p object) {
	if p == nil {
		return
	}
	setDefault(p, "timeoutSeconds", number(1))
	setDefault(p, "periodSeconds", number(10))
	setDefault(p, "successThreshold", number(1))
	setDefault(p, "failureThreshold", number(3))
	if get := sub(p, "httpGet"); get != nil {
		setDefault(get, "path", "/")
		setDefault(get, "scheme", "HTTP")
	}
}

// admit does what the built-in admission plugins do to a new pod: its
// service account's token, tolerations and priority.
func (v view) admit(pod object) {
	spec := ensure(pod, "spec")
	setDefault(spec, "enableServiceLinks", true)
	setDefault(spec, "serviceAccountName", "default")
	setDefault(spec, "serviceAccount", spec["serviceAccountName"])
	sa := v.get(key{"serviceaccounts", str(pod, "metadata", "namespace"), str(spec, "serviceAccountName")})
	mount := at(spec, "automountServiceAccountToken")
	if mount == nil {
		mount = at(sa, "automountServiceAccountToken")
	}
	all, _ := containers(spec)
	if mount != false {
		name := "kube-api-access-" + v.newSuffix()
		used := false
		for _, ct := range all {
			if slices.ContainsFunc(items(ct, "volumeMounts"), func(m any) bool { return str(m, "mountPath") == tokenDir }) {
				continue
			}
			used = true
			m := sub(ct)
			m["volumeMounts"] = append(slices.Clone(items(m, "volumeMounts")), object{"name": name, "readOnly": true, "mountPath": tokenDir})
		}
		if used {
			spec["volumes"] = append(slices.Clone(items(spec, "volumes")), object{"name": name, "projected": object{
				"defaultMode": number(420),
				"sources": []any{
					object{"serviceAccountToken": object{"expirationSeconds": number(3607), "path": "token"}},
					object{"configMap": object{"name": "kube-root-ca.crt", "items": []any{object{"key": "ca.crt", "path": "ca.crt"}}}},
					object{"downwardAPI": object{"items": []any{object{
						"path": "namespace", "fieldRef": object{"apiVersion": "v1", "fieldPath": "metadata.namespace"},
					}}}},
				},
			}})
		}
	}
	tolerate := items(spec, "tolerations")
	for _, name := range []string{"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"} {
		if !slices.ContainsFunc(tolerate, func(t any) bool {
			return (str(t, "key") == name || str(t, "key") == "") && (str(t, "effect") == "NoExecute" || str(t, "effect") == "")
		}) {
			tolerate = append(slices.Clone(tolerate), object{
				"key": name, "operator": "Exists", "effect": "NoExecute",
				"tolerationSeconds": number(300),
			})
		}
	}
	spec["tolerations"] = tolerate
	prio := int64(0)
	if class := str(spec, "priorityClassName"); class != "" {
		prio = integer(v.get(key{"scheduling.k8s.io/priorityclasses", "", class}), 0, "value")
	}
	spec["priority"] = number(prio)
	setDefault(spec, "preemptionPolicy", "PreemptLowerPriority")
}

// identifyJob gives a job the labels and selector that tie its pods to it.
func (view) identifyJob(job object) {
	if truth(job, "spec", "manualSelector") {
		return
	}
	name, uid := str(job, "metadata", "name"), str(job, "metadata", "uid")
	ids := object{"batch.kubernetes.io/controller-uid": uid, "batch.kubernetes.io/job-name": name, "controller-uid": uid, "job-name": name}
	meta := ensure(job, "spec", "template", "metadata")
	meta["labels"] = merged(sub(meta, "labels"), ids)
	sub(job, "spec")["selector"] = object{"matchLabels": object{"batch.kubernetes.io/controller-uid": uid}}
	if meta = sub(job, "metadata"); len(sub(meta, "labels")) == 0 {
		meta["labels"] = sub(job, "spec", "template", "metadata", "labels")
	}
}

// cause is one reason an object is invalid.
type cause struct{ reason, message, field string }

func required(field, why string) cause {
	if why != "" {
		why = ": " + why
	}
	return cause{"FieldValueRequired", "Required value" + why, field}
}

func invalid(field string, value any, why string) cause {
	raw, err := json.Marshal(value)
	if err != nil {
		raw = []byte("null") // it came from JSON
	}
	return cause{"FieldValueInvalid", "Invalid value: " + string(raw) + ": " + why, field}
}

func unsupported(field string, value any, ok ...string) cause {
	quoted := make([]string, len(ok))
	for i, s := range ok {
		quoted[i] = strconv.Quote(s)
	}
	return cause{"FieldValueNotSupported", fmt.Sprintf("Unsupported value: %q: supported values: %s", value, strings.Join(quoted, ", ")), field}
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	dns1035      = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)
)

const (
	labelRule = "a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and end with an " +
		"alphanumeric character (e.g. 'my-name',  or '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')"
	subdomainRule = "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an " +
		"alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')"
	serviceRule = "a DNS-1035 label must consist of lower case alphanumeric characters or '-', start with an alphabetic character, and end with an " +
		"alphanumeric character (e.g. 'my-name',  or 'abc-123', regex used for validation is '[a-z]([-a-z0-9]*[a-z0-9])?')"
)

// validate returns what is wrong with o, an object of r.
func (v view) validate(r *resource, o object) []cause {
	var out []cause
	name := str(o, "metadata", "name")
	rule, why, limit := dnsSubdomain, subdomainRule, 253
	switch r.store() {
	case "namespaces":
		rule, why, limit = dnsLabel, labelRule, 63
	case "services":
		rule, why, limit = dns1035, serviceRule, 63
	default:
	}
	switch {
	case name == "":
		out = append(out, required("metadata.name", "name or generateName is required"))
	case r.group == "rbac.authorization.k8s.io":
		if name == "." || name == ".." || strings.ContainsAny(name, "/%") {
			out = append(out, invalid("metadata.name", name, "may not contain '/'"))
		}
	case !rule.MatchString(name):
		out = append(out, invalid("metadata.name", name, why))
	case len(name) > limit:
		out = append(out, invalid("metadata.name", name, fmt.Sprintf("must be no more than %d characters", limit)))
	default:
	}
	workload := func(path string, t any, policies ...string) {
		out = append(out, validatePod(path+".spec", sub(t, "spec"))...)
		if p := str(t, "spec", "restartPolicy"); !slices.Contains(policies, p) {
			out = append(out, unsupported(path+".spec.restartPolicy", p, policies...))
		}
	}
	selected := func() {
		sel, labels := sub(o, "spec", "selector"), sub(o, "spec", "template", "metadata", "labels")
		switch {
		case sel == nil:
			out = append(out, required("spec.selector", ""))
			out = append(out, invalid("spec.template.metadata.labels", labels, "`selector` does not match template `labels`"))
		case !matches(sel, labels):
			if labels == nil {
				labels = object{}
			}
			out = append(out, invalid("spec.template.metadata.labels", labels, "`selector` does not match template `labels`"))
		default:
		}
	}
	switch r.store() {
	case "pods":
		out = append(out, validatePod("spec", sub(o, "spec"))...)
		if p := str(o, "spec", "restartPolicy"); !slices.Contains([]string{"Always", "OnFailure", "Never"}, p) {
			out = append(out, unsupported("spec.restartPolicy", p, "Always", "OnFailure", "Never"))
		}
	case "apps/deployments", "apps/daemonsets", "apps/statefulsets", "apps/replicasets":
		selected()
		workload("spec.template", at(o, "spec", "template"), "Always")
	case "batch/jobs":
		workload("spec.template", at(o, "spec", "template"), "OnFailure", "Never")
	case "batch/cronjobs":
		schedule := str(o, "spec", "schedule")
		if schedule == "" {
			out = append(out, required("spec.schedule", ""))
		} else if _, err := parseCron(schedule); err != nil {
			out = append(out, invalid("spec.schedule", schedule, err.Error()))
		}
		workload("spec.jobTemplate.spec.template", at(o, "spec", "jobTemplate", "spec", "template"), "OnFailure", "Never")
	case "services":
		if kind := str(o, "spec", "type"); !slices.Contains([]string{"ClusterIP", "ExternalName", "LoadBalancer", "NodePort"}, kind) {
			out = append(out, unsupported("spec.type", kind, "ClusterIP", "ExternalName", "LoadBalancer", "NodePort"))
		} else if kind != "ExternalName" && str(o, "spec", "clusterIP") != "None" && len(items(o, "spec", "ports")) == 0 {
			out = append(out, required("spec.ports", ""))
		}
	case "rbac.authorization.k8s.io/clusterrolebindings", "rbac.authorization.k8s.io/rolebindings":
		if str(o, "roleRef", "name") == "" {
			out = append(out, required("roleRef.name", ""))
		}
	default:
	}
	return out
}

func validatePod(path string, spec object) []cause {
	var out []cause
	volumes := map[string]bool{}
	for _, vol := range items(spec, "volumes") {
		volumes[str(vol, "name")] = true
	}
	if len(items(spec, "containers")) == 0 {
		return []cause{required(path+".containers", "")}
	}
	seen := map[string]bool{}
	for _, field := range []string{"initContainers", "containers"} {
		for i, ct := range items(spec, field) {
			at := fmt.Sprintf("%s.%s[%d]", path, field, i)
			name := str(ct, "name")
			switch {
			case name == "":
				out = append(out, required(at+".name", ""))
			case !dnsLabel.MatchString(name):
				out = append(out, invalid(at+".name", name, labelRule))
			case seen[name]:
				out = append(out, cause{"FieldValueDuplicate", fmt.Sprintf("Duplicate value: %q", name), at + ".name"})
			default:
			}
			seen[name] = true
			image := str(ct, "image")
			if image == "" {
				out = append(out, required(at+".image", ""))
			} else if strings.TrimSpace(image) != image {
				out = append(out, invalid(at+".image", image, "must not have leading or trailing whitespace"))
			}
			for j, m := range items(ct, "volumeMounts") {
				if n := str(m, "name"); !volumes[n] {
					out = append(out, cause{"FieldValueNotFound", fmt.Sprintf("Not found: %q", n), fmt.Sprintf("%s.volumeMounts[%d].name", at, j)})
				}
			}
		}
	}
	return out
}

// manage records in o which fields manager set by op, the entry kubectl
// uses to tell who owns what.
func (v view) manage(o object, gv string, t *typ, manager, op, subresource string) {
	meta := ensure(o, "metadata")
	bare := maps.Clone(o)
	bare["metadata"] = maps.Clone(meta)
	for _, k := range []string{
		"name", "namespace", "uid", "resourceVersion", "generation", "creationTimestamp", "deletionTimestamp",
		"deletionGracePeriodSeconds", "managedFields", "selfLink",
	} {
		delete(sub(bare, "metadata"), k)
	}
	if t == nil || t.byName["status"] != nil && subresource == "" {
		delete(bare, "status")
	}
	delete(bare, "kind")
	delete(bare, "apiVersion")
	fields := v.a.rel.schema.owned(bare, t, op == "Apply", false)
	for k, f := range fields {
		if m, ok := f.(object); ok && len(m) == 0 && len(sub(bare, strings.TrimPrefix(k, "f:"))) == 0 &&
			at(bare, strings.TrimPrefix(k, "f:")) == nil {
			delete(fields, k)
		}
	}
	entries := slices.DeleteFunc(slices.Clone(items(meta, "managedFields")), func(e any) bool {
		return str(e, "manager") == manager && str(e, "operation") == op && str(e, "subresource") == subresource
	})
	if len(fields) > 0 {
		e := object{
			"manager": manager, "operation": op, "apiVersion": gv, "time": stamp(v.now), "fieldsType": "FieldsV1", "fieldsV1": fields,
		}
		if subresource != "" {
			e["subresource"] = subresource
		}
		entries = append(entries, e)
	}
	if len(entries) > 0 {
		meta["managedFields"] = entries
	} else {
		delete(meta, "managedFields")
	}
}

// owned returns the field set of o. Unless applied, objects that the type
// would leave out when empty are themselves owned, which "." says; fresh
// means o is within one.
func (s *schema) owned(o object, t *typ, applied, fresh bool) object {
	out := object{}
	for k, val := range o {
		var f *field
		if t != nil {
			if f = t.byName[k]; f == nil {
				continue
			}
		} else {
			f = &field{name: k, kind: "any"}
		}
		if f.zero && (val == nil || fmt.Sprint(val) == "map[]") && s.types[f.kind] != nil && !fresh {
			if k == "metadata" || k == "status" {
				continue
			}
			out["f:"+k] = object{}
			continue
		}
		if t != nil && f.kind == "any" { // opaque to the API server
			out["f:"+k] = object{}
			continue
		}
		out["f:"+k] = s.ownedValue(val, f, applied, fresh || !f.zero)
	}
	return out
}

func (s *schema) ownedValue(val any, f *field, applied, fresh bool) object {
	dot := func(m object) object {
		if fresh && !applied && len(m) > 0 {
			m["."] = object{}
		}
		return m
	}
	inner := s.types[f.kind]
	if f.atomic || inner != nil && inner.atomic && !f.list && !f.dict {
		return object{}
	}
	switch val := val.(type) {
	case object:
		if inner != nil && !f.dict {
			return dot(s.owned(val, inner, applied, fresh))
		}
		m := object{}
		for k, x := range val {
			if inner != nil {
				if o, ok := x.(object); ok {
					m["f:"+k] = dot(s.owned(o, inner, applied, true))
					continue
				}
			}
			if o, ok := x.(object); ok && f.kind == "any" {
				m["f:"+k] = dot(s.owned(o, nil, applied, true))
				continue
			}
			m["f:"+k] = object{}
		}
		return dot(m)
	case []any:
		m := object{}
		for _, item := range val {
			switch {
			case f.set:
				raw, err := json.Marshal(item)
				if err == nil {
					m["v:"+string(raw)] = object{}
				}
			case f.keys != nil && inner != nil:
				id := object{}
				for _, k := range f.keys {
					if x := at(item, k); x != nil {
						id[k] = x
					}
				}
				raw, err := json.Marshal(id)
				if err != nil {
					continue
				}
				e := object{}
				if !inner.atomic {
					e = s.owned(sub(item), inner, applied, true)
					e["."] = object{}
				}
				m["k:"+string(raw)] = e
			default:
				return object{}
			}
		}
		return dot(m)
	default:
		return object{}
	}
}

// mergePatch applies an RFC 7386 merge patch to a copy of o.
func mergePatch(o, patch any) any {
	p, ok := patch.(object)
	if !ok {
		return cloneAny(patch)
	}
	out := object{}
	if m, ok := o.(object); ok {
		out = maps.Clone(m)
	}
	for k, x := range p {
		if x == nil {
			delete(out, k)
		} else {
			out[k] = mergePatch(out[k], x)
		}
	}
	return out
}

// strategicPatch applies a strategic merge patch, in which lists whose type
// has a merge key are merged item by item.
func (s *schema) strategicPatch(o, patch object, t *typ) object {
	switch str(patch, "$patch") {
	case "replace":
		out := clone(patch)
		delete(out, "$patch")
		return out
	case "delete":
		return object{}
	default:
	}
	out := maps.Clone(o)
	if out == nil {
		out = object{}
	}
	for k, x := range patch {
		if strings.HasPrefix(k, "$setElementOrder/") || k == "$patch" || k == "$retainKeys" {
			continue
		}
		if name, ok := strings.CutPrefix(k, "$deleteFromPrimitiveList/"); ok {
			out[name] = slices.DeleteFunc(slices.Clone(items(out, name)), func(have any) bool { return slices.Contains(items(patch, k), have) })
			continue
		}
		if x == nil {
			delete(out, k)
			continue
		}
		var f *field
		if t != nil {
			f = t.byName[k]
		}
		list, isList := x.([]any)
		m, isMap := x.(object)
		switch {
		case isMap && f != nil && !f.dict:
			out[k] = s.strategicPatch(sub(out, k), m, s.types[f.kind])
		case isMap:
			out[k] = mergePatch(out[k], m)
		case isList && f != nil && f.patch && f.merge != "":
			out[k] = s.mergeList(items(out, k), list, f)
		case isList && f != nil && f.patch:
			have := slices.Clone(items(out, k))
			for _, item := range list {
				if !slices.Contains(have, item) {
					have = append(have, item)
				}
			}
			out[k] = have
		default:
			out[k] = x
		}
	}
	if keep := items(patch, "$retainKeys"); keep != nil {
		maps.DeleteFunc(out, func(k string, _ any) bool { return !slices.Contains(keep, any(k)) })
	}
	return out
}

func (s *schema) mergeList(have, patch []any, f *field) []any {
	out := slices.Clone(have)
	if slices.ContainsFunc(patch, func(p any) bool { return str(p, "$patch") == "replace" }) {
		out = nil
	}
	var fresh []any
	for _, p := range patch {
		id := at(p, f.merge)
		i := slices.IndexFunc(out, func(x any) bool { return id != nil && at(x, f.merge) == id })
		switch {
		case str(p, "$patch") == "replace" && id == nil:
		case str(p, "$patch") == "delete":
			if i >= 0 {
				out = slices.Delete(out, i, i+1)
			}
		case i >= 0:
			out[i] = s.strategicPatch(sub(out[i]), sub(p), s.types[f.kind])
		default:
			fresh = append(fresh, s.strategicPatch(nil, sub(p), s.types[f.kind]))
		}
	}
	return append(fresh, out...) // added items come first, as in Kubernetes
}

// jsonPatch applies an RFC 6902 patch to a copy of o.
func jsonPatch(o any, ops []any) (any, error) {
	doc := cloneAny(o)
	for _, op := range ops {
		kind, p := str(op, "op"), str(op, "path")
		var err error
		switch kind {
		case "add", "replace":
			doc, err = patchAt(doc, p, kind, at(op, "value"))
		case "remove":
			doc, err = patchAt(doc, p, kind, nil)
		case "copy", "move":
			var x any
			if x, err = pointer(doc, str(op, "from")); err != nil {
				break
			}
			if kind == "move" {
				if doc, err = patchAt(doc, str(op, "from"), "remove", nil); err != nil {
					break
				}
			}
			doc, err = patchAt(doc, p, "add", cloneAny(x))
		case "test":
			x, perr := pointer(doc, p)
			if perr != nil || fmt.Sprint(x) != fmt.Sprint(at(op, "value")) {
				err = fmt.Errorf("testing value %s failed: test failed", p)
			}
		default:
			err = fmt.Errorf("unexpected kind: %s", kind)
		}
		if err != nil {
			return nil, err
		}
	}
	return doc, nil
}

var unescapePointer = strings.NewReplacer("~1", "/", "~0", "~")

func pointer(doc any, p string) (any, error) {
	for _, part := range strings.Split(p, "/")[1:] {
		part = unescapePointer.Replace(part)
		switch d := doc.(type) {
		case object:
			x, ok := d[part]
			if !ok {
				return nil, missingPath(p)
			}
			doc = x
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(d) {
				return nil, missingPath(p)
			}
			doc = d[i]
		default:
			return nil, missingPath(p)
		}
	}
	return doc, nil
}

func missingPath(p string) error {
	return fmt.Errorf("add operation does not apply: doc is missing path: %q: missing value", p)
}

// patchAt returns doc with the value at p changed.
func patchAt(doc any, p, op string, val any) (any, error) {
	if p == "" {
		return val, nil
	}
	rest, ok := strings.CutPrefix(p, "/")
	if !ok {
		return nil, missingPath(p)
	}
	head, tail, deeper := strings.Cut(rest, "/")
	head = unescapePointer.Replace(head)
	switch d := doc.(type) {
	case object:
		old, have := d[head]
		if deeper {
			if !have {
				return nil, missingPath(p)
			}
			next, err := patchAt(old, "/"+tail, op, val)
			d[head] = next
			return d, err
		}
		if op != "add" && !have {
			return nil, fmt.Errorf("%s operation does not apply: doc is missing key: %s: missing value", op, p)
		}
		if op == "remove" {
			delete(d, head)
		} else {
			d[head] = val
		}
		return d, nil
	case []any:
		i, err := strconv.Atoi(head)
		if head == "-" {
			i, err = len(d), nil
		}
		if err != nil || i < 0 || i > len(d) || i == len(d) && (deeper || op != "add") {
			return nil, fmt.Errorf("%s operation does not apply: doc is missing path: %q: missing value", op, p)
		}
		switch {
		case deeper:
			next, err := patchAt(d[i], "/"+tail, op, val)
			d[i] = next
			return d, err
		case op == "add":
			return slices.Insert(d, i, val), nil
		case op == "remove":
			return slices.Delete(d, i, i+1), nil
		default:
			d[i] = val
			return d, nil
		}
	default:
		return nil, missingPath(p)
	}
}

// data returns the decoded contents of a ConfigMap or Secret.
func (v view) data(k key) map[string]string {
	out := map[string]string{}
	o := v.get(k)
	for name, s := range sub(o, "data") {
		text, _ := s.(string) //nolint:errcheck // the schema has strings
		if k.store == "secrets" {
			raw, err := base64.StdEncoding.DecodeString(text)
			if err != nil {
				continue
			}
			text = string(raw)
		}
		out[name] = text
	}
	for name, s := range sub(o, "binaryData") {
		text, _ := s.(string) //nolint:errcheck // as above
		if raw, err := base64.StdEncoding.DecodeString(text); err == nil {
			out[name] = string(raw)
		}
	}
	return out
}

// token issues a token for a service account, bound to pod if there is one.
func (v view) token(ns, name string, pod object, seconds int64, audience []string) (string, error) {
	sa := v.get(key{"serviceaccounts", ns, name})
	if sa == nil {
		return "", fmt.Errorf("serviceaccounts %q not found", name)
	}
	if audience == nil {
		audience = v.a.audiences()
	}
	c := &claims{
		Audience: audience, IssuedAt: v.now.Unix(), NotBefore: v.now.Unix(), Expiry: v.now.Add(time.Duration(seconds) * time.Second).Unix(),
		Issuer: v.a.issuer(), ID: v.newUID(), Subject: "system:serviceaccount:" + ns + ":" + name,
	}
	c.Kubernetes.Namespace = ns
	c.Kubernetes.Account = boundRef{name, str(sa, "metadata", "uid")}
	if pod != nil {
		// The kubelet's tokens last a year, so as not to break old clients.
		c.Expiry, c.Kubernetes.WarnAfter = v.now.AddDate(1, 0, 0).Unix(), v.now.Unix()+seconds
		c.Kubernetes.Pod = &boundRef{str(pod, "metadata", "name"), str(pod, "metadata", "uid")}
		node := v.get(key{"nodes", "", v.a.Hostname})
		c.Kubernetes.Node = &boundRef{v.a.Hostname, cmp.Or(str(node, "metadata", "uid"), v.a.uid("node"))}
	}
	return v.a.keys.token(c)
}
