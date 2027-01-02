package kubeapi

import (
	"cmp"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// settle does what the cluster's controllers and kubelet have done since a
// client last looked. Each pass may give the next more to do.
func (v view) settle() {
	for range 6 {
		before := v.cl.rv
		v.syncPods()
		v.syncDeployments()
		v.syncReplicaSets()
		v.syncDaemonSets()
		v.syncStatefulSets()
		v.syncCronJobs()
		v.syncJobs()
		v.syncServices()
		v.syncNamespaces()
		v.collect()
		if v.cl.rv == before {
			return
		}
	}
}

func (v view) syncPods() {
	for _, pod := range v.list("pods", "") {
		k := key{"pods", str(pod, "metadata", "namespace"), str(pod, "metadata", "name")}
		r := v.cl.runs[str(pod, "metadata", "uid")]
		if r != nil {
			v.advance(k, pod, r)
		} else if v.gone(pod) {
			v.remove(k)
		}
	}
}

// when returns a time of o's metadata, or zero.
func when(o object, field string) time.Time {
	t, err := time.Parse(time.RFC3339, str(o, "metadata", field))
	if err != nil {
		return time.Time{}
	}
	return t
}

// kill marks pod for deletion after its grace period, which a shell or
// sleep running as PID 1 uses up, as it ignores SIGTERM.
func (v view) kill(k key, pod object, grace int64) object {
	if grace == 0 {
		v.remove(k)
		return pod
	}
	if str(pod, "metadata", "deletionTimestamp") != "" {
		return pod
	}
	next := maps.Clone(pod)
	meta := maps.Clone(sub(pod, "metadata"))
	next["metadata"] = meta
	meta["deletionTimestamp"] = stamp(v.now.Add(time.Duration(grace) * time.Second))
	meta["deletionGracePeriodSeconds"] = number(grace)
	meta["generation"] = number(integer(meta, 1, "generation") + 1)
	v.cl.ends[str(meta, "uid")] = v.now.Add(stopping(pod, time.Duration(grace)*time.Second))
	v.put(k, next)
	for _, ct := range items(pod, "spec", "containers") {
		v.event("v1", "Pod", next, "spec.containers{"+str(ct, "name")+"}", "Normal", "Killing",
			"Stopping container "+str(ct, "name"), "kubelet", v.now)
	}
	return next
}

// heedless are programs that, run as PID 1, do not end at SIGTERM.
var heedless = append([]string{"sleep", "tail", "cat", "nsenter", "chroot", "unshare", "timeout", "nohup", "env"}, shells...)

// stopping is how long pod's programs take to end when told to: those of a
// service a moment, and a shell or sleep the grace period they are given.
func stopping(pod object, grace time.Duration) time.Duration {
	for _, ct := range items(pod, "spec", "containers") {
		argv := command(ct)
		if !lasting(str(ct, "image")) || len(argv) > 0 && slices.Contains(heedless, path.Base(argv[0])) {
			return grace
		}
	}
	return min(time.Second, grace)
}

// gone reports whether pod was deleted and has ended.
func (v view) gone(pod object) bool {
	at, ok := v.cl.ends[str(pod, "metadata", "uid")]
	if !ok {
		at = when(pod, "deletionTimestamp")
	}
	return !at.IsZero() && !v.now.Before(at)
}

// live returns the pods that count towards their controller's number.
func live(pods []object) []object {
	return slices.DeleteFunc(slices.Clone(pods), func(p object) bool {
		phase := str(p, "status", "phase")
		return str(p, "metadata", "deletionTimestamp") != "" || phase == "Failed" || phase == "Succeeded"
	})
}

func isReady(pod object) bool { return !readySince(pod).IsZero() }

// readySince returns when pod became ready, or zero if it is not.
func readySince(pod object) time.Time {
	for _, c := range items(pod, "status", "conditions") {
		if str(c, "type") == "Ready" && str(c, "status") == "True" {
			if t, err := time.Parse(time.RFC3339, str(c, "lastTransitionTime")); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

// templateHash names a pod template as controllers do: a 32-bit sum spelled
// with the letters of generated names.
func templateHash(tmpl any) string {
	raw, err := json.Marshal(tmpl)
	if err != nil {
		return "" // it came from JSON
	}
	h := fnv.New32a()
	h.Write(raw) //nolint:errcheck // never fails
	sum := []byte(strconv.FormatUint(uint64(h.Sum32()), 10))
	for i, c := range sum {
		sum[i] = nameChars[int(c)%len(nameChars)]
	}
	return string(sum)
}

// newMeta returns the metadata of an object a controller makes.
func (v view) newMeta(ns, name string, labels object, refs []any) object {
	m := object{"name": name, "namespace": ns, "uid": v.newUID(), "creationTimestamp": stamp(v.now)}
	if len(labels) > 0 {
		m["labels"] = labels
	}
	if refs != nil {
		m["ownerReferences"] = refs
	}
	return m
}

func merged(ms ...object) object {
	out := object{}
	for _, m := range ms {
		maps.Copy(out, m)
	}
	return out
}

// spawn creates a pod of the controller by from its template. An empty name
// is generated from the controller's.
func (v view) spawn(by object, name string, tmpl, labels object, refs []any, origin string) object {
	ns, prefix := str(by, "metadata", "namespace"), str(by, "metadata", "name")+"-"
	generated := name == ""
	if generated {
		name = prefix + v.podSuffix(ns, prefix)
	}
	meta := v.newMeta(ns, name, merged(sub(tmpl, "metadata", "labels"), labels), refs)
	meta["generateName"] = prefix
	if notes := sub(tmpl, "metadata", "annotations"); len(notes) > 0 {
		meta["annotations"] = notes
	}
	pod := object{"metadata": meta, "spec": clone(sub(tmpl, "spec"))}
	setDefault(sub(pod, "spec"), "enableServiceLinks", true)
	if !generated { // a StatefulSet's, which has a name of its own
		spec := sub(pod, "spec")
		spec["hostname"] = name
		if service := str(by, "spec", "serviceName"); service != "" {
			spec["subdomain"] = service
		}
	}
	v.manage(pod, "v1", v.a.rel.lookup("v1", "pods").typ, v.a.manager(managerName), "Update", "")
	v.startPod(pod, origin)
	return v.get(key{"pods", ns, name})
}

// startPod admits and stores pod, schedules it and starts its containers.
func (v view) startPod(pod object, origin string) {
	v.admit(pod)
	meta, spec := sub(pod, "metadata"), sub(pod, "spec")
	meta["generation"] = number(1)
	pod["status"] = object{"phase": "Pending", "qosClass": qos(spec)}
	k := key{"pods", str(meta, "namespace"), str(meta, "name")}
	v.put(k, pod) // as its creator sees it, before the scheduler does
	pod = clone(pod)
	spec = sub(pod, "spec")
	why := ""
	node := v.get(key{"nodes", "", v.a.Hostname})
	running := 0
	for _, p := range v.list("pods", "") {
		if len(live([]object{p})) > 0 {
			running++
		}
	}
	switch {
	case node == nil:
		why = "no nodes available to schedule pods"
	case str(spec, "nodeName") != "": // bypasses the scheduler
	case !matches(object{"matchLabels": spec["nodeSelector"]}, sub(node, "metadata", "labels")):
		why = "0/1 nodes are available: 1 node(s) didn't match Pod's node affinity/selector. no new claims to deallocate, " +
			"preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling."
	case truth(node, "spec", "unschedulable"):
		why = "0/1 nodes are available: 1 node(s) were unschedulable. no new claims to deallocate, " +
			"preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling."
	case running >= v.a.maxPods():
		why = "0/1 nodes are available: 1 Too many pods. no new claims to deallocate, " +
			"preemption: 0/1 nodes are available: 1 No preemption victims found for incoming pod."
	default:
	}
	if why != "" {
		sub(pod, "status")["conditions"] = []any{object{
			"type": "PodScheduled", "observedGeneration": number(1), "status": "False", "lastTransitionTime": stamp(v.now),
			"reason": "Unschedulable", "message": why,
		}}
		v.put(k, pod)
		v.event("v1", "Pod", pod, "", "Warning", "FailedScheduling", why, "default-scheduler", v.now)
		return
	}
	if name := str(spec, "nodeName"); name != "" && name != v.a.Hostname {
		v.put(k, pod) // pending for a node that does not exist
		return
	}
	spec["nodeName"] = v.a.Hostname
	v.put(k, pod)
	v.run(pod, origin)
}

// room reports whether the client may have another object.
func (v view) room() bool { return len(v.cl.objects) < maxObjects }

// scale creates or deletes pods until want of them live, and returns them.
func (v view) scale(pods []object, want int, create func() object) []object {
	pods = live(pods)
	for len(pods) < want && v.room() {
		pods = append(pods, create())
	}
	for len(pods) > want {
		p := pods[len(pods)-1]
		v.kill(keyOf(v.a.rel.lookup("v1", "pods"), p), p, integer(p, 30, "spec", "terminationGracePeriodSeconds"))
		pods = pods[:len(pods)-1]
	}
	return pods
}

func countReady(pods []object) (ready int64, last time.Time) {
	for _, p := range pods {
		if t := readySince(p); !t.IsZero() {
			ready++
			last = later(last, t)
		}
	}
	return ready, last
}

// counts returns an object of those of the numbers that are not zero.
func counts(fields map[string]int64) object {
	o := object{}
	for name, n := range fields {
		if n != 0 {
			o[name] = number(n)
		}
	}
	return o
}

func (v view) syncDeployments() {
	sets := v.a.rel.lookup("apps/v1", "replicasets")
	for _, d := range v.list("apps/deployments", "") {
		k := key{"apps/deployments", str(d, "metadata", "namespace"), str(d, "metadata", "name")}
		tmpl := sub(d, "spec", "template")
		want := integer(d, 1, "spec", "replicas")
		uid := str(d, "metadata", "uid")
		owned := ownedBy(v.list(sets.store(), k.ns), uid)
		var current object
		revision := int64(0)
		for _, rs := range owned {
			n, _ := strconv.ParseInt(str(rs, "metadata", "annotations", "deployment.kubernetes.io/revision"), 10, 64) //nolint:errcheck // absent is 0
			revision = max(revision, n)
			have := clone(sub(rs, "spec", "template"))
			delete(sub(have, "metadata", "labels"), "pod-template-hash")
			if reflect.DeepEqual(have, tmpl) {
				current = rs
			}
		}
		if current == nil {
			if !v.room() {
				continue
			}
			hash := v.hashFor(d, tmpl, revision == 0)
			labels := merged(sub(tmpl, "metadata", "labels"), object{"pod-template-hash": hash})
			inner := clone(tmpl)
			ensure(inner, "metadata")["labels"] = labels
			surge := max(1, (want+3)/4)
			rs := object{
				"metadata": v.newMeta(k.ns, k.name+"-"+hash, labels, ownerRefs("apps/v1", "Deployment", d)),
				"spec": object{
					"replicas": number(want), "template": inner,
					"selector": object{"matchLabels": merged(sub(d, "spec", "selector", "matchLabels"), object{"pod-template-hash": hash})},
				},
			}
			if exprs := at(d, "spec", "selector", "matchExpressions"); exprs != nil {
				sub(rs, "spec", "selector")["matchExpressions"] = exprs
			}
			sub(rs, "metadata")["generation"] = number(1)
			sub(rs, "metadata")["annotations"] = object{
				"deployment.kubernetes.io/desired-replicas": strconv.FormatInt(want, 10),
				"deployment.kubernetes.io/max-replicas":     strconv.FormatInt(want+surge, 10),
				"deployment.kubernetes.io/revision":         strconv.FormatInt(revision+1, 10),
			}
			v.manage(rs, "apps/v1", sets.typ, v.a.manager(managerName), "Update", "")
			rs["status"] = object{}
			v.put(keyOf(sets, rs), rs)
			v.event("apps/v1", "Deployment", d, "", "Normal", "ScalingReplicaSet",
				fmt.Sprintf("Scaled up replica set %s from 0 to %d", str(rs, "metadata", "name"), want), "deployment-controller", v.now)
			next := maps.Clone(d)
			next["metadata"] = maps.Clone(sub(d, "metadata"))
			sub(next, "metadata")["annotations"] = merged(sub(d, "metadata", "annotations"),
				object{"deployment.kubernetes.io/revision": strconv.FormatInt(revision+1, 10)})
			v.put(k, next)
			d, current = next, rs
			owned = append(owned, rs)
		}
		total := int64(0)
		for _, rs := range owned {
			size := int64(0)
			if str(rs, "metadata", "uid") == str(current, "metadata", "uid") {
				size = want
			}
			if old := integer(rs, 1, "spec", "replicas"); old != size {
				next := maps.Clone(rs)
				next["metadata"], next["spec"] = maps.Clone(sub(rs, "metadata")), merged(sub(rs, "spec"), object{"replicas": number(size)})
				sub(next, "metadata")["generation"] = number(integer(rs, 1, "metadata", "generation") + 1)
				v.put(keyOf(sets, rs), next)
				verb := "up"
				if size < old {
					verb = "down"
				}
				v.event("apps/v1", "Deployment", d, "", "Normal", "ScalingReplicaSet",
					fmt.Sprintf("Scaled %s replica set %s from %d to %d", verb, str(rs, "metadata", "name"), old, size), "deployment-controller",
					v.now)
			}
			total += integer(rs, 0, "status", "replicas")
		}
		ready := integer(current, 0, "status", "readyReplicas")
		_, since := countReady(ownedBy(v.list("pods", k.ns), str(current, "metadata", "uid")))
		made := when(d, "creationTimestamp")
		cond := func(kind, status, reason, msg string, updated, changed time.Time) object {
			return object{
				"type": kind, "status": status, "lastUpdateTime": stamp(updated), "lastTransitionTime": stamp(changed), "reason": reason,
				"message": msg,
			}
		}
		st := counts(map[string]int64{
			"observedGeneration": integer(d, 1, "metadata", "generation"), "replicas": total,
			"updatedReplicas": integer(current, 0, "status", "replicas"),
			"readyReplicas":   ready, "availableReplicas": ready, "unavailableReplicas": max(0, want-ready),
		})
		name := str(current, "metadata", "name")
		enough := want - want/4 // maxUnavailable is a quarter, rounded down
		switch {
		case !v.own(k) && reflect.DeepEqual(merged(st, object{"conditions": at(d, "status", "conditions")}), sub(d, "status")):
			continue // k3s's own, as it was
		case ready >= enough && ready == want:
			st["conditions"] = []any{
				cond("Available", "True", "MinimumReplicasAvailable", "Deployment has minimum availability.", later(made, since), later(made, since)),
				cond("Progressing", "True", "NewReplicaSetAvailable", fmt.Sprintf("ReplicaSet %q has successfully progressed.", name),
					later(made, since), made),
			}
		case ready >= enough:
			st["conditions"] = []any{
				cond("Available", "True", "MinimumReplicasAvailable", "Deployment has minimum availability.", later(made, since), later(made, since)),
				cond("Progressing", "True", "ReplicaSetUpdated", fmt.Sprintf("ReplicaSet %q is progressing.", name), made, made),
			}
		default:
			st["conditions"] = []any{
				cond("Available", "False", "MinimumReplicasUnavailable", "Deployment does not have minimum availability.", made, made),
				cond("Progressing", "True", "ReplicaSetUpdated", fmt.Sprintf("ReplicaSet %q is progressing.", name), made, made),
			}
		}
		v.setStatus(k, d, st)
	}
}

// own reports whether the client made or changed the object at k.
func (v view) own(k key) bool { return v.cl.objects[k] != nil }

func (v view) syncReplicaSets() {
	for _, r := range []*resource{v.a.rel.lookup("apps/v1", "replicasets"), v.a.rel.lookup("v1", "replicationcontrollers")} {
		for _, rs := range v.list(r.store(), "") {
			k := keyOf(r, rs)
			uid := str(rs, "metadata", "uid")
			pods := ownedBy(v.list("pods", k.ns), uid)
			pods = v.scale(pods, int(integer(rs, 1, "spec", "replicas")), func() object {
				p := v.spawn(rs, "", sub(rs, "spec", "template"), nil, ownerRefs(r.apiVersion(), r.kind, rs), uid)
				v.event(r.apiVersion(), r.kind, rs, "", "Normal", "SuccessfulCreate", "Created pod: "+str(p, "metadata", "name"),
					map[string]string{"ReplicaSet": "replicaset-controller", "ReplicationController": "replication-controller"}[r.kind], v.now)
				return p
			})
			ready, _ := countReady(pods)
			n := int64(len(pods))
			st := counts(map[string]int64{
				"fullyLabeledReplicas": n, "readyReplicas": ready, "availableReplicas": ready,
				"observedGeneration": integer(rs, 1, "metadata", "generation"),
			})
			st["replicas"] = number(n)
			v.setStatus(k, rs, st)
		}
	}
}

// revision returns the name of the ControllerRevision of o's template,
// creating it if needed.
func (v view) revision(r *resource, o object) (name, hash string) {
	tmpl := sub(o, "spec", "template")
	hash = templateHash(tmpl)
	meta := sub(o, "metadata")
	name = str(meta, "name") + "-" + hash
	k := key{"apps/controllerrevisions", str(meta, "namespace"), name}
	if v.get(k) != nil || !v.room() {
		return name, hash
	}
	revisions := ownedBy(v.list(k.store, k.ns), str(meta, "uid"))
	rev := object{
		"metadata": v.newMeta(k.ns, name, merged(sub(tmpl, "metadata", "labels"), object{"controller-revision-hash": hash}),
			ownerRefs(r.apiVersion(), r.kind, o)),
		"data":     object{"spec": object{"template": merged(tmpl, object{"$patch": "replace"})}},
		"revision": number(int64(len(revisions) + 1)),
	}
	if notes := sub(meta, "annotations"); len(notes) > 0 {
		sub(rev, "metadata")["annotations"] = notes
	}
	v.manage(rev, "apps/v1", v.a.rel.lookup("apps/v1", "controllerrevisions").typ, v.a.manager(managerName), "Update", "")
	v.put(k, rev)
	return name, hash
}

func (v view) syncDaemonSets() {
	r := v.a.rel.lookup("apps/v1", "daemonsets")
	for _, ds := range v.list(r.store(), "") {
		k := keyOf(r, ds)
		_, hash := v.revision(r, ds)
		tmpl := sub(ds, "spec", "template")
		uid := str(ds, "metadata", "uid")
		pods := live(ownedBy(v.list("pods", k.ns), uid))
		want := 1
		if !matches(object{"matchLabels": at(tmpl, "spec", "nodeSelector")}, sub(v.get(key{"nodes", "", v.a.Hostname}), "metadata", "labels")) {
			want = 0
		}
		for _, p := range pods {
			if str(p, "metadata", "labels", "controller-revision-hash") != hash {
				v.kill(keyOf(v.a.rel.lookup("v1", "pods"), p), p, integer(p, 30, "spec", "terminationGracePeriodSeconds"))
			}
		}
		pods = v.scale(pods, want, func() object {
			t := clone(tmpl)
			spec := ensure(t, "spec")
			spec["affinity"] = object{"nodeAffinity": object{"requiredDuringSchedulingIgnoredDuringExecution": object{"nodeSelectorTerms": []any{
				object{"matchFields": []any{object{"key": "metadata.name", "operator": "In", "values": []any{v.a.Hostname}}}},
			}}}}
			tolerate := items(spec, "tolerations")
			add := func(name, effect string) {
				tolerate = append(tolerate, object{"key": "node.kubernetes.io/" + name, "operator": "Exists", "effect": effect})
			}
			add("not-ready", "NoExecute")
			add("unreachable", "NoExecute")
			for _, name := range []string{"disk-pressure", "memory-pressure", "pid-pressure", "unschedulable"} {
				add(name, "NoSchedule")
			}
			if truth(spec, "hostNetwork") {
				add("network-unavailable", "NoSchedule")
			}
			spec["tolerations"] = tolerate
			p := v.spawn(ds, "", t, object{
				"controller-revision-hash": hash, "pod-template-generation": str(ds, "metadata", "annotations",
					"deprecated.daemonset.template.generation"),
			}, ownerRefs("apps/v1", "DaemonSet", ds), uid+hash)
			v.event("apps/v1", "DaemonSet", ds, "", "Normal", "SuccessfulCreate", "Created pod: "+str(p, "metadata", "name"), "daemonset-controller",
				v.now)
			return p
		})
		ready, _ := countReady(pods)
		st := counts(map[string]int64{
			"observedGeneration": integer(ds, 1, "metadata", "generation"), "updatedNumberScheduled": int64(len(pods)),
			"numberAvailable": ready, "numberUnavailable": int64(want) - ready,
		})
		st["currentNumberScheduled"], st["desiredNumberScheduled"] = number(int64(len(pods))), number(int64(want))
		st["numberMisscheduled"], st["numberReady"] = number(0), number(ready)
		v.setStatus(k, ds, st)
	}
}

func (v view) syncStatefulSets() {
	r := v.a.rel.lookup("apps/v1", "statefulsets")
	for _, sts := range v.list(r.store(), "") {
		k := keyOf(r, sts)
		name, _ := v.revision(r, sts)
		uid := str(sts, "metadata", "uid")
		want := int(integer(sts, 1, "spec", "replicas"))
		all := ownedBy(v.list("pods", k.ns), uid)
		pods := live(all)
		parallel := str(sts, "spec", "podManagementPolicy") == "Parallel"
		for i := 0; i < want && v.room(); i++ {
			pod := key{"pods", k.ns, k.name + "-" + strconv.Itoa(i)}
			if p := v.get(pod); p != nil {
				if !parallel && !isReady(p) {
					break
				}
				continue
			}
			pods = append(pods, v.spawn(sts, pod.name, sub(sts, "spec", "template"), object{
				"apps.kubernetes.io/pod-index": strconv.Itoa(i), "controller-revision-hash": name, "statefulset.kubernetes.io/pod-name": pod.name,
			}, ownerRefs("apps/v1", "StatefulSet", sts), uid+name))
			v.event("apps/v1", "StatefulSet", sts, "", "Normal", "SuccessfulCreate",
				fmt.Sprintf("create Pod %s in StatefulSet %s successful", pod.name, k.name), "statefulset-controller", v.now)
			if !parallel {
				break
			}
		}
		pods = v.scale(pods, min(want, len(pods)), nil)
		ready, _ := countReady(pods)
		n := int64(len(pods))
		st := counts(map[string]int64{
			"observedGeneration": integer(sts, 1, "metadata", "generation"), "readyReplicas": ready, "currentReplicas": n, "updatedReplicas": n,
		})
		st["replicas"], st["availableReplicas"], st["collisionCount"] = number(n), number(ready), number(0)
		st["currentRevision"], st["updateRevision"] = name, name
		v.setStatus(k, sts, st)
	}
}

func (v view) syncJobs() {
	r := v.a.rel.lookup("batch/v1", "jobs")
	for _, job := range v.list(r.store(), "") {
		k := keyOf(r, job)
		uid := str(job, "metadata", "uid")
		if done := str(job, "status", "completionTime"); done != "" || at(job, "status", "conditions") != nil {
			ttl := integer(job, -1, "spec", "ttlSecondsAfterFinished")
			end, err := time.Parse(time.RFC3339, done)
			if ttl >= 0 && err == nil && v.now.Sub(end) >= time.Duration(ttl)*time.Second {
				v.remove(k)
			}
			continue
		}
		pods := ownedBy(v.list("pods", k.ns), uid)
		var active, succeeded, failed int64
		last := when(job, "creationTimestamp")
		for _, p := range pods {
			for _, c := range items(p, "status", "containerStatuses") {
				if t, err := time.Parse(time.RFC3339, str(c, "state", "terminated", "finishedAt")); err == nil {
					last = later(last, t)
				}
			}
			switch phase := str(p, "status", "phase"); phase {
			case "Succeeded":
				succeeded++
			case "Failed":
				failed++
			default:
				active++
			}
		}
		parallel := integer(job, 1, "spec", "parallelism")
		need := integer(job, parallel, "spec", "completions")
		limit := integer(job, 6, "spec", "backoffLimit")
		origin := uid
		if ref := owner(job); str(ref, "kind") == "CronJob" {
			origin = str(ref, "uid") // whose command ran when it was created
		}
		if !truth(job, "spec", "suspend") && failed <= limit {
			for active < min(parallel, need-succeeded) && v.room() {
				p := v.spawn(job, "", sub(job, "spec", "template"), nil, ownerRefs("batch/v1", "Job", job), origin)
				v.event("batch/v1", "Job", job, "", "Normal", "SuccessfulCreate", "Created pod: "+str(p, "metadata", "name"), "job-controller", v.now)
				active++
			}
		}
		ready, _ := countReady(live(pods))
		st := counts(map[string]int64{"active": active, "succeeded": succeeded, "failed": failed})
		st["startTime"], st["terminating"], st["ready"] = str(job, "metadata", "creationTimestamp"), number(0), number(ready)
		st["uncountedTerminatedPods"] = object{}
		end := later(last, when(job, "creationTimestamp")).Add(time.Second)
		cond := func(kind, reason, msg string) object {
			return object{
				"type": kind, "status": "True", "lastProbeTime": stamp(end), "lastTransitionTime": stamp(end), "reason": reason, "message": msg,
			}
		}
		switch {
		case succeeded >= need:
			msg := "Reached expected number of succeeded pods"
			st["conditions"] = []any{cond("SuccessCriteriaMet", "CompletionsReached", msg), cond("Complete", "CompletionsReached", msg)}
			st["completionTime"] = stamp(end)
			v.event("batch/v1", "Job", job, "", "Normal", "Completed", "Job completed", "job-controller", end)
		case failed > limit:
			msg := "Job has reached the specified backoff limit"
			st["conditions"] = []any{cond("FailureTarget", "BackoffLimitExceeded", msg), cond("Failed", "BackoffLimitExceeded", msg)}
			v.event("batch/v1", "Job", job, "", "Warning", "BackoffLimitExceeded", msg, "job-controller", end)
		default:
		}
		v.setStatus(k, job, st)
	}
}

func (v view) syncCronJobs() {
	r, jobs := v.a.rel.lookup("batch/v1", "cronjobs"), v.a.rel.lookup("batch/v1", "jobs")
	for _, cj := range v.list(r.store(), "") {
		k := keyOf(r, cj)
		plan, err := parseCron(str(cj, "spec", "schedule"))
		if err != nil || truth(cj, "spec", "suspend") {
			continue
		}
		uid := str(cj, "metadata", "uid")
		since := when(cj, "creationTimestamp")
		if t, err := time.Parse(time.RFC3339, str(cj, "status", "lastScheduleTime")); err == nil {
			since = t
		}
		keep := int(integer(cj, 3, "spec", "successfulJobsHistoryLimit"))
		due := plan.between(since, v.now, max(1, keep))
		for _, t := range due {
			if !v.room() {
				break
			}
			past := v
			past.now = t
			inner := sub(cj, "spec", "jobTemplate")
			job := object{
				"metadata": past.newMeta(k.ns, k.name+"-"+strconv.FormatInt(t.Unix()/60, 10), sub(inner, "metadata", "labels"),
					ownerRefs("batch/v1", "CronJob", cj)),
				"spec": clone(sub(inner, "spec")),
			}
			sub(job, "metadata")["annotations"] = merged(sub(inner, "metadata", "annotations"),
				object{"batch.kubernetes.io/cronjob-scheduled-timestamp": stamp(t)})
			sub(job, "metadata")["generation"] = number(1)
			past.defaults(jobs, job)
			past.manage(job, "batch/v1", jobs.typ, v.a.manager(managerName), "Update", "")
			past.identifyJob(job)
			job["status"] = object{}
			past.put(keyOf(jobs, job), job)
			past.event("batch/v1", "CronJob", cj, "", "Normal", "SuccessfulCreate", "Created job "+str(job, "metadata", "name"),
				"cronjob-controller", t)
			past.syncJobs()
		}
		owned := ownedBy(v.list(jobs.store(), k.ns), uid)
		st := maps.Clone(sub(cj, "status"))
		if st == nil {
			st = object{}
		}
		var active []any
		var finished []object
		for _, job := range owned {
			if at(job, "status", "conditions") == nil {
				m := sub(job, "metadata")
				active = append(active, object{
					"kind": "Job", "namespace": k.ns, "name": str(m, "name"), "uid": str(m, "uid"), "apiVersion": "batch/v1",
					"resourceVersion": str(m, "resourceVersion"),
				})
				continue
			}
			finished = append(finished, job)
			if end := str(job, "status", "completionTime"); end > str(st, "lastSuccessfulTime") {
				st["lastSuccessfulTime"] = end
			}
		}
		delete(st, "active")
		if active != nil {
			st["active"] = active
		}
		if len(due) > 0 {
			st["lastScheduleTime"] = stamp(due[len(due)-1])
		}
		v.setStatus(k, cj, st)
		for len(finished) > keep {
			v.remove(keyOf(jobs, finished[0]))
			finished = finished[1:]
		}
	}
}

// cron is a parsed schedule: the values each field allows.
type cron struct {
	fields [5]uint64
	zone   *time.Location
	either bool // both days are restricted, so either will do
}

var cronBounds = [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}

// parseCron parses a CronJob's schedule as robfig/cron does.
func parseCron(text string) (*cron, error) {
	switch text {
	case "@yearly", "@annually":
		text = "0 0 1 1 *"
	case "@monthly":
		text = "0 0 1 * *"
	case "@weekly":
		text = "0 0 * * 0"
	case "@daily", "@midnight":
		text = "0 0 * * *"
	case "@hourly":
		text = "0 * * * *"
	default:
		if strings.HasPrefix(text, "@") {
			return nil, fmt.Errorf("unrecognized descriptor: %s", text)
		}
	}
	words := strings.Fields(text)
	if len(words) != 5 {
		return nil, fmt.Errorf("expected exactly 5 fields, found %d: %s", len(words), words)
	}
	names := strings.NewReplacer("jan", "1", "feb", "2", "mar", "3", "apr", "4", "may", "5", "jun", "6", "jul", "7", "aug", "8",
		"sep", "9", "oct", "10", "nov", "11", "dec", "12", "sun", "0", "mon", "1", "tue", "2", "wed", "3", "thu", "4", "fri", "5", "sat", "6")
	c := &cron{zone: time.UTC}
	for i, word := range words {
		lo, hi := cronBounds[i][0], cronBounds[i][1]
		for part := range strings.SplitSeq(names.Replace(strings.ToLower(word)), ",") {
			span, by, stepped := strings.Cut(part, "/")
			from, to, step := lo, hi, 1
			var err error
			if stepped {
				if step, err = strconv.Atoi(by); err != nil || step <= 0 {
					return nil, fmt.Errorf("failed to parse int from %s: strconv.Atoi: parsing %q: invalid syntax", by, by)
				}
			}
			if span != "*" && span != "?" {
				first, last, ranged := strings.Cut(span, "-")
				if from, err = strconv.Atoi(first); err != nil {
					return nil, fmt.Errorf("failed to parse int from %s: strconv.Atoi: parsing %q: invalid syntax", first, first)
				}
				switch {
				case ranged:
					if to, err = strconv.Atoi(last); err != nil {
						return nil, fmt.Errorf("failed to parse int from %s: strconv.Atoi: parsing %q: invalid syntax", last, last)
					}
				case !stepped:
					to = from
				default:
				}
			}
			switch {
			case from < lo:
				return nil, fmt.Errorf("beginning of range (%d) below minimum (%d): %s", from, lo, part)
			case to > hi:
				return nil, fmt.Errorf("end of range (%d) above maximum (%d): %s", to, hi, part)
			case from > to:
				return nil, fmt.Errorf("beginning of range (%d) beyond end of range (%d): %s", from, to, part)
			default:
			}
			for n := from; n <= to; n += step {
				c.fields[i] |= 1 << n
			}
		}
	}
	if c.fields[4]&(1<<7) != 0 {
		c.fields[4] |= 1
	}
	c.either = !strings.HasPrefix(words[2], "*") && !strings.HasPrefix(words[4], "*")
	return c, nil
}

// between returns the last n times after from and up to to.
func (c *cron) between(from, to time.Time, n int) []time.Time {
	var out []time.Time
	from = later(from, to.Add(-48*time.Hour))
	for t := to.UTC().Truncate(time.Minute); t.After(from) && len(out) < n; t = t.Add(-time.Minute) {
		has := func(i, v int) bool { return c.fields[i]&(1<<v) != 0 }
		day, week := has(2, t.Day()), has(4, int(t.Weekday()))
		if has(0, t.Minute()) && has(1, t.Hour()) && has(3, int(t.Month())) && (day && week || c.either && (day || week)) {
			out = append(out, t)
		}
	}
	slices.Reverse(out)
	return out
}

func (v view) syncServices() {
	slicesOf := v.a.rel.lookup("discovery.k8s.io/v1", "endpointslices")
	for _, svc := range v.list("services", "") {
		sel := sub(svc, "spec", "selector")
		ns, name := str(svc, "metadata", "namespace"), str(svc, "metadata", "name")
		if len(sel) == 0 {
			continue
		}
		var ready, waiting []object
		for _, p := range v.list("pods", ns) {
			if str(p, "status", "podIP") == "" || len(live([]object{p})) == 0 || !matches(object{"matchLabels": sel}, sub(p, "metadata", "labels")) {
				continue
			}
			if isReady(p) {
				ready = append(ready, p)
			} else {
				waiting = append(waiting, p)
			}
		}
		k := key{"endpoints", ns, name}
		old := v.get(k)
		var have, want []string
		for _, s := range items(old, "subsets") {
			for _, a := range items(s, "addresses") {
				have = append(have, str(a, "ip"))
			}
			for _, a := range items(s, "notReadyAddresses") {
				have = append(have, "!"+str(a, "ip"))
			}
		}
		for _, p := range ready {
			want = append(want, str(p, "status", "podIP"))
		}
		for _, p := range waiting {
			want = append(want, "!"+str(p, "status", "podIP"))
		}
		slices.Sort(have)
		slices.Sort(want)
		if old != nil && slices.Equal(have, want) {
			continue
		}
		address := func(p object) object {
			return object{
				"ip": str(p, "status", "podIP"), "nodeName": v.a.Hostname,
				"targetRef": object{"kind": "Pod", "namespace": ns, "name": str(p, "metadata", "name"), "uid": str(p, "metadata", "uid")},
			}
		}
		var ports, slicePorts, points []any
		for _, sp := range items(svc, "spec", "ports") {
			n := targetPort(sp, append(slices.Clone(ready), waiting...))
			port := object{"port": n, "protocol": cmp.Or(str(sp, "protocol"), "TCP")}
			if s := str(sp, "name"); s != "" {
				port["name"] = s
			}
			ports = append(ports, port)
			slicePorts = append(slicePorts, merged(port, object{"name": str(sp, "name")}))
		}
		subset := object{"ports": ports}
		group := func(field string, pods []object, ok bool) {
			var list []any
			for _, p := range pods {
				list = append(list, address(p))
				points = append(points, object{
					"addresses": []any{str(p, "status", "podIP")}, "nodeName": v.a.Hostname, "targetRef": address(p)["targetRef"],
					"conditions": object{"ready": ok, "serving": ok, "terminating": false},
				})
			}
			if list != nil {
				subset[field] = list
			}
		}
		group("addresses", ready, true)
		group("notReadyAddresses", waiting, false)
		trigger := object{"endpoints.kubernetes.io/last-change-trigger-time": stamp(v.now)}
		ep := object{}
		if old != nil {
			ep["metadata"] = maps.Clone(sub(old, "metadata"))
		} else {
			ep["metadata"] = v.newMeta(ns, name, merged(sub(svc, "metadata", "labels"),
				object{"endpoints.kubernetes.io/managed-by": "endpoint-controller"}), nil)
		}
		sub(ep, "metadata")["annotations"] = trigger
		if points != nil {
			ep["subsets"] = []any{subset}
		}
		v.manage(ep, "v1", v.a.rel.lookup("v1", "endpoints").typ, v.a.manager(managerName), "Update", "")
		v.put(k, ep)

		var slice object
		if owned := ownedBy(v.list(slicesOf.store(), ns), str(svc, "metadata", "uid")); len(owned) > 0 {
			slice = maps.Clone(owned[0])
			slice["metadata"] = maps.Clone(sub(slice, "metadata"))
			sub(slice, "metadata")["generation"] = number(integer(slice, 1, "metadata", "generation") + 1)
		} else {
			slice = object{"addressType": "IPv4", "metadata": v.newMeta(ns, name+"-"+v.newSuffix(), merged(sub(svc, "metadata", "labels"), object{
				"endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io", "kubernetes.io/service-name": name,
			}), ownerRefs("v1", "Service", svc))}
			sub(slice, "metadata")["generateName"], sub(slice, "metadata")["generation"] = name+"-", number(1)
		}
		sub(slice, "metadata")["annotations"] = trigger
		slice["endpoints"], slice["ports"] = points, slicePorts
		if points == nil {
			slice["endpoints"], slice["ports"] = nil, nil
		}
		v.manage(slice, slicesOf.apiVersion(), slicesOf.typ, v.a.manager(managerName), "Update", "")
		v.put(keyOf(slicesOf, slice), slice)
	}
}

// targetPort returns the number of the pods' port that a service's port
// forwards to.
func targetPort(sp any, pods []object) json.Number {
	if n, ok := at(sp, "targetPort").(json.Number); ok {
		return n
	}
	name := str(sp, "targetPort")
	for _, p := range pods {
		for _, ct := range items(p, "spec", "containers") {
			for _, port := range items(ct, "ports") {
				if name != "" && str(port, "name") == name {
					return number(integer(port, 0, "containerPort"))
				}
			}
		}
	}
	return number(integer(sp, 0, "port"))
}

// newServiceIP returns an address in the cluster's service range that no
// service has.
func (v view) newServiceIP() string {
	net := [2]byte{10, 43}
	if v.a.EKS != nil {
		net = [2]byte{172, 20}
	}
	used := map[string]bool{}
	for _, svc := range v.list("services", "") {
		used[str(svc, "spec", "clusterIP")] = true
	}
	for {
		b := v.draw(2)
		if ip := netip.AddrFrom4([4]byte{net[0], net[1], b[0], b[1]}).String(); b[1] > 1 && b[1] < 255 && !used[ip] {
			return ip
		}
	}
}

// furnish gives a new namespace what its controllers put in every one.
func (v view) furnish(ns string) {
	v.put(key{"serviceaccounts", ns, "default"}, object{"metadata": v.newMeta(ns, "default", nil, nil)})
	ca := clone(v.a.base[key{"configmaps", "default", "kube-root-ca.crt"}])
	meta := sub(ca, "metadata")
	meta["namespace"], meta["uid"], meta["creationTimestamp"] = ns, v.newUID(), stamp(v.now)
	v.put(key{"configmaps", ns, "kube-root-ca.crt"}, ca)
}

// syncNamespaces empties and removes namespaces being deleted.
func (v view) syncNamespaces() {
	for _, n := range v.list("namespaces", "") {
		gone := when(n, "deletionTimestamp")
		if gone.IsZero() {
			continue
		}
		ns := str(n, "metadata", "name")
		left := false
		for _, k := range v.keys() {
			if k.ns != ns {
				continue
			}
			if k.store == "pods" {
				if p := v.get(k); p != nil {
					v.kill(k, p, integer(p, 30, "spec", "terminationGracePeriodSeconds"))
					left = true
				}
				continue
			}
			v.remove(k)
		}
		if !left && v.now.Sub(gone) > 4*time.Second {
			v.remove(key{"namespaces", "", ns})
		}
	}
}

// keys returns where every object the client sees is kept.
func (v view) keys() []key {
	var out []key
	for k := range v.a.base {
		if o, changed := v.cl.objects[k]; !changed || o != nil {
			out = append(out, k)
		}
	}
	for k, o := range v.cl.objects {
		if _, own := v.a.base[k]; !own && o != nil {
			out = append(out, k)
		}
	}
	return out
}

// collect deletes objects whose controller is gone, and events an hour old.
func (v view) collect() {
	keys := v.keys()
	alive := make(map[string]bool, len(keys))
	for _, k := range keys {
		alive[str(v.get(k), "metadata", "uid")] = true
	}
	for _, k := range keys {
		o := v.get(k)
		if k.store == "events" {
			if v.now.Sub(when(o, "creationTimestamp")) > time.Hour {
				delete(v.cl.objects, k)
			}
			continue
		}
		ref := owner(o)
		if ref == nil || alive[str(ref, "uid")] || str(ref, "kind") == "Node" {
			continue
		}
		if k.store == "pods" {
			v.kill(k, o, integer(o, 30, "spec", "terminationGracePeriodSeconds"))
		} else {
			v.remove(k)
		}
	}
}
