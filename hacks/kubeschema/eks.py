#!/usr/bin/env python3
"""Packs how an Amazon EKS cluster differs from k3s into pkg/kubeapi/eks.zip.

usage: eks.py k3s.zip DUMP_DIR WEBHOOKS_DIR OUT.zip

DUMP_DIR has what kubectl get -o json printed of an EKS cluster, one file per
kind, and WEBHOOKS_DIR audit events of the webhooks EKS creates (wh1.json and
wh2.json). Only what EKS itself makes is used, without its owner's names.

The result lies over k3s.zip, whose API server is built from the same source:
it holds the files that differ, and gone.txt lists those EKS does not have.
"""
import copy
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
import zipfile

base, dump, hooks, out = sys.argv[1:] # hooks/ctr has what ctr of the node's containerd prints for --help
k3s = zipfile.ZipFile(base)
files, gone = {}, [n for n in k3s.namelist() if "cattle.io" in n or n.startswith(("files/", "help/crictl", "help/k3s"))]
gone += ["logs/local-path-provisioner.txt"]

REGISTRY = "602401143452.dkr.ecr.{{region}}.amazonaws.com/"
BORN = "2027-01-01T23:54:27Z"  # when k3s.zip's cluster was
CNI = "v1.22.4"


def text(name):
    return k3s.read(name).decode()


def load(name):
    return json.loads(text(name))


def put(name, value):
    files[name] = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def items(name):
    """The dump's objects of a kind, by name."""
    doc = json.loads((pathlib.Path(dump) / (name + ".json")).read_text())
    return {o["metadata"]["name"]: o for o in doc.get("items", [doc])}


# --- Discovery and OpenAPI.

GROUPS = {"crd.k8s.amazonaws.com": ["v1alpha1"], "networking.k8s.aws": ["v1alpha1"], "vpcresources.k8s.aws": ["v1beta1", "v1alpha1"]}
crds = {n: o for n, o in items("crds").items() if o["spec"]["group"] in GROUPS}
VERBS = ["delete", "deletecollection", "get", "list", "patch", "create", "update", "watch"]


def versions(group):
    return [{"groupVersion": f"{group}/{v}", "version": v} for v in GROUPS[group]]


def api_group(name, vs):
    return {"kind": "APIGroup", "apiVersion": "v1", "name": name, "versions": vs, "preferredVersion": vs[0]}


def bare(group):
    return {k: v for k, v in group.items() if k not in ("kind", "apiVersion")}


metrics_api = api_group("metrics.eks.amazonaws.com", [{"groupVersion": "metrics.eks.amazonaws.com/v1", "version": "v1"}])
made = [api_group(g, versions(g)) for g in GROUPS]
apis = load("disc/apis.json")
apis["groups"] = [g for g in apis["groups"] if "cattle" not in g["name"]]
at = next(i for i, g in enumerate(apis["groups"]) if g["name"] == "metrics.k8s.io")
apis["groups"][at:at] = [bare(metrics_api)] + [bare(g) for g in made]
put("disc/apis.json", apis)
for g in made + [metrics_api]:
    put(f"disc/group__{g['name']}.json", g)
put("disc/apis__metrics.eks.amazonaws.com_v1.json",
    {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "metrics.eks.amazonaws.com/v1", "resources": []})

agg = load("disc/agg_apis.json")
agg["items"] = [g for g in agg["items"] if "cattle" not in g["metadata"]["name"]]
at = next(i for i, g in enumerate(agg["items"]) if g["metadata"]["name"] == "metrics.k8s.io")
extra = [{"metadata": {"name": "metrics.eks.amazonaws.com"}, "versions": [{"version": "v1", "freshness": "Current"}]}]
columns = {k: v for k, v in load("columns.json").items() if "cattle" not in k}
name_column = next(c for c in load("columns.json")["k3s.cattle.io_v1__addons"] if c["name"] == "Name")
age_column = {"name": "Age", "type": "date", "format": "", "priority": 0,
              "description": "Custom resource definition column (in JSONPath format): .metadata.creationTimestamp"}


def served(group, version):
    return [(o["spec"], v) for o in crds.values() if o["spec"]["group"] == group for v in o["spec"]["versions"] if v["name"] == version and v["served"]]


def template(doc, kind, prefix):
    """The paths and definitions doc has for a kind of k3s's, as text."""
    plural = {"Addon": "addons", "ETCDSnapshotFile": "etcdsnapshotfiles"}[kind]
    defs = doc["components"]["schemas"] if prefix == "components/schemas" else doc["definitions"]
    return json.dumps({
        "paths": {p: v for p, v in doc["paths"].items() if p.startswith("/apis/k3s.cattle.io/") and plural in p},
        "defs": {n: defs[n] for n in (f"io.cattle.k3s.v1.{kind}", f"io.cattle.k3s.v1.{kind}List")},
    })


v3 = load("oa/v3_apis__k3s.cattle.io__v1.json")
for group, vers in GROUPS.items():
    parts = []
    for version in vers:
        resources, doc = [], copy.deepcopy(v3)
        doc["paths"] = {}
        doc["components"]["schemas"] = {n: s for n, s in v3["components"]["schemas"].items() if "cattle" not in n}
        listed = []
        for spec, v in served(group, version):
            names, scoped = spec["names"], spec["scope"] == "Namespaced"
            r = {"name": names["plural"], "singularName": names["singular"], "namespaced": scoped, "kind": names["kind"], "verbs": VERBS}
            entry = {"resource": names["plural"], "responseKind": {"group": group, "version": version, "kind": names["kind"]},
                     "scope": spec["scope"], "singularResource": names["singular"], "verbs": VERBS}
            if names.get("shortNames"):
                r["shortNames"] = entry["shortNames"] = names["shortNames"]
            resources.append(r)
            if "status" in v.get("subresources", {}):
                resources.append({"name": names["plural"] + "/status", "singularName": "", "namespaced": scoped, "kind": names["kind"],
                                  "verbs": ["get", "patch", "update"]})
                entry["subresources"] = [{"subresource": "status", "verbs": ["get", "patch", "update"],
                                          "responseKind": entry["responseKind"]}]
            listed.append(entry)
            cols = [{"name": c["name"], "type": c["type"], "format": "", "priority": c.get("priority", 0), "description": c.get(
                "description", "Custom resource definition column (in JSONPath format): " + c["jsonPath"])} for c in v.get("additionalPrinterColumns", [])]
            columns[f"{group}_{version}__{names['plural']}"] = [name_column] + (cols or [age_column])

            kind = "Addon" if scoped else "ETCDSnapshotFile"
            camel = "".join(w.capitalize() for w in re.split(r"[.-]", group))
            reverse = ".".join(reversed(group.split("."))) + "." + version
            t = template(v3, kind, "components/schemas")
            for old, new in [("io.cattle.k3s.v1." + kind, reverse + "." + names["kind"]), ("K3sCattleIoV1", camel + version.capitalize()),
                             ("k3sCattleIo_v1", camel[0].lower() + camel[1:] + "_" + version), ("/apis/k3s.cattle.io/v1/", f"/apis/{group}/{version}/"),
                             ('"group": "k3s.cattle.io"', f'"group": "{group}"'), ('"version": "v1"}', f'"version": "{version}"}}'),
                             ({"Addon": "addons", "ETCDSnapshotFile": "etcdsnapshotfiles"}[kind], names["plural"]), (kind, names["kind"])]:
                t = t.replace(old, new)
            t = json.loads(t)
            doc["paths"].update(t["paths"])
            schema = copy.deepcopy(v["schema"]["openAPIV3Schema"])
            own = t["defs"][f"{reverse}.{names['kind']}"]
            own["properties"] = {**schema.get("properties", {}), **{k: own["properties"][k] for k in ("apiVersion", "kind", "metadata")}}
            own["description"] = schema.get("description", "")
            if schema.get("required"):
                own["required"] = schema["required"]
            doc["components"]["schemas"].update(t["defs"])
        put(f"disc/apis__{group}_{version}.json",
            {"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": f"{group}/{version}", "resources": resources})
        doc["paths"] = dict(sorted(doc["paths"].items()))
        put(f"oa/v3_apis__{group}__{version}.json", doc)
        parts.append({"version": version, "resources": listed, "freshness": "Current"})
    extra.append({"metadata": {"name": group}, "versions": parts})
agg["items"][at:at] = extra
put("disc/agg_apis.json", agg)
put("columns.json", columns)

root = load("disc/root.json")
paths = [p for p in root["paths"] if "cattle" not in p]
for g, vs in {**GROUPS, "metrics.eks.amazonaws.com": ["v1"]}.items():
    paths += [f"/apis/{g}"] + [f"/apis/{g}/{v}" for v in vs]
put("disc/root.json", {"paths": sorted(paths)})
index = load("oa/v3.json")
index["paths"] = {p: v for p, v in index["paths"].items() if "cattle" not in p}
some = next(iter(load("oa/v3.json")["paths"].items()))[1]["serverRelativeURL"].split("?hash=")[1]
for g, vs in GROUPS.items():
    for v in vs:
        sum512 = hashlib.sha512(files[f"oa/v3_apis__{g}__{v}.json"].encode()).hexdigest().upper()
        assert len(sum512) == len(some)
        index["paths"][f"apis/{g}/{v}"] = {"serverRelativeURL": f"/openapi/v3/apis/{g}/{v}?hash={sum512}"}
index["paths"] = dict(sorted(index["paths"].items()))
put("oa/v3.json", index)

v2 = load("oa/v2.json")
v2["paths"] = {p: v for p, v in v2["paths"].items() if "cattle" not in p}
v2["definitions"] = {n: d for n, d in v2["definitions"].items() if "cattle" not in n}
put("oa/v2.json", v2)


def varint(b, i):
    n = shift = 0
    while True:
        n |= (b[i] & 0x7F) << shift
        shift, i = shift + 7, i + 1
        if b[i - 1] < 0x80:
            return n, i


def fields(b):
    """The length-delimited fields of a protobuf message: number, whole, value."""
    i = 0
    while i < len(b):
        start = i
        tag, i = varint(b, i)
        assert tag & 7 == 2, tag
        n, i = varint(b, i)
        yield tag >> 3, b[start:i + n], b[i:i + n]
        i += n


def wrap(number, body):
    head, n = bytes([number << 3 | 2]), len(body)
    while n > 0x7F:
        head, n = head + bytes([n & 0x7F | 0x80]), n >> 7
    return head + bytes([n]) + body


# The same in protobuf: paths are field 8 and definitions field 9.
pb = b""
for number, whole, value in fields(k3s.read("oa/v2.pb")):
    if number in (8, 9):
        kept = b"".join(w for _, w, v in fields(value) if b"cattle" not in next(fields(v))[2])
        whole = wrap(number, kept)
    pb += whole

# --- Objects.

START = datetime.datetime.fromisoformat("2026-05-29T01:34:30+00:00")  # of the dump's cluster


def when(t):
    """A time of the dump's, by k3s.zip's clock."""
    d = datetime.datetime.fromisoformat(t.replace("Z", "+00:00")) - START
    d = min(max(d, datetime.timedelta(0)), datetime.timedelta(hours=20))
    return (datetime.datetime.fromisoformat(BORN.replace("Z", "+00:00")) + d).strftime("%Y-%m-%dT%H:%M:%SZ")


def adopt(o, manager=None):
    """An object of the dump's as EKS would have made it in this cluster. The
    fields its manager owns are left to kubeapi."""
    o = copy.deepcopy(o)
    meta = o["metadata"]
    applied = "kubectl.kubernetes.io/last-applied-configuration" in meta.get("annotations", {})
    meta["creationTimestamp"] = when(meta["creationTimestamp"])
    meta["managedFields"] = [{"manager": manager or ("kubectl-client-side-apply" if applied else "eks"), "apiVersion": o["apiVersion"]}]
    del o["apiVersion"], o["kind"]
    return o


def managed(objects, manager):
    """The k3s server is every component in one; here they have their names."""
    s = json.dumps(objects).replace('"manager": "k3s"', f'"manager": "{manager}"')
    return json.loads(s)


def listing(gv, name, objects):
    file = f"list/{gv.replace('/', '_')}__{name}.json"
    doc = load(file) if file in k3s.namelist() else {"kind": "List", "apiVersion": gv, "metadata": {"resourceVersion": "1"}}
    doc["items"] = sorted(objects, key=lambda o: (o["metadata"].get("namespace", ""), o["metadata"]["name"]))
    put(file, doc)


def stock(gv, name):
    return load(f"list/{gv.replace('/', '_')}__{name}.json")["items"]


NOT_EKS = re.compile(r"aws-load-balancer|ebs-|efs-|migratorium|elbv2|gateway\.k8s\.aws|aga\.k8s")


def bootstrapped(o):
    return "kubernetes.io/bootstrapping" in o["metadata"].get("labels", {})


rbac = "rbac.authorization.k8s.io/v1"
served_by_metrics = ("system:aggregated-metrics-reader", "system:metrics-server", "metrics-server:system:auth-delegator", "metrics-server-auth-reader")


def own_metrics(objects):
    """Metrics-server's, as the EKS add-on labels them."""
    got = [copy.deepcopy(o) for o in objects if o["metadata"]["name"] in served_by_metrics]
    for o in got:
        meta = o["metadata"]
        meta["labels"] = {**{k: v for k, v in meta.get("labels", {}).items() if k.startswith("rbac.")},
                          "app.kubernetes.io/instance": "metrics-server", "app.kubernetes.io/managed-by": "EKS",
                          "app.kubernetes.io/name": "metrics-server", "app.kubernetes.io/version": "0.8.1"}
        meta.pop("annotations", None)
        meta["managedFields"] = [{"manager": "eks", "apiVersion": rbac}]
    return got


for kind, file in (("clusterroles", "cr"), ("clusterrolebindings", "crb"), ("roles", "roles"), ("rolebindings", "rb")):
    have = stock(rbac, kind)
    keep = {(o["metadata"].get("namespace"), o["metadata"]["name"]): o for o in managed([o for o in have if bootstrapped(o)], "kube-apiserver")}
    for o in own_metrics(have):
        keep[o["metadata"].get("namespace"), o["metadata"]["name"]] = o
    for n, o in items(file).items():
        if not NOT_EKS.search(n) and (not bootstrapped(o) or n == "system:coredns"):
            keep[o["metadata"].get("namespace"), n] = adopt(o)
    listing(rbac, kind, keep.values())

listing("apiextensions.k8s.io/v1", "customresourcedefinitions", [adopt(o) for o in crds.values()])

services = [o for o in managed(stock("apiregistration.k8s.io/v1", "apiservices"), "kube-apiserver") if "cattle" not in o["metadata"]["name"]]
local = json.dumps(next(o for o in stock("apiregistration.k8s.io/v1", "apiservices") if o["metadata"]["name"] == "v1.k3s.cattle.io"))
for g, vs in GROUPS.items():
    for v in vs:
        o = json.loads(local.replace("v1.k3s.cattle.io", f"{v}.{g}").replace("k3s.cattle.io", g).replace('"version": "v1"', f'"version": "{v}"'))
        o["metadata"]["uid"] = re.sub(r"[0-9a-f]{8}$", hashlib.sha256((g + v).encode()).hexdigest()[:8], o["metadata"]["uid"])
        services.append(managed(o, "kube-apiserver"))
for o in services:
    if o["metadata"]["name"] == "v1beta1.metrics.k8s.io":
        o["metadata"]["labels"] = {"app.kubernetes.io/instance": "metrics-server", "app.kubernetes.io/managed-by": "EKS",
                                   "app.kubernetes.io/name": "metrics-server", "app.kubernetes.io/version": "0.8.1"}
        o["metadata"].pop("annotations", None)
        o["metadata"]["managedFields"] = [{"manager": "eks", "apiVersion": "apiregistration.k8s.io/v1"}]
        extension = copy.deepcopy(o)
extension["metadata"].update(name="v1.metrics.eks.amazonaws.com", uid="5b0c7f3a-6d41-4d1e-9f27-3a1c84e0b6d2")
del extension["metadata"]["labels"]
extension["spec"] = {"service": {"namespace": "kube-system", "name": "eks-extension-metrics-api", "port": 443}, "group": "metrics.eks.amazonaws.com",
                     "version": "v1", "caBundle": "{{ca64}}", "groupPriorityMinimum": 2000, "versionPriority": 10}
listing("apiregistration.k8s.io/v1", "apiservices", services + [extension])

hook_kinds = {"mutating": [], "validating": []}
for n, file in enumerate(("wh1.json", "wh2.json")):
    for event in json.loads((pathlib.Path(hooks) / file).read_text()):
        event = event["@message"]
        if event["verb"] == "create":
            o = event["requestObject"]
            o["metadata"] = {"name": o["metadata"]["name"], "uid": f"7d1f0a3{n}-2c55-4e0b-8a7e-61f3c29d04b{n}", "resourceVersion": str(212 + n), "generation": 1,
                             "creationTimestamp": START.strftime("%Y-%m-%dT%H:%M:%SZ"), "annotations": o["metadata"]["annotations"]}
            hook_kinds["mutating"].append(o)
            break
check = copy.deepcopy(hook_kinds["mutating"][0])
check["kind"] = "ValidatingWebhookConfiguration"
check["metadata"].update(name="vpc-resource-validating-webhook", uid="c0f2b8d4-90a6-4f3b-b1de-7a5e3318f6c9", resourceVersion="214")
check["webhooks"] = [
    # From config/webhook/manifests.yaml of aws/amazon-vpc-resource-controller-k8s.
    {**{k: v for k, v in check["webhooks"][0].items() if k != "reinvocationPolicy"}, "name": name, "clientConfig": {
        "url": "https://127.0.0.1:9443" + path, "caBundle": ""}, "rules": [{"operations": ops, "apiGroups": [""], "apiVersions": ["v1"], "resources": [res], "scope": "*"}]}
    for name, path, ops, res in (("vnode.vpc.k8s.aws", "/validate-v1-node", ["UPDATE"], "nodes"), ("vpod.vpc.k8s.aws", "/validate-v1-pod", ["CREATE", "UPDATE"], "pods"))]
hook_kinds["validating"].append(check)
for kind, objects in hook_kinds.items():
    for o in objects:
        for w in o["webhooks"]:
            w["clientConfig"]["caBundle"] = "{{ca64}}"
        bare_hook = {"apiVersion": o["apiVersion"], "kind": o["kind"], "metadata": {"annotations": {}, "name": o["metadata"]["name"]}, "webhooks": [
            {k: v for k, v in w.items() if k not in ("matchPolicy", "namespaceSelector", "objectSelector", "timeoutSeconds")} for w in o["webhooks"]]}
        o["metadata"]["annotations"] = {"kubectl.kubernetes.io/last-applied-configuration": json.dumps(bare_hook, separators=(",", ":")) + "\n"}
    listing("admissionregistration.k8s.io/v1", kind + "webhookconfigurations", [adopt(o) for o in objects])

accounts = {(o["metadata"]["namespace"], o["metadata"]["name"]): o for o in stock("v1", "serviceaccounts")
            if o["metadata"]["name"] not in ("local-path-provisioner-service-account", "token-cleaner", "coredns", "metrics-server")}
for n, o in items("ks-serviceaccounts").items():
    if not NOT_EKS.search(n) and ("kube-system", n) not in accounts:
        o = adopt(o)
        if not o["metadata"].get("labels"):  # a controller's
            del o["metadata"]["managedFields"]
        accounts["kube-system", n] = o
monitor = copy.deepcopy(accounts["kube-system", "coredns"])
monitor["metadata"].update(name="metrics-server", uid="0be4c6c1-7f0d-4a86-9ad3-51c8d2f7e930", labels=extension["metadata"].get("labels") or {
    "app.kubernetes.io/instance": "metrics-server", "app.kubernetes.io/managed-by": "EKS", "app.kubernetes.io/name": "metrics-server",
    "app.kubernetes.io/version": "0.8.1"})
accounts["kube-system", "metrics-server"] = monitor
listing("v1", "serviceaccounts", accounts.values())

maps = [o for o in managed(stock("v1", "configmaps"), "kube-controller-manager")
        if o["metadata"]["name"] in ("kube-root-ca.crt", "extension-apiserver-authentication", "kube-apiserver-legacy-service-account-token-tracking")]
for o in maps:
    if o["metadata"]["name"] != "kube-root-ca.crt":
        o["metadata"] = managed([o["metadata"]], "")[0]
        for e in o["metadata"]["managedFields"]:
            e["manager"] = "kube-apiserver"
for n, o in items("ks-configmaps").items():
    if n in ("amazon-vpc-cni", "coredns", "kube-proxy", "kube-proxy-config"):
        o = json.loads(re.sub(r"https://[0-9a-f]{32}\.gr7\.[a-z0-9-]+", "https://{{cluster-}}.gr7.{{region}}", json.dumps(o)))
        o = json.loads(json.dumps(o).replace("v1.22.1", CNI).replace("aws-vpc-cni-1.22.1", "aws-vpc-cni-" + CNI[1:]))
        maps.append(adopt(o))
auth = {"apiVersion": "v1", "kind": "ConfigMap", "data": {"mapRoles": "- groups:\n  - system:bootstrappers\n  - system:nodes\n"
        "  rolearn: arn:aws:iam::{{account}}:role/{{role}}\n  username: system:node:{{EC2PrivateDNSName}}\n"},
        "metadata": {"name": "aws-auth", "namespace": "kube-system", "uid": "e6a1d7f9-3b02-4c9e-8d54-0f6b72c1a83e", "resourceVersion": "1204",
                     "creationTimestamp": "2026-05-29T01:46:12Z"}}
maps.append(adopt(auth, "vpcLambda"))
listing("v1", "configmaps", maps)
listing("v1", "secrets", [])

listing("v1", "namespaces", managed(stock("v1", "namespaces"), "kube-apiserver"))
for gv, kind in (("scheduling.k8s.io/v1", "priorityclasses"), ("networking.k8s.io/v1", "servicecidrs")):
    listing(gv, kind, json.loads(json.dumps(managed(stock(gv, kind), "kube-apiserver")).replace("10.43.0.0/16", "172.20.0.0/16")))

kubernetes = managed(stock("v1", "services"), "kube-apiserver")[0]
assert kubernetes["metadata"]["name"] == "kubernetes"
kubernetes = json.loads(json.dumps(kubernetes).replace("10.43.0.1", "172.20.0.1").replace('"targetPort": 6443', '"targetPort": 443'))
listing("v1", "services", [kubernetes])
addresses = [{"ip": "{{api1}}"}, {"ip": "{{api2}}"}]
ends = managed(stock("v1", "endpoints"), "kube-apiserver")[0]
ends["subsets"] = [{"addresses": addresses, "ports": [{"name": "https", "port": 443, "protocol": "TCP"}]}]
listing("v1", "endpoints", [ends])
piece = managed(stock("discovery.k8s.io/v1", "endpointslices"), "kube-apiserver")[0]
piece["endpoints"] = [{**piece["endpoints"][0], "addresses": [a["ip"]]} for a in addresses]
piece["ports"] = [{**p, "port": 443} for p in piece["ports"]]
listing("discovery.k8s.io/v1", "endpointslices", [piece])
ip = [o for o in managed(stock("networking.k8s.io/v1", "ipaddresses"), "kube-apiserver") if o["metadata"]["name"] == "10.43.0.1"]
listing("networking.k8s.io/v1", "ipaddresses", json.loads(json.dumps(ip).replace("10.43.0.1", "172.20.0.1")))

gp2 = items("sc")["gp2"]
listing("storage.k8s.io/v1", "storageclasses", [adopt(gp2)])
listing("storage.k8s.io/v1", "csinodes", managed(stock("storage.k8s.io/v1", "csinodes"), "kubelet"))
listing("node.k8s.io/v1", "runtimeclasses", [])
for kind in ("deployments", "replicasets"):
    listing("apps/v1", kind, [])
listing("v1", "pods", [])

# The flow schemas EKS adds, with the precedences its best practices guide shows.
flows = stock("flowcontrol.apiserver.k8s.io/v1", "flowschemas")
by_name = {o["metadata"]["name"]: o for o in flows}
for n, (like, precedence, uid) in {"eks-exempt": ("exempt", 2, "21c7a5d0-4f7b-4a35-b1c8-2d90e6f7a314"),
                                   "eks-workload-high": ("kube-controller-manager", 1000, "9f83be62-05d1-43c7-a0fb-84c1d6b27e5a")}.items():
    o = copy.deepcopy(by_name[like])
    o["metadata"].update(name=n, uid=uid)
    o["metadata"].pop("annotations", None)
    o["metadata"]["managedFields"] = o["metadata"]["managedFields"][:1] + [{"manager": "eks", "apiVersion": "flowcontrol.apiserver.k8s.io/v1"}]
    o["spec"]["matchingPrecedence"] = precedence
    if n == "eks-exempt":
        o["spec"]["rules"][0]["subjects"] = [{"kind": "User", "user": {"name": "eks:cluster-bootstrap"}}]
    else:
        o["spec"]["distinguisherMethod"] = {"type": "ByUser"}
        o["spec"]["rules"][0]["subjects"] = [{"kind": "User", "user": {"name": u}} for u in (
            "eks:addon-manager", "eks:certificate-controller", "eks:network-policy-controller", "eks:node-manager", "eks:vpc-resource-controller")]
    flows.append(o)
listing("flowcontrol.apiserver.k8s.io/v1", "flowschemas", flows)

lease, server = stock("coordination.k8s.io/v1", "leases")
leases = [managed(lease, "kubelet")]
for n in ("1", "2"):
    o = json.loads(json.dumps(managed(server, "kube-apiserver")).replace("{{node}}", "{{api%s-name}}" % n))
    o["metadata"]["name"] = "{{api%s-lease}}" % n
    o["metadata"]["uid"] = "a91e4%s70-3b6c-4f05-9c12-d80b57e4f2a6" % n
    o["spec"]["holderIdentity"] = "{{api%s-lease}}_76aa896%s-4704-4e10-ab5b-14c9c0facbea" % (n, n)
    leases.append(o)
for i, n in enumerate(("cloud-controller-manager", "cp-vpc-resource-controller", "eks-certificates-controller", "eks-coredns-autoscaler",
                       "kube-controller-manager", "kube-scheduler")):
    o = copy.deepcopy(server)
    o["metadata"] = {"name": n, "namespace": "kube-system", "uid": f"{i}4b7d2c9-8e15-4a63-9f0d-c5a1e7360b8{i}", "resourceVersion": "300",
                     "creationTimestamp": BORN, "managedFields": [{"manager": {"cp-vpc-resource-controller": "controller", "eks-certificates-controller": "authenticator",
                     "eks-coredns-autoscaler": "eks-coredns-autoscaler"}.get(n, n), "apiVersion": "coordination.k8s.io/v1"}]}
    holder = "{{api1-name}}" + ("" if n == "eks-certificates-controller" else f"_{i}e3533358"[:9] + "-3cb9-400b-b332-3eacca6f089" + str(i))
    o["spec"] = {"holderIdentity": holder, "leaseDurationSeconds": 15, "acquireTime": "2027-01-01T23:54:31.482913Z", "renewTime": "2027-01-01T23:55:39.695929Z",
                 "leaseTransitions": 0}
    leases.append(o)
listing("coordination.k8s.io/v1", "leases", leases)

node = stock("v1", "nodes")[0]
labels = {
    "beta.kubernetes.io/arch": "amd64", "beta.kubernetes.io/instance-type": "{{type}}", "beta.kubernetes.io/os": "linux",
    "eks.amazonaws.com/capacityType": "ON_DEMAND", "eks.amazonaws.com/nodegroup": "{{group}}", "eks.amazonaws.com/nodegroup-image": "{{ami}}",
    "eks.amazonaws.com/sourceLaunchTemplateId": "{{template}}", "eks.amazonaws.com/sourceLaunchTemplateVersion": "1",
    "failure-domain.beta.kubernetes.io/region": "{{region}}", "failure-domain.beta.kubernetes.io/zone": "{{zone}}",
    "k8s.io/cloud-provider-aws": "{{cloud}}", "kubernetes.io/arch": "amd64", "kubernetes.io/hostname": "{{node}}", "kubernetes.io/os": "linux",
    "node.kubernetes.io/instance-type": "{{type}}", "topology.k8s.aws/zone-id": "{{zone-id}}",
    "topology.kubernetes.io/region": "{{region}}", "topology.kubernetes.io/zone": "{{zone}}",
}
notes = {k: v for k, v in node["metadata"]["annotations"].items() if "flannel" not in k and "k3s.io" not in k}
own = lambda names: {**{".": {}}, **{"f:" + n: {} for n in names}}
cloud = [n for n in labels if n.startswith(("beta.kubernetes.io/instance", "failure", "k8s.io", "node.kubernetes", "topology"))]
beats = {f'k:{{"type":"{c}"}}': {"f:lastHeartbeatTime": {}} for c in ("DiskPressure", "MemoryPressure", "PIDPressure")}
node["metadata"].update(labels=labels, annotations=notes, managedFields=[
    {"manager": "aws-cloud-controller-manager", "operation": "Update", "apiVersion": "v1", "time": "2027-01-01T23:54:32Z", "fieldsType": "FieldsV1",
     "fieldsV1": {"f:metadata": {"f:labels": {"f:" + n: {} for n in sorted(cloud)}}}},
    {"manager": "kube-controller-manager", "operation": "Update", "apiVersion": "v1", "time": "2027-01-01T23:54:34Z", "fieldsType": "FieldsV1",
     "fieldsV1": {"f:metadata": {"f:annotations": {"f:node.alpha.kubernetes.io/ttl": {}}}}},
    {"manager": "kubelet", "operation": "Update", "apiVersion": "v1", "time": "2027-01-01T23:54:34Z", "fieldsType": "FieldsV1", "fieldsV1": {
        "f:metadata": {"f:annotations": own(n for n in notes if "ttl" not in n), "f:labels": own(n for n in labels if n not in cloud)},
        "f:spec": {"f:providerID": {}}}},
    {"manager": "kubelet", "operation": "Update", "apiVersion": "v1", "time": "2027-01-01T23:55:00Z", "fieldsType": "FieldsV1", "fieldsV1": {"f:status": {
        "f:conditions": {**beats, 'k:{"type":"Ready"}': {"f:lastHeartbeatTime": {}, "f:lastTransitionTime": {}, "f:message": {}, "f:reason": {}, "f:status": {}}},
        "f:images": {}}}, "subresource": "status"},
])
del node["metadata"]["finalizers"]
node["spec"] = {"providerID": "aws:///{{zone}}/{{instance}}"}
node["status"]["addresses"] = [{"type": "InternalIP", "address": "{{ip}}"}, {"type": "InternalDNS", "address": "{{node}}"}, {"type": "Hostname", "address": "{{node}}"}]
node["status"]["nodeInfo"].update(containerRuntimeVersion="containerd://{{containerd}}", kubeletVersion="{{kubelet}}")
node["status"]["features"] = {"supplementalGroupsPolicy": False}  # containerd has it from 2.0
node["status"]["runtimeHandlers"] = [{"name": n, "features": {"recursiveReadOnlyMounts": True, "userNamespaces": False}} for n in ("", "runc")]
listing("v1", "nodes", [node])

# --- What kubeapi starts as the add-on manager does.

addons = []


def add(o):
    o = copy.deepcopy(o)
    meta = o["metadata"]
    for k in ("uid", "resourceVersion", "creationTimestamp", "generation"):
        meta.pop(k, None)
    for k in ("deprecated.daemonset.template.generation", "deployment.kubernetes.io/revision"):
        meta.get("annotations", {}).pop(k, None)
    if not meta.get("annotations"):
        meta.pop("annotations", None)
    o.get("spec", {}).get("template", {}).get("metadata", {}).pop("creationTimestamp", None)
    o.pop("status", None)
    if o["kind"] == "Service":
        for k in ("clusterIPs", "ipFamilies", "ipFamilyPolicy"):
            o["spec"].pop(k)
    addons.append(o)


def image(o, old, new):
    return json.loads(json.dumps(o).replace("602401143452.dkr.ecr.us-east-1.amazonaws.com/" + old, REGISTRY + new))


def metrics_server():
    labels = {"app.kubernetes.io/instance": "metrics-server", "app.kubernetes.io/name": "metrics-server"}
    full = {**labels, "app.kubernetes.io/managed-by": "EKS", "app.kubernetes.io/version": "0.8.1"}
    probe = lambda path, **kw: {"httpGet": {"path": path, "port": "https", "scheme": "HTTPS"}, "periodSeconds": 10, "failureThreshold": 3, **kw}
    linux = [{"key": "kubernetes.io/os", "operator": "In", "values": ["linux"]}, {"key": "kubernetes.io/arch", "operator": "In", "values": ["amd64", "arm64"]}]
    container = {
        "name": "metrics-server", "image": REGISTRY + "eks/metrics-server:v0.8.1-eksbuild.11", "args": [
            "--secure-port=10251", "--cert-dir=/tmp", "--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname",
            "--kubelet-use-node-status-port", "--metric-resolution=15s"],
        "ports": [{"name": "https", "containerPort": 10251, "protocol": "TCP"}],
        "resources": {"limits": {"memory": "400Mi"}, "requests": {"cpu": "100m", "memory": "200Mi"}},
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
        "livenessProbe": probe("/livez"), "readinessProbe": probe("/readyz", initialDelaySeconds=20),
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True, "runAsNonRoot": True,
                            "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}}}
    meta = {"name": "metrics-server", "namespace": "kube-system", "labels": full}
    yield {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": {
        "ports": [{"name": "https", "port": 443, "protocol": "TCP", "targetPort": "https"}], "selector": labels, "type": "ClusterIP",
        "clusterIPs": [], "ipFamilies": [], "ipFamilyPolicy": ""}}
    yield {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": {
        "replicas": 2, "selector": {"matchLabels": labels}, "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
        "template": {"metadata": {"labels": labels}, "spec": {
            "serviceAccountName": "metrics-server", "priorityClassName": "system-cluster-critical", "containers": [container],
            "volumes": [{"name": "tmp", "emptyDir": {}}], "tolerations": [{"key": "CriticalAddonsOnly", "operator": "Exists"}],
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": linux}]}},
                         "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [{"weight": 100, "podAffinityTerm": {
                             "topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchExpressions": [
                                 {"key": "app.kubernetes.io/name", "operator": "In", "values": ["metrics-server"]}]}}}]}},
            "topologySpreadConstraints": [{"maxSkew": 1, "topologyKey": "topology.kubernetes.io/zone", "whenUnsatisfiable": "ScheduleAnyway",
                                           "labelSelector": {"matchLabels": labels}}]}}}}


add(items("ks-services")["eks-extension-metrics-api"])
add(items("ks-services")["kube-dns"])
proxy = image(items("ks-daemonsets")["kube-proxy"], "eks/kube-proxy:v1.33.10-eksbuild.11", "eks/kube-proxy:v1.34.6-eksbuild.11")
add(proxy)
aws = items("ks-daemonsets")["aws-node"]
for old, new in (("amazon-k8s-cni:v1.22.1-eksbuild.2", f"amazon-k8s-cni:{CNI}-eksbuild.3"), ("amazon-k8s-cni-init:v1.22.1-eksbuild.2", f"amazon-k8s-cni-init:{CNI}-eksbuild.3"),
                 ("amazon/aws-network-policy-agent:v1.3.5-eksbuild.3", "amazon/aws-network-policy-agent:v1.4.0-eksbuild.1")):
    aws = image(aws, old, new)
aws = json.dumps(aws).replace("v1.22.1", CNI).replace("aws-vpc-cni-1.22.1", "aws-vpc-cni-" + CNI[1:])
aws = re.sub(r"https://[0-9A-F]{32}\.gr7\.[a-z0-9-]+", "https://{{cluster}}.gr7.{{region}}", aws).replace("migratorium-eks", "{{name}}")
add(json.loads(re.sub(r"vpc-[0-9a-f]{17}", "{{vpc}}", aws)))
add(image(items("ks-deployments")["coredns"], "eks/coredns:v1.13.2-eksbuild.10", "eks/coredns:v1.13.2-eksbuild.24"))
add(items("ks-poddisruptionbudgets")["coredns"])
for o in metrics_server():
    add(o)
put("addons.json", addons)

# --- The kubelet, as nodeadm configures it.

CIPHERS = ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
           "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
           "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384"]
config = {
    "address": "0.0.0.0", "authentication": {"x509": {"clientCAFile": "/etc/kubernetes/pki/ca.crt"}, "webhook": {"enabled": True, "cacheTTL": "2m0s"},
                                             "anonymous": {"enabled": False}},
    "authorization": {"mode": "Webhook", "webhook": {"cacheAuthorizedTTL": "5m0s", "cacheUnauthorizedTTL": "30s"}},
    "cgroupDriver": "systemd", "cgroupRoot": "/", "clusterDNS": ["172.20.0.10"], "clusterDomain": "cluster.local",
    "containerRuntimeEndpoint": "unix:///run/containerd/containerd.sock",
    "evictionHard": {"memory.available": "100Mi", "nodefs.available": "10%", "nodefs.inodesFree": "5%"},
    "featureGates": {"DynamicResourceAllocation": True, "RotateKubeletServerCertificate": True}, "hairpinMode": "hairpin-veth",
    "kubeReserved": {"cpu": "80m", "ephemeral-storage": "1Gi", "memory": "893Mi"}, "kubeReservedCgroup": "/runtime", "logging": {"verbosity": 2},
    "maxPods": 58, "protectKernelDefaults": True, "providerID": "aws:///{{zone}}/{{instance}}", "readOnlyPort": 0, "serializeImagePulls": False,
    "serverTLSBootstrap": True, "systemReservedCgroup": "/system", "tlsCipherSuites": CIPHERS,
    "kind": "KubeletConfiguration", "apiVersion": "kubelet.config.k8s.io/v1beta1",
}
put("node/etc/kubernetes/kubelet/config.json", json.dumps(config, indent=4))
running = copy.deepcopy(load("kubelet/configz.json")["kubeletconfig"])
for k, v in config.items():
    if k == "logging":
        running[k]["verbosity"] = 2
    elif isinstance(v, dict) and k not in ("evictionHard", "featureGates", "kubeReserved"):
        running[k] = {**running.get(k, {}), **{n: {**running.get(k, {}).get(n, {}), **x} if isinstance(x, dict) else x for n, x in v.items()}}
    elif k not in ("kind", "apiVersion"):
        running[k] = v
for k in ("staticPodPath", "tlsCertFile", "tlsPrivateKeyFile", "podCIDR", "systemReserved"):
    running.pop(k, None)
assert "k3s" not in json.dumps(running), [k for k, v in running.items() if "k3s" in json.dumps(v)]
put("kubelet/configz.json", {"kubeletconfig": running})


def strip(name, keep):
    """Those of a metrics file's families whose name keep accepts, without k3s's own."""
    got, family, ok = [], "", False
    for line in text(name).splitlines():
        if line.startswith("# HELP "):
            family = line.split()[2]
            ok = keep(family)
        if ok and "cattle.io" not in line and "k3s" not in line.replace("v1.34.9+k3s1", "").replace("-k3s2", "") and not re.search(r"pod[0-9a-f]{8}_|10\.4[23]\.|uid=", line):
            got.append(line)
    return "\n".join(got) + "\n"


common = ("go_", "process_", "rest_client_", "workqueue_", "kubernetes_", "hidden_", "disabled_", "registered_", "cardinality_", "authentication_", "authorization_", "field_validation")
server_only = ("aggregator_", "apiextensions_", "apiserver_", "etcd_", "authenticated_", "serviceaccount_", "pod_security_", "watch_", "node_authorizer", "kube_apiserver_", "grpc_")
node_only = ("kubelet_", "volume_manager", "storage_", "node_namespace", "kubernetes_feature", "version_", "reconstruct_", "force_cleaned", "volume_")
# What each program's own /metrics has: a k3s server answers for all of them.
put("apiserver.txt", strip("kubelet/metrics.txt", lambda f: f.startswith(common + server_only)))
put("kubelet/metrics.txt", strip("kubelet/metrics.txt", lambda f: f.startswith(common + node_only)))
# What it says of one pod, kubelet.go repeats for each of them.
POD = re.compile(r'/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod[0-9a-f_]{36}.slice')
MOUNTS = re.compile(r'device="(/dev/vda13|/dev/vdb|/run/user/501|/run/credentials/(sshd|serial-getty)@[^"]*)"|interface="(flannel.1|cni0)"')
for name in ("cadvisor.txt", "resource.txt", "probes.txt"):
    got = []
    for line in text("kubelet/" + name).splitlines():
        if 'pod="coredns-' in line:
            line = POD.sub("{{slice}}", line)
            box = "interface=" in line or 'image="docker.io/rancher/mirrored-pause:3.6"' in line
            line = re.sub(r"(cri-containerd-|name=\")[0-9a-f]{64}", r"\1" + ("{{sandbox}}" if box else "{{id}}"), line)
            for label, to in [("container", "{{container}}"), ("image", "{{pause}}" if box else "{{image}}"), ("namespace", "{{namespace}}"),
                              ("pod", "{{pod}}"), ("pod_uid", "{{uid}}")]:
                line = re.sub(rf'([{{,]{label}=")[^"]+"', lambda m: m[1] + to + '"', line)
        elif MOUNTS.search(line) or re.search(r'pod[0-9a-f]{8}_|namespace="[a-z]', line):
            continue
        for old, new in [("/system.slice/k3s.service", "/runtime.slice/kubelet.service"), ('"eth0",name="",', '"ens5",name="",'),
                         ("/dev/vda1", "/dev/nvme0n1p1"), ("/dev/vda", "/dev/nvme0n1"), ('major="253"', 'major="259"')]:
            line = line.replace(old, new)
        got.append(line)
    put("kubelet/" + name, "\n".join(got) + "\n")
info = json.loads(re.sub(r"\{\{(free|disk|pids)\}\}", r'"#\1"', text("kubelet/node.txt")))
net = info["network"]
net["name"], net["interfaces"] = "ens5", [{**i, "name": "ens5"} for i in net["interfaces"] if i["name"] == "eth0"] + ["enis"]
put("kubelet/node.txt", re.sub(r',\n *"enis"', "{{enis}}", re.sub(r'"#(free|disk|pids)"', r"{{\1}}", json.dumps(info, indent=1))).replace("\n", "\n "))

# hooks/logs has what the add-ons log, of the upstream images run with EKS's
# configuration.
for name in sorted(os.listdir(hooks + "/logs")):
    with open(f"{hooks}/logs/{name}", encoding="utf-8") as f:
        put("logs/" + name, f.read())
for name in sorted(os.listdir(hooks + "/ctr")):
    with open(f"{hooks}/ctr/{name}", encoding="utf-8") as f:
        put("help/" + name, f.read())

with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    def add_file(name, data):
        info = zipfile.ZipInfo(name, (2026, 9, 4, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data, compresslevel=9)

    add_file("gone.txt", "\n".join(sorted(gone)) + "\n")
    add_file("oa/v2.pb", pb)
    for name, data in sorted(files.items()):
        for owner in ("migratorium", "6B89D09B98B89B35", "0907eb4d2c89"):
            assert owner.lower() not in data.lower(), (name, owner)
        add_file(name, data)
