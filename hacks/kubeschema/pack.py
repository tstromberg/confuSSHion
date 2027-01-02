#!/usr/bin/env python3
"""Packs what a real k3s server answered into pkg/kubeapi/k3s.zip.

usage: pack.py CAPTURE_DIR SCHEMA NODE_NAME NODE_IP OUT.zip

The node's name and address become {{node}} and {{ip}}, private keys and
certificates are dropped, and events are left out, since they expire after
an hour. pkg/kubeapi fills in the rest for each persona.
"""
import json
import pathlib
import re
import sys
import zipfile

cap, schema, node, ip, out = sys.argv[1:]
cap = pathlib.Path(cap)


def clean(text):
    text = text.replace(node, "{{node}}").replace(ip.replace(".", "-"), "{{ip-}}").replace(ip, "{{ip}}")
    text = text.replace("linux/arm64", "linux/{{arch}}").replace('"arm64"', '"{{arch}}"')
    text = re.sub(r"-----BEGIN [A-Z ]+-----(?!\\n *\.\.\.).*?-----END [A-Z ]+-----(\\n)?", "{{pem}}", text, flags=re.S)
    return re.sub(r"LS0tLS1CRUdJTi[A-Za-z0-9+/=]+", "{{pem64}}", text)


with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    def add(name, data):
        info = zipfile.ZipInfo(name, (2026, 6, 24, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data, compresslevel=9)

    add("schema.txt", open(schema).read())
    for d in ("disc", "oa"):
        for p in sorted((cap / "cap" / d).iterdir()):
            add(f"{d}/{p.name}", clean(p.read_text()))
    add("oa/v2.pb", (cap / "c3" / "v2.pb").read_bytes())
    for p in sorted((cap / "cap" / "list").iterdir()):
        if p.name.endswith("__events.json") or p.name.startswith("metrics.k8s.io"):
            continue
        add(f"list/{p.name}", clean(p.read_text()))
    columns = {p.stem: json.loads(p.read_text()).get("columnDefinitions") for p in sorted((cap / "cap" / "table").iterdir())}
    add("columns.json", json.dumps(columns, separators=(",", ":")))
    # Each host file follows a line giving its mode, size and path.
    private = ("/etc/rancher/", "/var/lib/rancher/k3s/server/token", "/var/lib/rancher/k3s/server/cred/passwd")
    for m in re.finditer(r"^=====FILE (\d+) (\d+) (\S+)\n", hosts := (cap / "hostfiles.txt").read_text(), flags=re.M):
        mode, size, path = m[1], int(m[2]), m[3]
        if not path.startswith(private):
            body = hosts[m.end():].encode()[:size].decode()
            add(f"files/{mode}{path}", clean(body))
    for p in sorted((cap / "help").iterdir()):
        add(f"help/{p.name}", clean(p.read_text()))
    for p in sorted((cap / "logs").glob("*.txt")):
        add(f"logs/{p.name}", clean(p.read_text()))
    add("kubelet/configz.json", clean((cap / "c3" / "configz.json").read_text()))
    add("kubelet/metrics.txt", clean((cap / "c3" / "kmetrics.txt").read_text()))

    # What the kubelet measures, of the system's own pods and the node only.
    def measured(name):
        text = (cap / "c3" / name).read_text()
        keep = []
        for line in text.splitlines():
            pods = {m.replace("_", "-") for m in re.findall(r"pod([0-9a-f]{8}_[0-9a-f_]{27})", line)}
            if 'namespace="default"' not in line and not pods - system:
                keep.append(line)
        text = clean("\n".join(keep) + "\n")
        text = re.sub(r" 17988\d{8}$", " {{ms}}", text, flags=re.M)
        text = re.sub(r" 1\.7988\d+e\+09", " {{boot}}", text)
        text = re.sub(r'kernelVersion="[^"]*",osVersion="[^"]*"', 'kernelVersion="{{kernel}}",osVersion="{{os}}"', text)
        return text

    summary = json.loads((cap / "c3" / "summary.json").read_text())
    system = {p["podRef"]["uid"] for p in summary["pods"] if p["podRef"]["namespace"] == "kube-system"}
    for name in ("cadvisor.txt", "resource.txt", "probes.txt"):
        add(f"kubelet/{name}", measured(name))

    def template(value, **fields):
        """Renders part of the summary, its times and given fields left open."""
        def walk(v):
            if isinstance(v, dict):
                return {k: "{{now}}" if k == "time" else "{{%s}}" % fields[k] if k in fields else walk(x) for k, x in v.items()}
            return [walk(x) for x in v] if isinstance(v, list) else v
        return re.sub(r'"\{\{#(\w+)\}\}"', r"{{\1}}", json.dumps(walk(value), indent=1))

    def deeper(text, by):
        return text.replace("\n", "\n" + " " * by)

    add("kubelet/node.txt", clean(deeper(template(
        summary["node"], startTime="boot", availableBytes="#free", capacityBytes="#disk", maxpid="#pids"), 1)))
    pod = next(p for p in summary["pods"] if p["podRef"]["uid"] in system)
    container = pod.pop("containers")[0]
    parts = list(template(pod, uid="uid", name="name", namespace="ns", startTime="start").partition('"startTime": "{{start}}",\n'))
    parts.insert(2, ' "containers": {{containers}},\n')
    add("kubelet/pod.txt", deeper("".join(parts), 2))
    add("kubelet/container.txt", deeper(template(
        container, name="name", startTime="start", usageNanoCores="#nano", usageCoreNanoSeconds="#core", workingSetBytes="#mem"), 4))
