"""Packs what containers are made of into pkg/env/container/images.zip.

usage: python3 -I pack.py SRC OUT.zip

SRC holds what was recorded from the real images on a k3s node:
  img/, img64/   <image>.json, the tree of each image for arm64 and amd64
  img64/b2?.idx  the x86_64 APKINDEX of Alpine 3.20 and 3.25 (P, V and I)
  img64/b2?.pk   what apk add -s NAME answers
  pk2/p2?.exec   the scripts a real apk add NAME ran
  pk2/p2?.files  the files it added below /bin, /sbin, /usr and /etc
  pk2/q??.apt    apt-get install -s and --assume-no NAME
  pk3/p25.yaml   apk query of every package's licence, origin and description
  pk3/           Packages indexes, dpkg status files and Contents, and the
                 names of packages that are Multi-Arch: same
  more/          what was recorded later, in emulated containers of the other
                 architectures: img-ARCH/ has trees and dpkg status files;
                 rv-*, lo-* and am-* are of riscv64, loong64 and amd64:
    a2?.idx, .pk as above
    *.raw        apt-get of Debian 13 or Ubuntu as in pk2/q??.apt
    *.idx.gz     their Packages indexes
    trixie.contents  the programs of Debian 13's packages
    versions/        what the programs of an image, and some it can install,
                     print for --version, each after a line "### NAME"
"""
import collections, gzip, json, re, sys, zipfile

src, out = sys.argv[1:3]
z = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9)


def put(name, data):
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, data)


def dump(name, v):
    put(name, json.dumps(v, separators=(",", ":"), sort_keys=True, ensure_ascii=False))


def text(path):
    with open(src + "/" + path, encoding="utf-8", errors="replace") as f:
        return f.read()


# What EKS's build script, install-worker.sh of awslabs/amazon-eks-ami, adds
# to Amazon Linux besides packages: paths with their mode, and size or text.
AMI_BUILT = 1756944000 # 2025-09-04, which its packages predate
AMI = {
    "/bin/aws": ("120777", "/usr/local/aws-cli/v2/current/bin/aws"),
    "/etc/eks": ("40755", 4096), "/etc/eks/image-credential-provider": ("40755", 4096),
    "/etc/eks/image-credential-provider/ecr-credential-provider": ("100755", 28_213_432),
    "/etc/eks/release": ("100644", 'BASE_AMI_ID="ami-00ca32bbc84273381"\nBUILD_TIME="Thu Sep  4 05:14:37 UTC 2025"\n'
                         'BUILD_KERNEL="6.12.40-63.114.amzn2023.x86_64"\nARCH="x86_64"\n'),
    "/etc/kubernetes": ("40755", 4096), "/etc/kubernetes/manifests": ("40755", 4096),
    "/etc/systemd/network/99-default.link.d": ("40755", 4096),
    "/etc/systemd/network/99-default.link.d/99-no-policy.conf": (
        "100644", "# Ensure MACAddressPolicy=none, reinstalling systemd-udev writes /usr/lib/systemd/network/99-default.link\n"
        "# with value set to persistent\n# https://github.com/aws/amazon-vpc-cni-k8s/issues/2103#issuecomment-1321698870\n"
        "[Link]\nMACAddressPolicy=none\n"),
    "/home/ec2-user": ("40700", 4096), "/home/ec2-user/.ssh": ("40700", 4096),
    "/opt/cni": ("40755", 4096), "/opt/cni/bin": ("40755", 4096),
    "/usr/bin/kubelet": ("100755", 81_703_204),
    "/usr/lib/systemd/networkd.conf.d": ("40755", 4096),
    "/usr/lib/systemd/networkd.conf.d/80-release.conf": (
        "100644", "# Do not clobber any routes or rules added by CNI.\n[Network]\nManageForeignRoutes=no\n"
        "ManageForeignRoutingPolicyRules=no\n"),
    "/usr/local/aws-cli": ("40755", 4096), "/usr/local/aws-cli/v2": ("40755", 4096),
    "/usr/local/aws-cli/v2/2.28.23": ("40755", 4096), "/usr/local/aws-cli/v2/2.28.23/bin": ("40755", 4096),
    "/usr/local/aws-cli/v2/2.28.23/bin/aws": ("120777", "../dist/aws"),
    "/usr/local/aws-cli/v2/2.28.23/dist": ("40755", 4096), "/usr/local/aws-cli/v2/2.28.23/dist/aws": ("100755", 7_911_520),
    "/usr/local/aws-cli/v2/current": ("120777", "/usr/local/aws-cli/v2/2.28.23"),
    "/var/lib/kubelet": ("40755", 4096), "/var/lib/kubernetes": ("40755", 4096),
}
# The network plugins of containernetworking/plugins v1.7.1.
AMI |= {"/opt/cni/bin/" + n: ("100755", size) for n, size in {
    "bandwidth": 5033580, "bridge": 5694447, "dhcp": 13924938, "dummy": 5247557, "firewall": 5749447, "host-device": 5163089,
    "host-local": 4364143, "ipvlan": 5269812, "loopback": 4263979, "macvlan": 5305057, "portmap": 5125860, "ptp": 5477120,
    "sbr": 4488703, "static": 3736370, "tap": 5332257, "tuning": 4352498, "vlan": 5267833, "vrf": 4644777}.items()}


def eks_node(rows):
    """Make the tree of a container with the AMI's packages that of a node."""
    rows = {r[0]: r for r in rows}
    del rows["/etc/machine-id"], rows["/etc/hosts"], rows["/etc/resolv.conf"] # Docker's, or made at boot
    rows = {p: r for p, r in rows.items() if not p.startswith("/root/.")}
    rows |= {"/root/" + n: ["/root/" + n, *rows["/etc/skel/" + n][1:]] for n in (".bash_logout", ".bash_profile", ".bashrc") if "/etc/skel/" + n in rows}
    for path, more in {
        "/etc/passwd": "ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash\n",
        "/etc/group": "ec2-user:x:1000:\n", "/etc/shadow": "ec2-user:!!:20335:0:99999:7:::\n",
        "/etc/ssh/sshd_config": "\nCiphers aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com\n",
    }.items():
        rows[path][6]["t"] = re.sub(r":208\d\d:", ":20335:", rows[path][6]["t"]) + more
    rows["/etc/group"][6]["t"] = re.sub(r"(?m)^(adm|wheel|systemd-journal):(.*):$", r"\1:\2:ec2-user", rows["/etc/group"][6]["t"])
    for path, (mode, what) in AMI.items():
        owner = "ec2-user" if path.startswith("/home/") else "root"
        path = "/usr" + path if path.startswith("/bin/") else path
        size = what if isinstance(what, int) else len(what)
        rows[path] = [path, mode, owner, owner, size, AMI_BUILT] + ([] if isinstance(what, int) else [what if mode[:2] == "12" else {"t": what}])
    for r in rows.values():
        r[5] = min(r[5], AMI_BUILT)
    return [rows[p] for p in sorted(rows)]


STATUS = {"ubuntu": "q24", "debian": "q12"}
def tree(arch, image, path, status=None, edit=list):
    rows, files = [], {}
    for r in edit(json.loads(text(path))):
        path, mode, owner, group, size, mtime = r[:6]
        link = ""
        if len(r) > 6 and isinstance(r[6], str):
            link = r[6]
        elif len(r) > 6:
            files[path] = r[6]["t"]
        if "\n" in path or "\t" in path:
            continue
        rows.append("\t".join(map(str, (path, mode, owner, group, size, mtime, link))))
    if status:
        files["/var/lib/dpkg/status"] = status
    put(f"{arch}/{image}.tsv", "\n".join(rows) + "\n")
    dump(f"{arch}/{image}.json", files)


for arch, d in ("amd64", "img64"), ("arm64", "img"):
    for image in "alpine320", "alpine325", "busybox", "ubuntu", "debian":
        status = None
        if image in STATUS:
            status = text(f"pk3/{STATUS[image]}.status").replace("Architecture: amd64", "Architecture: " + arch)
        tree(arch, image, f"{d}/{image}.json", status)
for arch, images in {
    "amd64": {"trixie": "trixie"}, "arm64": {"trixie": "trixie"}, "loong64": {"alpine325": "alpine325", "busybox": "busybox", "trixie": "debianfull"},
    "riscv64": {"alpine320": "alpine320", "alpine325": "alpine325", "busybox": "busybox", "ubuntu": "ubuntu", "trixie": "debian"},
}.items():
    for image, name in images.items():
        base = f"more/img-{arch}/{name}"
        tree(arch, image, base + ".json", text(base + ".status") if image in ("ubuntu", "trixie") else None)
tree("amd64", "al2023", "more/img-amd64/al2023.json")
tree("amd64", "al2023-node", "more/img-amd64/al2023-node.json", edit=eks_node)


def sections(s):
    for part in re.split(r"(?m)^@@", s)[1:]:
        name, _, rest = part.partition("\n")
        yield name.strip(), rest


about = {}
for item in re.split(r"(?m)^- ", text("pk3/p25.yaml"))[1:]:
    f = {k: v.strip("\"'") for k, v in re.findall(r"(?m)^ *(\w+): (.*)$", item)}
    about[f["name"]] = tuple(f.get(k, "") for k in ("license", "origin", "description", "url"))

SYSTEM = re.compile(r"^(usr/)?(local/)?s?bin/")


def apk(pk, idx):
    """Return what adding each package installs, in order, and the index."""
    index, add = {}, {}
    for m in re.finditer(r"(?m)^P:(.*)\nV:(.*)\n(?:T:.*\n)?I:(\d+)", text(idx)):
        index.setdefault(m[1], (m[2], int(m[3])))
    for name, body in sections(text(pk)):
        order = re.findall(r"(?m)^\( *\d+/\d+\) Installing (\S+) \(", body)
        if order:
            add[name] = order
    return add, index


for image, pod, old in ("alpine320", "20", 1), ("alpine325", "25", 0):
    orders, index = apk(f"img64/b{pod}.pk", f"img64/b{pod}.idx")
    add = {name: {"order": order} for name, order in orders.items()}
    used = {n for order in orders.values() for n in order}
    for name, body in sections(text(f"pk2/p{pod}.exec")):
        done = body.split("OK:")[0] # of adding it, not of removing it again
        scripts = [s for s in re.findall(r"Executing (\S+)", done) if not s.startswith("busybox-")]
        if name in add and scripts:
            add[name]["scripts"] = scripts
    for name, body in sections(text(f"pk2/p{pod}.files")):
        files = []
        for line in body.splitlines():
            f = line.split(" ", 8)
            if len(f) < 9:
                continue
            path, _, link = f[8].partition(" -> ")
            if SYSTEM.match(path):
                files.append(["/" + path, f[0], int(f[4]), f[5] + "T" + f[6][:8] + "Z", link])
        if name in add and files:
            add[name]["files"] = files
    dump(f"apk/{image}.json", {"add": add, "info": {n: index[n] + about.get(n, ("", n, "", "")) for n in sorted(used) if n in index}})
    # The other architectures have the same programs, of their own versions.
    for arch, short in ("riscv64", "rv"), ("loong64", "lo"):
        if (arch, pod) == ("loong64", "20"):
            continue
        orders, index = apk(f"more/{short}-a{pod}.pk", f"more/{short}-a{pod}.idx")
        used = {n for order in orders.values() for n in order}
        print(image, arch, len(orders), "packages; missing:", sorted(set(add) - set(orders)))
        dump(f"apk/{image}-{arch}.json", {
            "add": {n: {**{k: v for k, v in add.get(n, {}).items()}, "order": order} for n, order in orders.items()},
            "info": {n: index[n] + about.get(n, ("", n, "", "")) for n in sorted(used) if n in index}})

# What an upgrade of the image as it is brings, besides what packages need.
UPGRADES = {"ubuntu": {"login": "1:4.13+dfsg1-4ubuntu3.4", "passwd": "1:4.13+dfsg1-4ubuntu3.4"}, "debian": {}}
def apt(name, image, runs, lists, contents, same):
    add, used = {}, collections.OrderedDict()
    for pkg, body in sections(runs):
        sim, _, rest = body.partition("@no\n")
        inst = re.findall(r"(?m)^Inst (\S+) (?:\[\S+\] )?\((\S+) (.*) \[(\S+)\]\)", sim)
        if not inst:
            continue
        for n, v, where, a in inst:
            used[n] = (v, a)
        words = lambda title: " ".join(
            (re.search(rf"(?m)^{title}:\n((?:  .*\n)+)", rest) or ["", ""])[1].split()).split()
        add[pkg] = {
            "order": [i[0] for i in inst],
            "setup": re.findall(r"(?m)^Conf (\S+) ", sim),
            "suggests": words("Suggested packages"),
            "upgrades": words("The following packages will be upgraded"),
        }
        held = re.search(r"and (\d+) not upgraded", rest)
        need = re.search(r"Need to get (.*) of archives", rest)
        after = re.search(r"After this operation, (.*) of additional", rest)
        add[pkg]["check"] = [held and held[1], need and need[1], after and after[1]]
    info, where = {}, ""
    for line in gzip.decompress(lists).decode("utf-8", "replace").split("\n"):
        if line.startswith("#FILE "):
            m = re.match(r"(\S+?)_(ubuntu|ubuntu-ports|debian|debian-security)_dists_(.*?)_(.*?)_binary", line[6:])
            where, cur = [m[1] + "/" + m[2], m[3], m[4]], {}
        elif line == "":
            n = cur.get("Package")
            if n in UPGRADES.get(image, {}) and cur["Version"] == UPGRADES.get(image, {})[n]:
                used.setdefault(n, (cur["Version"], ""))
            if n in used and used[n][0] == cur["Version"]:
                # A security update is also in -updates, which is listed first.
                if n not in info or "security" in info[n]["from"][1]:
                    info[n] = {"v": cur["Version"], "a": cur["Architecture"], "s": int(cur["Size"]),
                               "i": int(cur.get("Installed-Size", 0)), "from": where, "d": cur.get("Description", "")}
                    if n in same or cur.get("Multi-Arch") == "same":
                        info[n]["same"] = True # Multi-Arch: same, so dpkg adds the architecture to its name
                elif image == "trixie":
                    info[n]["also"] = where[1] # Debian keeps security updates there after a point release
            cur = {}
        else:
            k, _, v = line.partition(": ")
            cur[k] = v
    missing = [n for n in used if n not in info]
    bins = collections.defaultdict(list)
    for line in text(contents).splitlines():
        path, _, owners = line.rpartition(" ")
        for o in owners.split(","):
            n = o.rsplit("/", 1)[-1]
            if n in info:
                bins[n].append("/" + path.strip())
    for n, paths in bins.items():
        info[n]["bin"] = sorted(p if p.startswith("/usr/") else "/usr" + p for p in paths)
    print(name, len(add), "packages,", len(info), "known; not in the index:", missing)
    update = re.search(r"(?m)^@@update\n((?:(?:Get|Hit|Ign):.*\n)+)", runs)[1].splitlines()
    dump(f"apt/{name}.json", {"add": add, "info": info, "update": update})

def blob(path):
    with open(f"{src}/{path}", "rb") as f:
        return f.read()


for image, pod, contents in ("ubuntu", "q24", "u"), ("debian", "q12", "d"):
    apt(image, image, text(f"pk2/{pod}.apt"), blob(f"pk3/{pod}.idx.gz"), f"pk3/{contents}.contents", set(text(f"pk3/{pod}.same").split()))
for name, run, contents in (("trixie", "am-deb", "more/trixie"), ("trixie-riscv64", "rv-deb", "more/trixie"),
                            ("trixie-loong64", "lo-deb", "more/trixie"), ("ubuntu-riscv64", "rv-ubu", "pk3/u")):
    runs = text(f"more/{run}.raw").split("@@END\n")[0]
    apt(name, name.split("-")[0], runs, blob(f"more/{run}.idx.gz"), contents + ".contents", ())
for image, name in {"alpine320": "alpine-3.20", "alpine325": "alpine-3.25", "debian": "debian-12", "trixie": "debian-13",
                    "ubuntu": "ubuntu-24.04",
                    "al2023": "al2023", "al2023-node": "al2023-node"}.items():
    dump(f"versions/{image}.json", {n: body for n, body in re.findall(r"(?ms)^### (\S+)\n(.*?)(?=^### |\Z)", text(f"more/versions/{name}.txt"))
                                    if "gprofng" not in n})

z.close()
