#!/usr/bin/env python3
"""Print what containerd reports for common images, by reading their registries.

Usage: images.py [IMAGE ...] > pkg/kubeapi/images.tsv

Each line is an image on one architecture: the architecture, the image, its
index's digest, the image ID (its configuration's digest), its size, and its
media types and platforms. The size is of all that is stored: index, manifest,
configuration and layers.

Docker Hub's official images are not built for loong64. Those of
ghcr.io/loong64 are, and a mirror rule in registries.yaml puts them in place
of Docker Hub's, so they are listed under the names they are asked for by.
"""
import concurrent.futures
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request

ARCHES = ("amd64", "arm64", "riscv64", "loong64")
IMAGES = """
rancher/local-path-provisioner:v0.0.36 rancher/mirrored-coredns-coredns:1.14.4 rancher/mirrored-metrics-server:v0.8.1 rancher/mirrored-pause:3.6
rancher/local-path-provisioner:v0.0.32 coredns/coredns:1.13.2 carvicsforth/metrics-server:v0.7.2 carvicsforth/pause:v3.10-v1.31.1 riscv64/busybox:1.37.0
library/alpine:latest library/alpine:3 library/alpine:3.16 library/alpine:3.17 library/alpine:3.18 library/alpine:3.19 library/alpine:3.20
library/alpine:3.21 library/alpine:3.22 library/alpine:3.23 library/alpine:3.24 library/alpine:3.25
library/busybox:latest library/busybox:1.28 library/busybox:1.35 library/busybox:1.36 library/busybox:1.37
library/ubuntu:latest library/ubuntu:18.04 library/ubuntu:20.04 library/ubuntu:22.04 library/ubuntu:24.04 library/debian:latest library/debian:stable-slim
library/debian:12 library/debian:13 library/debian:trixie library/debian:trixie-slim
library/debian:bookworm-slim library/debian:bullseye-slim library/centos:7 library/nginx:latest library/nginx:alpine
library/nginx:1.27-alpine library/httpd:latest library/redis:latest library/redis:alpine library/python:3 library/python:3-alpine library/python:latest
library/node:latest library/node:alpine library/docker:latest library/docker:dind curlimages/curl:latest xmrig/xmrig:latest
library/golang:latest library/golang:alpine library/postgres:latest library/memcached:1.6-alpine library/hello-world:latest library/mysql:latest
library/mariadb:latest library/amazonlinux:latest library/amazonlinux:2023 cgr.dev/chainguard/wolfi-base:latest
public.ecr.aws/amazonlinux/amazonlinux:2023
""".split()
# Amazon's registry of EKS add-ons wants an AWS account, so these are as public
# lists of nodes' images and its repositories' scans have them. It does not
# show the image IDs, which are made up from the digests.
EKS = {
    "amazon-k8s-cni:v1.22.4-eksbuild.3": ("7ba0bb50de053432467d1cc629dfc846de4e534f00b73828a1ff33fcee70c8e7", 57915596),
    "amazon-k8s-cni-init:v1.22.4-eksbuild.3": ("57866ee72791f6564a316a8e9ad5df0737200f64cbfcbf6ad4153b5bc80f4fb6", 69724381),
    "amazon/aws-network-policy-agent:v1.4.0-eksbuild.1": ("c8555b6f2aed6d795a1637e0fe7f1f47cca2465354438157bdc8d8a6beb61045", 33957519),
    "eks/kube-proxy:v1.34.6-eksbuild.11": ("839ea0771af4dd309b7831d20d7ceee2567d137483ee62d35b82dae890392189", 32094464),
    "eks/coredns:v1.13.2-eksbuild.24": ("da90aaedb5667cfe0b1c783039fb936036d8da05fe83560dfced0a36caa2094f", 25614381),
    "eks/metrics-server:v0.8.1-eksbuild.11": ("2e0ec6cb8d5e6d0f3c4463ed2711c8ccd19cfa92be043c7079f6a63c2f9b1706", 22888993),
}
INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
HEADERS = {"Accept": ", ".join(INDEX + MANIFEST)}


def fetch(url, headers=None):
    """Read url, with a token for anyone if its registry wants one."""
    headers = headers or HEADERS
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
            return r.read()
    except urllib.error.HTTPError as err:
        asks = dict(re.findall(r'(\w+)="([^"]*)"', err.headers.get("WWW-Authenticate", "")))
        if err.code != 401 or "realm" not in asks or "Authorization" in headers:
            raise
        query = "&".join(f"{k}={v}" for k, v in asks.items() if k != "realm")
        token = json.loads(fetch(asks["realm"] + "?" + query))["token"]
        return fetch(url, headers | {"Authorization": "Bearer " + token})


def lines(image, arches, base):
    """Return image's lines for arches, from the repository at base."""
    raw = fetch(base + image.split(":")[1])
    index, digest = json.loads(raw), "sha256:" + hashlib.sha256(raw).hexdigest()
    if "manifests" in index:
        manifests = [m for m in index["manifests"] if m["platform"]["os"] != "unknown"]
        platforms = {"/".join(filter(None, (m["platform"].get(k) for k in ("os", "architecture", "variant")))) for m in manifests}
        extra = len(raw)
    else:  # one platform's, without an index
        config = json.loads(fetch(base.replace("/manifests/", "/blobs/") + index["config"]["digest"]))
        manifests = [{"platform": config, "digest": digest, "size": len(raw)}]
        platforms = {f"{config['os']}/{config['architecture']}"}
        extra = 0
    docker = "docker" if "docker" in index.get("mediaType", "") else "oci"
    out = []
    for arch in arches:
        for m in manifests:
            if (m["platform"]["os"], m["platform"]["architecture"]) == ("linux", arch):
                doc = json.loads(fetch(base + m["digest"]))
                size = extra + m["size"] + doc["config"]["size"] + sum(layer["size"] for layer in doc["layers"])
                out.append("\t".join((arch, image if "." in image.split("/")[0] else "docker.io/" + image, digest, doc["config"]["digest"], str(size), docker, ",".join(sorted(platforms)))))
                break
    return out


def attempt(image):
    out, repo = [], image.split(":")[0]
    bases = [(ARCHES, f"https://mirror.gcr.io/v2/{repo}/manifests/"),  # Google's copy of Docker Hub, which limits requests less
             (ARCHES, f"https://registry-1.docker.io/v2/{repo}/manifests/")]
    host, _, rest = repo.partition("/")
    if "." in host:
        bases = [(ARCHES, f"https://{host}/v2/{rest}/manifests/")]
    for arches, base in bases:
        try:
            out = lines(image, arches, base)
            break
        except OSError as err:
            print(image, err, file=sys.stderr)
    if repo.startswith("library/") and repo != "library/ubuntu":  # whose loong64 build is another distribution
        try:
            out += lines(image, ("loong64",), f"https://ghcr.io/v2/loong64/{repo.removeprefix('library/')}/manifests/")
        except OSError as err:
            print("loong64", image, err, file=sys.stderr)
    return out


with concurrent.futures.ThreadPoolExecutor(6) as pool:
    for got in pool.map(attempt, sys.argv[1:] or IMAGES):
        for row in got:
            print(row)
if not sys.argv[1:]:
    for name, (digest, size) in EKS.items():
        print("amd64", "602401143452.dkr.ecr.us-east-1.amazonaws.com/" + name, "sha256:" + digest,
              "sha256:" + hashlib.sha256(digest.encode()).hexdigest(), size, "docker", "linux/amd64,linux/arm64", sep="\t")
