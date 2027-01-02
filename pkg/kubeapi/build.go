package kubeapi

import (
	"slices"
	"strings"
)

// build is the k3s one architecture's nodes run, and how it differs from the
// release the archive was recorded from.
type build struct {
	version    string
	commit     string
	date       string
	golang     string
	containerd string // its version, without the v
	bundle     string // the hash k3s names the directory of its own programs by
	pause      string
	// images are those k3s runs besides pause, in place of the release's.
	coredns, metrics, storage, helper string
	airgap                            string // the archive the images were loaded from, if they were
	size                              int64  // of k3s
	sizes                             map[string]int64
}

// stock is the release the decoy imitates, by Rancher's own build for arm64,
// where it was recorded.
var stock = build{
	version: "v1.34.9+k3s1", commit: "5f72184f2d188f75171bbd21953b1c16268e425f", date: "2026-06-24T22:52:17Z", golang: "go1.25.11",
	containerd: "2.2.5-k3s2", bundle: "97f55854dc933ef9d82847ba48f4ca34ef7f6c2866f3ea4c40577d1ce342d410",
	pause: "rancher/mirrored-pause:3.6", coredns: "rancher/mirrored-coredns-coredns:1.14.4", metrics: "rancher/mirrored-metrics-server:v0.8.1",
	storage: "rancher/local-path-provisioner:v0.0.36", helper: "rancher/mirrored-library-busybox:1.37.0",
	size: 73_072_824, sizes: map[string]int64{
		"blkid": 395_544, "busybox": 919_240, "cni": 4_915_384, "conntrack": 273_328, "containerd-shim-runc-v2": 13_762_744, "coreutils": 1_380_520,
		"k3s": 130_154_936, "runc": 10_813_640,
	},
}

// builds are the k3s of each architecture's nodes.
var builds = func() map[string]*build {
	amd64, loong64 := stock, stock
	amd64.bundle, amd64.size = "65415f7708224bbfc7865f032e84da4a5123a3acebef70c8ee40fa991aa68555", 80_437_432
	amd64.sizes = map[string]int64{
		"blkid": 313_664, "busybox": 816_816, "cni": 5_136_568, "conntrack": 200_048, "containerd-shim-runc-v2": 14_512_312, "coreutils": 1_335_520,
		"k3s": 216_771_720, "runc": 12_068_768,
	}
	// Nobody publishes this release for loong64. This is one built from its
	// source, so its sizes and hash are made up. Loongson's own releases
	// come with an archive of the images under their usual names.
	loong64.bundle, loong64.size = "c2e0d4f8a91b7365de40f21c8b97a6530e1d7cf24b8863aa95d07e3f61c2b948", 76_218_616
	loong64.sizes = map[string]int64{
		"blkid": 412_440, "busybox": 1_046_032, "cni": 5_046_456, "conntrack": 268_840, "containerd-shim-runc-v2": 14_090_424, "coreutils": 1_487_912,
		"k3s": 198_770_872, "runc": 11_338_936,
	}
	loong64.airgap = "k3s-airgap-images-loong64.tar"
	return map[string]*build{
		"amd64": &amd64, "arm64": &stock, "loong64": &loong64,
		// https://github.com/Opvolger/k3s/releases/tag/v1.34-1
		"riscv64": {
			version: "v1.34.3+k3s-76fe06c0", commit: "76fe06c0a5a1cc29b4b33d2322010d3137ff25af", date: "2025-12-17T21:29:52Z", golang: "go1.24.11",
			containerd: "2.1.5-k3s1", bundle: "b43a475215976c5e56ad3e2fbc248ae845a7b93a49d328091377e8efc6fe5981",
			pause: "carvicsforth/pause:v3.10-v1.31.1", coredns: "coredns/coredns:1.13.2", metrics: "carvicsforth/metrics-server:v0.7.2",
			storage: "rancher/local-path-provisioner:v0.0.32", helper: "riscv64/busybox:1.37.0",
			size: 71_499_960, sizes: map[string]int64{
				"blkid": 379_504, "busybox": 1_030_648, "cni": 4_849_848, "conntrack": 236_800, "containerd-shim-runc-v2": 13_828_280,
				"coreutils": 1_459_312, "k3s": 191_268_088, "runc": 11_131_864,
			},
		},
	}
}()

// images returns what b itself runs, in the order of stock's.
func (b *build) images() []string {
	return []string{b.pause, b.coredns, b.metrics, b.storage, b.helper}
}

// module returns the version of the Kubernetes modules b is built from.
func (b *build) module() string {
	v, _, _ := strings.Cut(b.version, "+")
	return v + "-k3s1"
}

// replacer rewrites text of the release as b's.
func (b *build) replacer() *strings.Replacer {
	pairs := []string{
		stock.version, b.version, stock.commit, b.commit, stock.commit[:8], b.commit[:8], stock.date, b.date, stock.golang, b.golang,
		stock.containerd, b.containerd, stock.bundle, b.bundle,
	}
	if strings.HasSuffix(b.coredns, ":1.13.2") {
		pairs = append(pairs, "CoreDNS-1.14.4", "CoreDNS-1.13.2", "go1.26.3, 232d7ca", "go1.25.5, 0233f3e")
	}
	for i, old := range stock.images() {
		ref := b.images()[i]
		pairs = append(pairs, old, ref)
		if is, now := known()[[2]string{"arm64", fullRef(old)}], known()[[2]string{"riscv64", fullRef(ref)}]; old != ref && is.digest != "" {
			pairs = append(pairs, repoOf(old)+"@"+is.digest, repoOf(ref)+"@"+now.digest)
		}
	}
	return strings.NewReplacer(pairs...)
}

// repoOf returns ref without its tag.
func repoOf(ref string) string {
	repo, _, _ := strings.Cut(ref, ":")
	return repo
}

// bundled reports whether ref is an image k3s itself runs.
func (a *App) bundled(ref string) bool {
	full := fullRef(ref)
	return strings.HasPrefix(full, "docker.io/rancher/") ||
		slices.ContainsFunc(a.dist.images(), func(own string) bool { return fullRef(own) == full })
}

// published reports whether the image full names is made for the node's
// architecture. Of images that are not known it is assumed for the usual
// architectures, and of no other.
func (a *App) published(full string) bool {
	table := known()
	if table[[2]string{a.Arch, full}].digest != "" {
		return true
	}
	if table[[2]string{"amd64", full}].digest != "" {
		return false
	}
	if a.Arch == "amd64" || a.Arch == "arm64" {
		return true
	}
	repo := strings.TrimSuffix(full, full[strings.LastIndexByte(full, ':')+1:])
	for k := range table {
		if k[0] == a.Arch && strings.HasPrefix(k[1], repo) && strings.HasPrefix(repo, "docker.io/library/") {
			return true // another release of an official image
		}
	}
	return false
}
