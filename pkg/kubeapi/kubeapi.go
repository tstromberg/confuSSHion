// Package kubeapi simulates a single-node k3s cluster whose API server and
// kubelet accept anonymous requests, as an admin who sets anonymous-auth and
// binds system:anonymous to cluster-admin leaves it. Worms that find such a
// cluster deploy pods, usually privileged or with the host's file system
// mounted, or exec into running ones, to start their droppers.
//
// The API's documents, types and default objects are those of a real server
// of the same release; see hacks/kubeschema. A pod's command runs in the
// persona's shell, as root, so whatever it fetches is captured as an SSH
// session's downloads are, and its image is reported for analysis.
//
// What a client changes is kept in memory for its address, bounded, over the
// cluster's own objects, which every client shares.
package kubeapi

import (
	"context"
	"crypto/rand"
	_ "embed" // for the table of images
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// The ports k3s listens on for other hosts.
const (
	Port        = 6443
	KubeletPort = 10250
)

// Protocol is what requests to the cluster are recorded as.
const Protocol = "kubernetes"

// SecretSize is how many bytes Rekey needs.
const SecretSize = 32

const (
	maxClients = 1024
	maxObjects = 512  // of one client's, including what controllers made
	maxTotal   = 8192 // of every client's
	maxOutput  = 16 << 10
	clientTTL  = 24 * time.Hour
)

// Install describes the cluster a persona runs.
type Install struct {
	Installed time.Time // when k3s was first started
	Started   time.Time // when its service last started
	Hostname  string
	IP        string // the node's address
	OS        string // PRETTY_NAME from os-release
	Kernel    string // uname -r
	Arch      string // amd64, arm64, riscv64 or loong64
	MachineID string // /etc/machine-id, if the persona has one
	Bin       string // k3s's path; defaults to /usr/local/bin/k3s
	Workloads string // YAML manifests of what the admin has deployed
	MemTotal  int64  // bytes
	DiskKB    int64  // size of the root file system
	NCPU      int
	PID       int // the k3s server's; its children's follow
	// View builds what a container of a pod has; without it, commands run on
	// the node itself.
	View func(host *vfs.FS, cfg *env.ContainerConfig) *env.ContainerView
	// Fetch downloads what the host's own kubectl is given the URL of.
	Fetch func(ctx context.Context, fsys *vfs.FS, u *url.URL) (code int, body []byte, err error)
	// EKS, if set, makes the cluster Amazon's, and the persona a pod of it.
	EKS      *EKS
	NoScript bool // installed from a package, without k3s's own install script
}

// App is one simulated cluster.
type App struct {
	Install

	rel     *release
	dist    *build            // what the cluster runs
	own     *strings.Replacer // makes the release's text the build's
	metrics func() []byte     // personalized once, being five megabytes
	keys    *keyring
	base    map[key]object // nil until first needed
	clients map[string]*client
	layers  []layer              // most recently used first
	nodes   map[string]*vfs.Node // the files Seed made from the keys
	tokens  map[string]podToken  // by pod UID
	images  []image              // besides k3s's own
	// logNames are /var/log's entries.
	logNames []string
	mu       sync.Mutex
}

// kubelet answers on the kubelet's port.
type kubelet struct{ *App }

// New returns the cluster described by in, with keys of its own that last
// until Rekey.
func New(in *Install) (*App, error) {
	load, b := loadK3s, builds[in.Arch]
	if in.EKS != nil {
		load, b = loadEKS, &eksBuild
	}
	if b == nil {
		return nil, fmt.Errorf("no k3s for %q", in.Arch)
	}
	rel, err := load()
	if err != nil {
		return nil, fmt.Errorf("release data: %w", err)
	}
	a := &App{Install: *in, rel: rel, dist: b, clients: map[string]*client{}, nodes: map[string]*vfs.Node{}}
	if a.EKS == nil {
		a.own = b.replacer() // otherwise it takes the cluster's keys
	}
	if a.Bin == "" {
		a.Bin = "/usr/local/bin/k3s"
	}
	served := "kubelet/metrics.txt" // k3s is the API server and the kubelet at once
	if a.EKS != nil {
		served = "apiserver.txt"
	}
	a.metrics = sync.OnceValue(func() []byte { return []byte(a.personalize(string(rel.read(served)))) })
	secret := make([]byte, SecretSize)
	rand.Read(secret)
	return a, a.Rekey(secret, a.Installed)
}

// Rekey replaces the cluster's keys with those that follow from secret and
// from when it was installed, so it can present the same certificates after a
// restart. It is for before the cluster is served.
func (a *App) Rekey(secret []byte, installed time.Time) error {
	if len(secret) != SecretSize {
		return fmt.Errorf("cluster secret is %d bytes, want %d", len(secret), SecretSize)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Installed = installed
	keys, err := a.newKeyring(secret)
	if err != nil {
		return err
	}
	a.keys, a.base = keys, nil
	clear(a.clients)
	clear(a.tokens)
	if a.EKS != nil {
		a.own = strings.NewReplacer(a.eksNames()...)
		return nil
	}
	a.writeKeyFiles()
	return nil
}

// Sites returns the cluster's listeners.
func (a *App) Sites() []webapp.Site {
	return []webapp.Site{{App: a, Port: Port, TLS: true}, {App: kubelet{a}, Port: KubeletPort, TLS: true}}
}

// RequestProtocol implements webapp.ProtocolNamer.
func (*App) RequestProtocol() string { return Protocol }

// image is a container image the node holds.
type image struct {
	repo   string // with its registry, such as docker.io/library/alpine
	tag    string
	digest string
	id     string
	size   int64
	docker bool // its index is in Docker's format rather than OCI's
	// platforms it is made for, separated by commas.
	platforms string
}

//go:embed images.tsv
var imageTable string

// known returns what containerd has for common images, by architecture and
// name.
var known = sync.OnceValue(func() map[[2]string]image {
	out := map[[2]string]image{}
	for line := range strings.Lines(imageTable) {
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		size, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil {
			panic("kubeapi: images.tsv: " + err.Error()) // it is part of the program
		}
		out[[2]string{f[0], f[1]}] = image{digest: f[2], id: f[3], size: size, docker: f[5] == "docker", platforms: f[6]}
	}
	return out
})

// fullRef returns ref with the registry and tag containerd fills in.
func fullRef(ref string) string {
	ref = dockerapi.NormalizeRef(ref)
	host, rest, ok := strings.Cut(ref, "/")
	switch {
	case !ok:
		return "docker.io/library/" + ref
	case strings.ContainsAny(host, ".:") || host == "localhost":
		return ref
	default:
		return "docker.io/" + host + "/" + rest
	}
}

// resolve returns the image ref names. What the registry would answer for
// one it does not know is made up, but always the same.
func (a *App) resolve(ref string) image {
	full := fullRef(ref)
	im := known()[[2]string{a.Arch, full}]
	repo, digest, pinned := strings.Cut(full, "@")
	if i := strings.LastIndexByte(repo, ':'); i > strings.LastIndexByte(repo, '/') {
		im.tag = repo[i+1:]
		repo = repo[:i]
	}
	im.repo = repo
	if im.digest == "" {
		h := hashText("image|" + full)
		im.digest, im.id = "sha256:"+h, "sha256:"+hashText("config|"+full)
		im.platforms = "linux/386,linux/amd64,linux/arm/v7,linux/arm64/v8,linux/ppc64le,linux/s390x"
		if a.Arch == "riscv64" || a.Arch == "loong64" {
			im.platforms = "linux/" + a.Arch
		}
		im.size = 9_000_000 + int64(h[0])*int64(h[1])*9_301 + int64(h[2])*211
	}
	if pinned {
		im.digest = digest
	}
	return im
}

// shellless are images without a shell or the usual programs.
func shellless(ref string) bool {
	switch base := path.Base(strings.SplitN(fullRef(ref), ":", 2)[0]); base {
	case "mirrored-coredns-coredns", "mirrored-metrics-server", "mirrored-pause", "local-path-provisioner", "pause", "coredns", "metrics-server",
		"kube-proxy", "amazon-k8s-cni", "aws-network-policy-agent":
		return true
	default:
		return false
	}
}
