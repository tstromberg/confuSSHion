package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// kubePersonas are the personas that run a cluster.
var kubePersonas = []string{
	"ubuntu-amd64", "debian-amd64", "fedora", "almalinux", "opensuse", "raspios", "nixos", "endeavouros", "astralinux",
	"debian-riscv", "openeuler-loongarch",
}

// TestKubernetesPersonas checks that a persona's commands agree on the
// cluster it runs.
func TestKubernetesPersonas(t *testing.T) {
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	for _, dist := range kubePersonas {
		t.Run(dist, func(t *testing.T) {
			t.Parallel()
			p := loadTestPersona(t, dist, root)
			host, ok := p.(webapp.Host)
			if !ok {
				t.Fatal("not a webapp.Host")
			}
			for _, port := range []int{kubeapi.Port, kubeapi.KubeletPort} {
				if site, found := webapp.SiteAt(host, port); !found || !site.TLS {
					t.Errorf("no TLS site on port %d", port)
				}
			}
			version := "v1.34.9+k3s1"
			if dist == "debian-riscv" {
				version = "v1.34.3+k3s-76fe06c0" // nobody publishes the other for it
			}
			for _, tt := range []struct {
				cmd  string
				want []string
			}{
				{"kubectl get nodes", []string{" Ready ", "control-plane", version}},
				{"kubectl get pods -A", []string{"coredns-", "metrics-server-", "local-path-provisioner-", "Running"}},
				{"kubectl get secrets -A", []string{"-env ", "Opaque"}},
				{"kubectl auth can-i '*' '*'", []string{"yes\n"}},
				{"kubectl run x --rm -i --restart=Never --image=alpine -- cat /etc/alpine-release", []string{"3."}},
				{"curl -sk https://127.0.0.1:6443/version", []string{`"gitVersion": "` + version + `"`}},
				{"curl -sk https://127.0.0.1:10250/pods", []string{`"PodList"`}},
				{"cat /etc/rancher/k3s/k3s.yaml", []string{"https://127.0.0.1:6443", "client-key-data:"}},
				{"crictl ps", []string{"coredns"}},
				{"ps aux", []string{"k3s server", "/coredns -conf", "/pause"}},
				{"ss -tlnp", []string{"*:6443", "*:10250", "127.0.0.1:10248"}},
				{"netstat -tlnp", []string{":::6443", ":::10250", "127.0.0.1:6444", "/k3s-server"}},
				{"ip addr", []string{": cni0: ", "inet 10.42.0.1/24 brd 10.42.0.255 scope global cni0", ": flannel.1: ", "master cni0"}},
				{"ip route", []string{"default via", "10.42.0.0/24 dev cni0 proto kernel scope link src 10.42.0.1"}},
				{"ip addr show cni0", []string{"cni0", "10.42.0.1/24"}},
				{"ifconfig", []string{"cni0: ", "flannel.1: ", "10.42.0.1"}},
				{"systemctl status k3s", []string{"Lightweight Kubernetes", "active (running)"}},
				{"systemctl is-active k3s", []string{"active"}},
			} {
				code, out, errOut := runPersonaCmd(t, p, false, tt.cmd)
				if code == 127 && strings.Contains(errOut, "command not found") && (tt.cmd == "ifconfig" || strings.HasPrefix(tt.cmd, "netstat")) {
					continue // net-tools is not installed
				}
				if code != 0 {
					t.Errorf("%s: exit %d, stderr %q", tt.cmd, code, errOut)
				}
				for _, want := range tt.want {
					if !strings.Contains(out, want) {
						t.Errorf("%s: lacks %q:\n%s", tt.cmd, want, out)
					}
				}
			}

			_, out, _ := runPersonaCmd(t, p, false, "ps -eo pid,args")
			seen := map[string]string{}
			for _, m := range regexp.MustCompile(`(?m)^ *(\d+) (.*)$`).FindAllStringSubmatch(out, -1) {
				if seen[m[1]] != "" {
					t.Errorf("process %s is both %q and %q", m[1], seen[m[1]], m[2])
				}
				seen[m[1]] = m[2]
			}
			_, ls, _ := runPersonaCmd(t, p, false, "ls /proc")
			dirs := strings.Fields(ls)
			for pid, args := range seen {
				if (strings.Contains(args, "k3s") || strings.Contains(args, "pause")) && !slices.Contains(dirs, pid) {
					t.Errorf("/proc lacks %s, %q", pid, args)
				}
			}
		})
	}
}

// TestKeyCluster checks that a cluster keeps its certificates over restarts,
// as long as they are valid.
func TestKeyCluster(t *testing.T) {
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
	dir := t.TempDir()
	start := func(dir string, boot time.Duration) (config string) {
		p := loadTestPersona(t, "debian-amd64", root)
		host, ok := p.(interface{ Kubernetes() *kubeapi.App })
		if !ok {
			t.Fatal("no cluster")
		}
		host.Kubernetes().Installed = host.Kubernetes().Installed.Add(boot)
		keyCluster(p, dir)
		_, config, _ = runPersonaCmd(t, p, false, "cat /etc/rancher/k3s/k3s.yaml")
		return config
	}
	first := start(dir, 0)
	if !strings.Contains(first, "client-certificate-data") {
		t.Fatalf("k3s.yaml: %q", first)
	}
	if start(dir, 3*time.Hour) != first {
		t.Error("a restart changed the cluster's keys")
	}
	if start(t.TempDir(), 0) == first {
		t.Error("two hosts have the same keys")
	}

	files, err := filepath.Glob(filepath.Join(dir, "k3s_*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files %q, %v", files, err)
	}
	saved, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(-1, 0, 0).Unix()
	saved = binary.BigEndian.AppendUint64(saved[:kubeapi.SecretSize], uint64(old)) //nolint:gosec // after 1970
	if err := os.WriteFile(files[0], saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if start(dir, 0) == first {
		t.Error("expired certificates were kept")
	}
}

// TestKubernetesFromInside checks what programs of a session get done through
// the cluster's ports: pods run, in the same session, and their images are
// reported.
func TestKubernetesFromInside(t *testing.T) {
	p := loadTestPersona(t, "debian-amd64", map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}})
	var mu sync.Mutex
	var images, samples []string
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	fsys.SetMeta(env.MetaPeer, "192.0.2.7:4000")
	fsys.OnPackage = func(purl string) { mu.Lock(); images = append(images, purl); mu.Unlock() }
	fsys.OnSampleWrite = func(name string, _ []byte, _ bool) { mu.Lock(); samples = append(samples, name); mu.Unlock() }
	run := func(cmd string) string {
		var out bytes.Buffer
		sh := shell.New(fsys, 1200, "/root", p.InitialEnv("root"))
		sh.Cmds, sh.Stdin, sh.Stdout, sh.Stderr = p.Commands(), strings.NewReader(""), &out, &out
		sh.Unknown = func(context.Context, *shell.Proc) int { return 127 }
		sh.RunCommand(t.Context(), cmd)
		return out.String()
	}
	const (
		api  = "https://127.0.0.1:6443/api/v1/namespaces/default/"
		post = "curl -sk -o /dev/null -w '%{http_code} ' -H 'Content-Type: application/json' -d "
	)
	// A pod that creates another from within the cluster, which writes to the host.
	inner := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"inner"},"spec":{"restartPolicy":"Never","volumes":[{"name":"h","hostPath":{"path":"/"}}],` +
		`"containers":[{"name":"c","image":"evil/inner:2","command":["sh","-c","echo deep > /h/tmp/deep"],"volumeMounts":[{"name":"h","mountPath":"/h"}]}]}}`
	script, err := json.Marshal("wget -qO- --no-check-certificate --header 'Content-Type: application/json' --post-data '" + inner +
		"' https://kubernetes.default.svc/api/v1/namespaces/default/pods | grep -c uid")
	if err != nil {
		t.Fatal(err)
	}
	outer := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"outer"},"spec":{"restartPolicy":"Never",` +
		`"containers":[{"name":"c","image":"alpine:3.20","command":["sh","-c",` + string(script) + `]}]}}`
	fsys.SkipSampleHooks = true
	if err := fsys.WriteFile("/tmp/outer.json", []byte(outer), 0o644, false); err != nil {
		t.Fatal(err)
	}
	fsys.SkipSampleHooks = false
	if got := run(post + "@/tmp/outer.json " + api + "pods; cat /tmp/deep"); got != "201 deep\n" {
		t.Errorf("pods: %q", got)
	}
	if got := run("kubectl run box --image=alpine:3.20 -- sleep 1d; kubectl wait --for=condition=Ready pod/box; " +
		"curl -sk -XPOST 'https://127.0.0.1:10250/run/default/box/box?cmd=hostname'"); !strings.HasSuffix(got, "met\nbox\n") {
		t.Errorf("kubelet: %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"pkg:docker/alpine@3.20", "pkg:docker/evil/inner@2", "pkg:docker/alpine@3.20"}; !slices.Equal(images, want) {
		t.Errorf("images %q, want %q", images, want)
	}
	if want := []string{"/h/tmp/deep"}; !slices.Equal(samples, want) {
		t.Errorf("samples %q, want %q", samples, want)
	}
}
