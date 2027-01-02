package holodeck

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestDownloadedKubectl checks that the cluster of a persona answers a
// kubectl brought along, whatever its name, and no other program.
func TestDownloadedKubectl(t *testing.T) {
	e, err := wolfi.New(nil, wolfi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := &Holodeck{}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var out, errOut bytes.Buffer
	sh.Stdout, sh.Stderr = &out, &errOut
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 9) + "\x02\x00\x3e\x00\x01\x00\x00\x00" + strings.Repeat("\x00", 40)
	for name, info := range map[string]string{
		"/tmp/k":    "path\tk8s.io/kubernetes/cmd/kubectl\nmod\tk8s.io/kubernetes\tv1.35.1\t\n",
		"/tmp/helm": "path\thelm.sh/helm/v3/cmd/helm\ndep\tk8s.io/kubectl\tv0.34.1\t\n",
	} {
		if err := fsys.WriteFile(name, []byte(elf+info), 0o755, false); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		p := &shell.Proc{Sh: sh, Path: name, Args: []string{name, "version"}, Env: map[string]string{"KUBERNETES_SERVICE_HOST": "172.20.0.1", "KUBERNETES_SERVICE_PORT": "443"}, Stdout: &out, Stderr: &errOut, Stdin: strings.NewReader("")}
		var calls atomic.Int32
		code := h.handleUnknownProgramEnv(t.Context(), nil, p, &calls, e)
		got := strings.Contains(out.String(), "Client Version: v1.35.1\n") && strings.Contains(out.String(), "Server Version: v1.34.9-eks-")
		if got != (name == "/tmp/k") {
			t.Errorf("%s: exit %d, out %q err %q", name, code, out.String(), errOut.String())
		}
	}
}
