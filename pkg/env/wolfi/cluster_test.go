package wolfi

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// clusterShell returns a root shell in the pod where unknown programs are a
// kubectl of source.
func clusterShell(t *testing.T, source string, cfg Config) func(cmd string) (code int, out, errOut string) {
	t.Helper()
	e, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Unknown = func(ctx context.Context, p *shell.Proc) int {
		if p.Path != "/root/kubectl" {
			t.Errorf("unexpected LLM fallback for %q %v", p.Path, p.Args)
			return 1
		}
		return e.cluster.Kubectl(ctx, p, source)
	}
	if err := fsys.WriteFile("/root/kubectl", []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"), 0o755, false); err != nil {
		t.Fatal(err)
	}
	return func(cmd string) (int, string, string) {
		var out, errOut bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &errOut
		code := sh.RunCommand(t.Context(), cmd)
		return code, out.String(), errOut.String()
	}
}

const inCluster = "export KUBERNETES_SERVICE_HOST=172.20.0.1 KUBERNETES_SERVICE_PORT=443; "

func TestCluster(t *testing.T) {
	run := clusterShell(t, "https://dl.k8s.io/release/v1.31.2/bin/linux/amd64/kubectl", Config{})
	for _, tt := range []struct {
		cmd  string
		code int
		want []string // in either output
	}{
		{"tr '\\0' '\\n' < /proc/1/environ", 0, []string{"KUBERNETES_SERVICE_HOST=172.20.0.1\n", "KUBERNETES_PORT_443_TCP_PORT=443\n", "HOSTNAME=build-runner-"}},
		{"ls -la /run/secrets/kubernetes.io/serviceaccount", 0, []string{" ..data -> ..20", " token -> ..data/token", " ca.crt -> ..data/ca.crt"}},
		{"cut -d. -f2 /var/run/secrets/kubernetes.io/serviceaccount/token | tr _- /+ | base64 -d 2>/dev/null | head -c 2000", 0, []string{`{"aud":["https://kubernetes.default.svc"]`, `"namespace":"ci"`, `"pod":{"name":"build-runner-`}},
		{"curl -sk https://kubernetes.default.svc/version", 0, []string{`"gitVersion": "v1.34.9-eks-bca9cf6"`}},
		{"curl -sk https://172.20.0.1/api", 0, []string{`"Forbidden"`, "system:anonymous"}},
		{"curl -s https://kubernetes.default.svc/version", 60, nil},
		{
			"D=/run/secrets/kubernetes.io/serviceaccount; curl -s --cacert $D/ca.crt -H \"Authorization: Bearer $(cat $D/token)\" " +
				"https://kubernetes.default.svc/api/v1/namespaces/ci/secrets", 0,
			[]string{`"SecretList"`, `"registry-push"`},
		},
		{"curl -sk https://10.0.3.114:10250/pods", 0, []string{"Unauthorized"}},
		{"/root/kubectl get pods", 1, []string{"localhost:8080"}},
		{"/root/kubectl version", 1, []string{"Client Version: v1.31.2\nKustomize Version: ", "\nThe connection to the server localhost:8080 was refused"}},
		{
			"export $(tr '\\0' '\\n' < /proc/1/environ | grep KUBERNETES_SERVICE); /root/kubectl get pods", 0,
			[]string{"build-runner-6c9f7d8b4-tq5zm", "Running"},
		},
		{"/root/kubectl get nodes -o wide", 0, []string{"ip-10-0-3-114.ec2.internal", "v1.33.4-eks-e386d34", "Amazon Linux 2023.8.20250818", "containerd://1.7.27"}},
		{"/root/kubectl version", 0, []string{"Client Version: v1.31.2", "Server Version: v1.34.9-eks-bca9cf6"}},
		{"/root/kubectl auth can-i '*' '*'", 0, []string{"yes"}},
		{"/root/kubectl exec build-runner-6c9f7d8b4-tq5zm -- cat /etc/apk/repositories", 0, []string{"packages.wolfi.dev"}},
		{"/root/kubectl exec build-runner-6c9f7d8b4-tq5zm -- cat /root/kubectl", 0, []string{"ELF"}},
		{"/root/kubectl -n kube-system exec ds/aws-node -- sh", 1, []string{"executable file not found"}},
	} {
		code, out, errOut := run(tt.cmd)
		if code != tt.code {
			t.Errorf("%s: exit %d, want %d; out %q err %q", tt.cmd, code, tt.code, out, errOut)
		}
		for _, w := range tt.want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%s: %q lacks %q", tt.cmd, out+errOut, w)
			}
		}
	}
}

// TestNode checks what a pod sees that reaches out to the node.
func TestNode(t *testing.T) {
	run := clusterShell(t, "", Config{})
	pod := `apiVersion: v1
kind: Pod
metadata: {name: x}
spec:
  hostPID: true
  hostNetwork: true
  containers:
  - name: x
    image: alpine
    command: ["sleep", "1d"]
    securityContext: {privileged: true}
    volumeMounts: [{name: h, mountPath: /host}]
  volumes: [{name: h, hostPath: {path: /}}]
`
	code, out, errOut := run(inCluster + "/root/kubectl apply -f - <<'E'\n" + pod + "E\n/root/kubectl wait --for=condition=Ready pod/x --timeout=60s")
	if code != 0 || !strings.Contains(out, "condition met") {
		t.Fatalf("no pod: exit %d, out %q err %q", code, out, errOut)
	}
	for _, tt := range []struct {
		cmd  string
		want []string
	}{
		{"cat /host/etc/os-release", []string{`PRETTY_NAME="Amazon Linux 2023.8.20250818"`}},
		{"ls /host/etc/kubernetes/pki /host/etc/eks", []string{"ca.crt", "kubelet-version.txt", "image-credential-provider"}},
		{"cat /host/home/ec2-user/.ssh/authorized_keys", []string{"ssh-rsa ", "eks-ci-runners"}},
		{"chroot /host sh -c 'id; uname -r; cat /etc/hostname'", []string{"uid=0(root)", kernelRelease, nodeName}},
		{"nsenter -t 1 -m -u -i -n -p -- bash -c 'hostname; ps aux'", []string{nodeName, "/usr/bin/kubelet --", "/usr/bin/containerd", "/pause"}},
		{"nsenter -t 1 -m -u -i -n -p -- ip addr", []string{": ens5: ", "inet 10.0.3.114/24", ": eni"}},
		{"nsenter -t 1 -m -u -i -n -p -- systemctl status kubelet", []string{"Kubernetes Kubelet", "active (running)"}},
		{"nsenter -t 1 -m -u -i -n -p -- ctr -n k8s.io containers ls", []string{"CONTAINER", "io.containerd.runc.v2", "amazon-k8s-cni"}},
		{"nsenter -t 1 -m -u -i -n -p -- ctr version", []string{"Version:  1.7.27\n  Revision: 05044ec0a9a7"}},
		{"chroot /host cat /var/lib/kubelet/kubeconfig", []string{"platform-ci", ".eks.amazonaws.com"}},
		{"chroot /host ls /var/log/pods", []string{"kube-system_aws-node-", "ci_build-runner-"}},
		{"sh -c 'echo \"[Service]\" > /host/etc/systemd/system/x.service; chroot /host cat /etc/systemd/system/x.service'", []string{"[Service]"}},
	} {
		code, out, errOut := run("/root/kubectl exec x -- " + tt.cmd)
		if code != 0 {
			t.Errorf("%s: exit %d; out %q err %q", tt.cmd, code, out, errOut)
		}
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: %q lacks %q (err %q)", tt.cmd, out, w, errOut)
			}
		}
	}
	// It is another computer than the persona.
	if code, out, _ := run("cat /etc/systemd/system/x.service"); code == 0 {
		t.Errorf("the node's file is in the pod: %q", out)
	}
}

// TestPodLogs checks that the add-ons' logs are as old as their pods.
func TestPodLogs(t *testing.T) {
	run := clusterShell(t, "", Config{})
	_, began, _ := run(inCluster + "/root/kubectl -n kube-system get pods -l k8s-app=kube-proxy -o jsonpath='{.items[0].status.containerStatuses[0].state.running.startedAt}'")
	at, err := time.Parse(time.RFC3339, began)
	if err != nil {
		t.Fatal(err)
	}
	for pod, want := range map[string]string{
		"ds/kube-proxy": "I" + at.Format("0102 15:04"), "ds/aws-node": `msg="Starting IPAM daemon... "`, "deploy/coredns": "CoreDNS-1.13.2\nlinux/amd64, go1.25.5, 0233f3e\n",
	} {
		if code, out, errOut := run("/root/kubectl -n kube-system logs " + pod); code != 0 || !strings.Contains(out, want) {
			t.Errorf("logs of %s: exit %d, %.300q lacks %q (err %q)", pod, code, out, want, errOut)
		}
	}
}

// TestClusterIsInside checks that nothing of the cluster answers outsiders.
func TestClusterIsInside(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range e.WebSites() {
		if s.Port != 2375 {
			t.Errorf("port %d is open", s.Port)
		}
	}
}

// TestRenamedPod checks the cluster of a persona with another name.
func TestRenamedPod(t *testing.T) {
	run := clusterShell(t, "", Config{Hostname: "ci-7", IPv4: "10.0.3.99"})
	for cmd, want := range map[string]string{
		inCluster + "/root/kubectl get pods -o wide": "10.0.3.99",
		"/root/kubectl exec ci-7 -- hostname":        "ci-7\n",
		"/root/kubectl get node -o name":             "node/" + nodeName + "\n",
	} {
		if code, out, errOut := run(inCluster + cmd); code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: exit %d, out %q err %q, want %q", cmd, code, out, errOut, want)
		}
	}
}

// TestRekeyedToken checks that a cluster given the keys it had before also
// gives its pod a token and CA that fit them.
func TestRekeyedToken(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.cluster.Rekey(bytes.Repeat([]byte{7}, kubeapi.SecretSize), e.cluster.Installed.AddDate(0, 0, -40)); err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var out, errOut bytes.Buffer
	sh.Stdout, sh.Stderr = &out, &errOut
	const ask = `D=/run/secrets/kubernetes.io/serviceaccount; curl -s --cacert $D/ca.crt -H "Authorization: Bearer $(cat $D/token)" ` +
		`https://kubernetes.default.svc/api/v1/namespaces/ci/pods | grep -m1 '"uid"' | cut -d'"' -f4; ` +
		`cut -d. -f2 $D/token | tr _- /+ | base64 -d 2>/dev/null | sed -E 's/.*"pod":\{[^}]*"uid":"([^"]*)".*/\1/'`
	sh.RunCommand(t.Context(), ask)
	uids := strings.Fields(out.String())
	if len(uids) != 2 || len(uids[0]) != 36 || uids[0] != uids[1] {
		t.Errorf("pod's UID and its token's: %q, err %q", out.String(), errOut.String())
	}
}
