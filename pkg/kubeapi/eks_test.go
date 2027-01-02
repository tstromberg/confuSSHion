package kubeapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const eksWorkloads = `apiVersion: v1
kind: Namespace
metadata:
  name: ci
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: build-runner
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: build-runner
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- kind: ServiceAccount
  name: build-runner
  namespace: ci
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: build-runner
  namespace: ci
spec:
  selector:
    matchLabels:
      app: build-runner
  template:
    metadata:
      labels:
        app: build-runner
    spec:
      serviceAccountName: build-runner
      containers:
      - name: runner
        image: cgr.dev/chainguard/wolfi-base:latest
        command: ["/usr/sbin/sshd", "-D", "-e"]
`

func eksApp(t *testing.T) *App {
	t.Helper()
	started := time.Now().UTC().Add(-48 * time.Hour)
	a, err := New(&Install{
		Hostname: "ip-10-0-3-114.ec2.internal", IP: "10.0.3.114", Installed: started.Add(-90 * 24 * time.Hour), Started: started,
		Kernel: "6.12.40-63.114.amzn2023.x86_64", OS: "Amazon Linux 2023.8.20250818", MemTotal: 15896744 << 10, NCPU: 4, Arch: "amd64",
		DiskKB: 83873772, Workloads: eksWorkloads, EKS: &EKS{
			Pod: "build-runner-6c9f7d8b4-tq5zm", Namespace: "ci", PodIP: "10.0.3.27", Region: "us-east-1", Zone: "us-east-1a", ZoneID: "use1-az4",
			Name: "ci", Group: "default", Type: "m6i.xlarge",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ownToken is the persona's pod's.
func ownToken(t *testing.T, a *App) string {
	t.Helper()
	files, _, err := a.Pod()
	if err != nil {
		t.Fatal(err)
	}
	return string(files["token"].Gen())
}

// ask sends a request with the token of the persona's pod, unless anyone may.
func ask(t *testing.T, app webapp.App, method, path, token, body string) webapp.Response {
	t.Helper()
	r := httptest.NewRequest(method, "https://172.20.0.1"+path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.7:4000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return app.Respond(r, []byte(body), func(_, _, _ string) (string, string) { return "", "" })
}

func TestEKS(t *testing.T) {
	a := eksApp(t)
	token := ownToken(t, a)

	// Nothing anyone can read may tell of k3s, or of what is left to fill in.
	for _, r := range a.rel.resources {
		if strings.Contains(r.name, "/") || !strings.Contains(strings.Join(r.verbs, " "), "list") {
			continue
		}
		p := "/apis/" + r.apiVersion() + "/" + r.name
		if r.group == "" {
			p = "/api/" + r.version + "/" + r.name
		}
		resp := ask(t, a, http.MethodGet, p, token, "")
		if resp.Status != http.StatusOK {
			t.Errorf("GET %s = %d: %.300s", p, resp.Status, resp.Body)
		}
		checkOwn(t, p, string(resp.Body))
		if st := ask(t, a, http.MethodGet, p, "", "").Status; st != http.StatusForbidden {
			t.Errorf("anonymous GET %s = %d, want 403", p, st)
		}
	}
	for _, p := range []string{"/", "/version", "/apis", "/api", "/metrics", "/openapi/v2", "/openapi/v3", "/openapi/v3/apis/networking.k8s.aws/v1alpha1"} {
		resp := ask(t, a, http.MethodGet, p, token, "")
		if resp.Status != http.StatusOK {
			t.Errorf("GET %s = %d", p, resp.Status)
		}
		checkOwn(t, p, string(resp.Body))
	}

	var pod struct {
		Metadata struct{ Name, UID string }
		Status   struct{ Phase, PodIP, HostIP string }
	}
	resp := ask(t, a, http.MethodGet, "/api/v1/namespaces/ci/pods/build-runner-6c9f7d8b4-tq5zm", token, "")
	if err := json.Unmarshal(resp.Body, &pod); err != nil || pod.Status.Phase != "Running" || pod.Status.PodIP != "10.0.3.27" {
		t.Errorf("own pod = %.600s (%v)", resp.Body, err)
	}
}

func checkOwn(t *testing.T, where, body string) {
	t.Helper()
	for _, bad := range []string{"k3s", "cattle", "rancher", "10.42.", "10.43.", "flannel", "{{"} {
		if i := strings.Index(body, bad); i >= 0 && !strings.Contains(body[i:min(len(body), i+30)], "{{EC2PrivateDNSName") {
			t.Errorf("%s has %q: %.160s", where, bad, body[max(0, i-60):])
		}
	}
}

func TestEKSKubelet(t *testing.T) {
	a := eksApp(t)
	token := ownToken(t, a)
	for _, tt := range []struct {
		path, token, body string
		status            int
	}{
		{"/pods", "", "Unauthorized", http.StatusUnauthorized},
		{"/pods", "x.y.z", "Unauthorized", http.StatusUnauthorized},
		{"/pods", token, "build-runner-6c9f7d8b4-tq5zm", http.StatusOK},
		{"/configz", token, `"anonymous":{"enabled":false}`, http.StatusOK},
		{"/metrics", token, "v1.33.4-eks-e386d34", http.StatusOK},
		{"/metrics/cadvisor", token, "cadvisor_version_info", http.StatusOK},
		{"/stats/summary", token, "ip-10-0-3-114.ec2.internal", http.StatusOK},
	} {
		resp := ask(t, kubelet{a}, http.MethodGet, tt.path, tt.token, "")
		if resp.Status != tt.status || !strings.Contains(string(resp.Body), tt.body) {
			t.Errorf("GET %s = %d %.300s, want %d and %q", tt.path, resp.Status, resp.Body, tt.status, tt.body)
		}
		checkOwn(t, tt.path, string(resp.Body))
	}
}
