package langflow

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestValidateCodeDecoratorProbe(t *testing.T) {
	body := `{"code":"@exec(\"raise Exception('abp_e79293e4f61')\")\ndef _f(): pass"}`
	req := httptest.NewRequest(http.MethodPost, validatePath, strings.NewReader(body))
	var artifacts []webapp.Artifact
	req = webapp.WithArtifactRecorder(req, func(a webapp.Artifact) { artifacts = append(artifacts, a) })
	var method, user, submitted string
	req = webapp.WithSubmissionRecorder(req, func(m, u, s string) { method, user, submitted = m, u, s })

	resp := (&App{}).Respond(req, []byte(body), nil)
	if resp.Status != http.StatusInternalServerError || !strings.Contains(string(resp.Body), "abp_e79293e4f61") {
		t.Fatalf("response = %d %q", resp.Status, resp.Body)
	}
	if method != validateMethod || user != "langflow" || !strings.Contains(submitted, "without evaluation") {
		t.Errorf("submission = (%q, %q, %q)", method, user, submitted)
	}
	if len(artifacts) != 1 || artifacts[0].Name != "langflow-validate.py" || !strings.Contains(string(artifacts[0].Data), "@exec") {
		t.Errorf("artifacts = %+v", artifacts)
	}
}

func TestValidateCodeRunsOnlyLiteralShellCall(t *testing.T) {
	body := `{"code":"@exec(\"import os; raise Exception(__import__('subprocess').check_output('echo lf-$((6*7))', shell=True).decode())\")\ndef _f(): pass"}`
	req := httptest.NewRequest(http.MethodPost, validatePath, strings.NewReader(body))
	var gotMethod, gotUser, gotCmd, gotEvidence string
	req = webapp.WithObservedRunner(req, func(method, user, cmd, evidence string) webapp.Result {
		gotMethod, gotUser, gotCmd, gotEvidence = method, user, cmd, evidence
		return webapp.Result{Stdout: "lf-42\n"}
	})

	resp := (&App{}).Respond(req, []byte(body), nil)
	if resp.Status != http.StatusInternalServerError || !strings.Contains(string(resp.Body), "lf-42") {
		t.Fatalf("response = %d %q", resp.Status, resp.Body)
	}
	if gotMethod != validateMethod || gotUser != "langflow" || gotCmd != "echo lf-$((6*7))" || gotEvidence == "" {
		t.Errorf("run = (%q, %q, %q, %q)", gotMethod, gotUser, gotCmd, gotEvidence)
	}
}
