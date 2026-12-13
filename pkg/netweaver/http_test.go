package netweaver

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestMetadataUploadAndVisitorIsolatedWebshell(t *testing.T) {
	app := New()
	jsp := `<%@ page import="java.io.*" %><% Runtime.getRuntime().exec(request.getParameter("x")); %>`
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "helper.jsp")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(jsp))
	_ = form.Close()

	var artifacts []webapp.Artifact
	var methods, commands []string
	upload := httptest.NewRequest(http.MethodPost, metadataPath+"?CONTENTTYPE=MODEL&CLIENT=1", &body)
	upload.Header.Set("Content-Type", form.FormDataContentType())
	upload.RemoteAddr = "198.51.100.8:4000"
	upload = webapp.WithArtifactRecorder(upload, func(a webapp.Artifact) { artifacts = append(artifacts, a) })
	resp := app.Respond(upload, body.Bytes(), func(method, _, cmd string) (string, string) {
		methods, commands = append(methods, method), append(commands, cmd)
		return "", ""
	})
	if resp.Status != http.StatusOK || len(artifacts) != 1 || artifacts[0].Name != "helper.jsp" {
		t.Fatalf("upload => status=%d artifacts=%+v", resp.Status, artifacts)
	}

	shellReq := httptest.NewRequest(http.MethodGet, "/irj/helper.jsp?x=id", http.NoBody)
	shellReq.RemoteAddr = upload.RemoteAddr
	if !app.Handles(shellReq) {
		t.Fatal("uploaded shell was not recognized")
	}
	resp = app.Respond(shellReq, nil, func(method, user, cmd string) (string, string) {
		methods, commands = append(methods, method), append(commands, cmd)
		if user != "nw1adm" {
			t.Errorf("user = %q", user)
		}
		return "uid=1001(nw1adm)\n", ""
	})
	if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "uid=1001") || commands[len(commands)-1] != "id" {
		t.Fatalf("shell => status=%d body=%q methods=%v commands=%v", resp.Status, resp.Body, methods, commands)
	}

	other := httptest.NewRequest(http.MethodGet, "/irj/helper.jsp?x=id", http.NoBody)
	other.RemoteAddr = "198.51.100.9:4000"
	if app.Handles(other) {
		t.Fatal("uploaded shell leaked across visitors")
	}
}

func TestMetadataProbe(t *testing.T) {
	app := New()
	req := httptest.NewRequest(http.MethodGet, metadataPath, http.NoBody)
	if !app.Handles(req) {
		t.Fatal("metadata probe not handled")
	}
	resp := app.Respond(req, nil, func(method, _, _ string) (string, string) {
		if method != "sap-netweaver-probe" {
			t.Errorf("method = %q", method)
		}
		return "", ""
	})
	if resp.Status != http.StatusOK || !strings.Contains(resp.Header.Get("Server"), "SAP NetWeaver") {
		t.Fatalf("probe => %d %v", resp.Status, resp.Header)
	}
}
