package holodeck

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// TestVBSystemPrompt checks that VB.NET page code gets IIS's runtime and the
// response-body guidance, and Node.js code keeps its own.
func TestVBSystemPrompt(t *testing.T) {
	h := &Holodeck{}
	vb := h.buildJSSystemPrompt(nil, &webapp.JSEvalRequest{Language: webapp.LanguageVB}, "app-srv01", "DefaultAppPool", `C:\inetpub\wwwroot`, "x64", "win32")
	if !strings.Contains(vb, `IIS APPPOOL\DefaultAppPool`) || !strings.Contains(vb, llmVBGuidance) || strings.Contains(vb, "Node.js") {
		t.Errorf("VB prompt:\n%s", vb)
	}
	js := h.buildJSSystemPrompt(nil, &webapp.JSEvalRequest{}, "web-01", "www-data", "/srv/app", "x64", "linux")
	if !strings.Contains(js, llmJSGuidance) || strings.Contains(js, "IIS") {
		t.Errorf("JS prompt:\n%s", js)
	}
}
