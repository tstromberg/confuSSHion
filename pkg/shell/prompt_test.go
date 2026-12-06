package shell

import (
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestConfiguredPromptEscapes(t *testing.T) {
	for _, user := range []string{"root", "operator"} {
		sh := New(&vfs.FS{User: user}, 1200, "/home/operator/work", map[string]string{"HOME": "/home/operator", "SHELL": "/bin/bash"})
		sh.PromptVersion = "4.4.23"
		sh.Params = []string{"sh"}
		sign := "$"
		if user == "root" {
			sign = "#"
		}
		if got := sh.expandPrompt(`\s-\v\$ `); got != "sh-4.4"+sign+" " {
			t.Errorf("user %s prompt %q", user, got)
		}
		if got := sh.expandPrompt(`\u:\w:\W:\V`); got != user+":~/work:work:4.4.23" {
			t.Errorf("expanded prompt %q", got)
		}
		if got := sh.expandPrompt(`$(touch /tmp/prompt)\q`); got != `$(touch /tmp/prompt)\q` {
			t.Errorf("unexpected substitution %q", got)
		}
	}
}
