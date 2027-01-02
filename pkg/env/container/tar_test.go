package container

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestTar compares BusyBox's and GNU's tar with a session recorded in pods of
// a real cluster, save for figures, alignment and the order of directories.
func TestTar(t *testing.T) {
	raw, err := os.ReadFile("testdata/tar.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split("\n"+string(raw), "\n### ")[1:] {
		image, session, _ := strings.Cut(part, "\n")
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			host, m := testMachine(t)
			cfg := &env.ContainerConfig{
				Image: image, Hostname: "p25", Pod: true, Exec: true, Layer: vfs.NewOverlay(nil),
				Argv: []string{"sleep", "3000"},
			}
			script := ""
			for _, step := range strings.Split("\n"+session, "\n$ ")[1:] {
				cmd, want, _ := strings.Cut(step, "\n")
				got, status := run(t, host, cfg, m, script+cmd)
				if script == "" {
					script = "cd /w; "
				}
				if strings.Contains(cmd, "cd /tmp") {
					script = "cd /tmp; "
				}
				got += fmt.Sprintf("[%d]", status)
				norm := func(s string) string {
					lines := strings.Split(strings.TrimSpace(blanks.ReplaceAllString(s, " ")), "\n")
					for i, line := range lines {
						if strings.Count(line, ":") > 0 || strings.Contains(line, "multi-call") { // a time of day
							lines[i] = digits.ReplaceAllString(line, "N")
						}
					}
					slices.Sort(lines)
					return strings.Join(lines, "\n")
				}
				if g, w := norm(got), norm(want); g != w {
					t.Errorf("%s:\n--- got\n%s\n--- want\n%s", cmd, g, w)
				}
			}
		})
	}
}
