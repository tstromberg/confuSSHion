package shell

import "testing"

// TestExecDescriptorOutlivesCompound opens a descriptor with exec inside a
// compound command, which the rest of the script goes on to use.
func TestExecDescriptorOutlivesCompound(t *testing.T) {
	for _, script := range []string{
		"if true; then exec 6>/tmp/o; fi; echo kept >&6; cat /tmp/o",
		"{ exec 6>/tmp/o; }; echo kept >&6; cat /tmp/o",
		"{ exec 6>/tmp/o; } 2>/dev/null; echo kept >&6; exec 6>&-; cat /tmp/o",
	} {
		sh, out, errOut := newTestShell(t)
		if status := sh.RunCommand(t.Context(), script); status != 0 || out.String() != "kept\n" {
			t.Errorf("%s: status %d, printed %q and %q", script, status, out, errOut)
		}
	}
}

// TestBourneCd has both Bourne shells change to a directory by its whole name
// and by one relative to where they are.
func TestBourneCd(t *testing.T) {
	for _, d := range []Dialect{DialectV7, DialectSVR4} {
		sh, _, errOut := newTestShell(t)
		sh.Dialect = d
		for _, dir := range []string{"/tmp/a", "/tmp/a/b"} {
			if err := sh.FS.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, step := range []struct{ to, want string }{{"/tmp/a", "/tmp/a"}, {"b", "/tmp/a/b"}, {"..", "/tmp/a"}} {
			sh.RunCommand(t.Context(), "cd "+step.to)
			if sh.Dir != step.want {
				t.Errorf("dialect %v: cd %s went to %s, want %s (printed %q)", d, step.to, sh.Dir, step.want, errOut)
			}
		}
	}
}

// TestBusyBoxKeepsGoingAfterUnknownOption has ash refuse `set +o history`,
// with which bots start, and run what follows.
func TestBusyBoxKeepsGoingAfterUnknownOption(t *testing.T) {
	sh, out, errOut := newTestShell(t)
	sh.Dialect = DialectBusyBox
	sh.RunCommand(t.Context(), "set +o nonsense; echo $?")
	if out.String() != "1\n" {
		t.Errorf("printed %q and %q", out, errOut)
	}
}
