package main

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// topProbe is a bot's check, seen against the IRIX persona on 2026-12-11,
// that top(1) runs: it looks for top by name, through which(1), and in the
// usual directories, then requires "top -b -n 1" to exit 0.
const topProbe = `sh -c 'printf '"'"'\n%s\n'"'"' '"'"'check_fed8ebce1a4ac260a2d52719a6adf8cf_begin'"'"'; sh -c '"'"' _filter_find_utility() {     _filter_name=$1;     shift;     if _filter_try "$_filter_name" "$@"; then return 0; fi;     _filter_resolved=$(which "$_filter_name" 2>/dev/null) || _filter_resolved=;     case "$_filter_resolved" in         /*)             if _filter_try "$_filter_resolved" "$@"; then return 0; fi             ;;     esac;     for _filter_dir in /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /bin /sbin; do         _filter_path=$_filter_dir/$_filter_name;         if [ "$_filter_path" = "$_filter_resolved" ]; then continue; fi;         if _filter_try "$_filter_path" "$@"; then return 0; fi;     done;     return 1; };  _filter_try() {     _filter_top_result=$(         {             LC_ALL=C "$@" </dev/null 2>&1;             _filter_top_exit=$?;             printf '"'"'"'"'"'"'"'"'\n%s:%s\n'"'"'"'"'"'"'"'"' '"'"'"'"'"'"'"'"'check_2555867da779e9e8fbe87e1964dbb6e9_top_status'"'"'"'"'"'"'"'"' "$_filter_top_exit";         } | {             _filter_top_lines=0;             while IFS= read -r _filter_line; do                 case "$_filter_line" in                     '"'"'"'"'"'"'"'"'check_2555867da779e9e8fbe87e1964dbb6e9_top_status'"'"'"'"'"'"'"'"':*) printf '"'"'"'"'"'"'"'"'%s\n'"'"'"'"'"'"'"'"' "$_filter_line" ;;                     *[bB][uU][fF][fF][eE][rR]*)                         if [ "$_filter_top_lines" -lt 4 ]; then                             printf '"'"'"'"'"'"'"'"'%.512s\n'"'"'"'"'"'"'"'"' "$_filter_line";                             _filter_top_lines=$((_filter_top_lines+1));                         fi;                         ;;                 esac;             done;         };     );     printf '"'"'"'"'"'"'"'"'%s\n'"'"'"'"'"'"'"'"' "$_filter_top_result";     case "$_filter_top_result" in         *'"'"'"'"'"'"'"'"'check_2555867da779e9e8fbe87e1964dbb6e9_top_status:0'"'"'"'"'"'"'"'"') return 0 ;;     esac;     return 1; }; if _filter_find_utility top -b -n 1; then     printf '"'"'"'"'"'"'"'"'%s\n'"'"'"'"'"'"'"'"' top-ok; else     printf '"'"'"'"'"'"'"'"'%s\n'"'"'"'"'"'"'"'"' top-failed;     exit 1; fi; '"'"'; _filter_status=$?; printf '"'"'\n%s:%s\n'"'"' '"'"'check_fed8ebce1a4ac260a2d52719a6adf8cf_end'"'"' "$_filter_status"' 2>&1`

// newProbeShell returns a root shell on dist with no LLM fallback.
func newProbeShell(t *testing.T, dist string) (*shell.Shell, *bytes.Buffer) {
	t.Helper()
	p, err := loadSyntheticPersona(dist, nil)
	if p == nil && err == nil {
		root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}
		p, err = buildTreePersona(dist, root, nil)
	}
	if err != nil || p == nil {
		t.Fatalf("persona %s: %v", dist, err)
	}
	initEnv := p.InitialEnv("root")
	fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 1200, "/", initEnv)
	sh.Cmds = p.Commands()
	if bp, ok := p.(env.BashProvider); ok {
		sh.SetBash(bp.Bash(), initEnv["SHELL"])
	}
	var out bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
	sh.Unknown = func(_ context.Context, pr *shell.Proc) int {
		t.Errorf("%s: unexpected LLM fallback for %s", dist, pr.Path)
		return 127
	}
	return sh, &out
}

// TestBotTopProbe checks the probe passes where the release ships a top
// that takes -b and fails elsewhere: macOS and Haiku top reject -b,
// DragonFly's root csh sends "2>&1" output to a file named 1, UnixWare's
// Bourne shell has no $( ), and the others ship no top.
func TestBotTopProbe(t *testing.T) {
	want := map[string]bool{
		"irix": true, "debian-amd64": true, "debian-riscv": true, "ubuntu-amd64": true, "endeavouros": true,
		"nixos": true, "fedora": true, "openeuler-loongarch": true, "opensuse-leap": true, "almalinux-ua": true,
		"astra-linux": true, "redstar": true, "openwrt": true, "freebsd-amd64": true, "freebsd-arm64": true,
		"openbsd-arm64": true, "netbsd-vax": true, "haiku": false, "unixware": false, "raspios": true, "hurd": true,
		"netlink-gpon": true, "hisilicon-dvr": true, "wolfi": true,
		"macos": false, "rhapsody": false, "nextstep": false, "aix": false, "ultrix": false, "dragonflybsd": false,
	}
	for dist, ok := range want {
		t.Run(dist, func(t *testing.T) {
			sh, out := newProbeShell(t, dist)
			sh.RunCommand(t.Context(), topProbe)
			if got := strings.Contains(out.String(), "\ntop-ok\n"); got != ok {
				t.Errorf("top probe passed=%v, want %v:\n%s", got, ok, out)
			}
		})
	}
}

// TestUnixtopProcessCount checks that unixtop's operand limits the rows:
// "top -b -n 1" is batch mode showing the single busiest process.
func TestUnixtopProcessCount(t *testing.T) {
	for _, dist := range []string{"irix", "freebsd-amd64", "openbsd-arm64", "netbsd-vax", "dragonflybsd", "unixware"} {
		t.Run(dist, func(t *testing.T) {
			sh, out := newProbeShell(t, dist)
			if code := sh.RunCommand(t.Context(), "top -b -n 1"); code != 0 {
				t.Fatalf("top -b -n 1 exit %d:\n%s", code, out)
			}
			_, procs, ok := strings.Cut(out.String(), " COMMAND\n")
			if !ok {
				t.Fatalf("no process header:\n%s", out)
			}
			if rows := strings.Count(strings.TrimRight(procs, "\n"), "\n") + 1; rows != 1 || !strings.HasSuffix(procs, "\n\n") {
				t.Errorf("want one row and a closing blank line, got %d rows:\n%s", rows, out)
			}
		})
	}
}
