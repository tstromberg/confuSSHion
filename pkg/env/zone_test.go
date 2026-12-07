package env

import (
	"io/fs"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestSystemdAgo(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{10 * day, "1 week 3 days ago"}, // as uruk-hai prints it
		{18*day + 5*time.Hour, "2 weeks 4 days ago"},
		{41*day + 6*time.Hour, "1 month 10 days ago"},
		{400 * day, "1 year 1 month ago"},
		{3 * day, "3 days ago"},
		{30 * time.Hour, "1 day 6h ago"},
		{7 * time.Hour, "7h ago"},
		{90 * time.Minute, "1h 30min ago"},
		{12 * time.Minute, "12min ago"},
		{90 * time.Second, "1min 30s ago"},
		{9 * time.Second, "9s ago"},
		{0, "now"},
	} {
		if got := systemdAgo(tc.d); got != tc.want {
			t.Errorf("systemdAgo(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestLocalZone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nodes map[string]*vfs.Node
		env   map[string]string
		want  string
	}{
		{"none", nil, nil, "UTC"},
		{"symlink", map[string]*vfs.Node{"/etc/localtime": {Mode: fs.ModeSymlink | 0o777, Target: "../usr/share/zoneinfo/Asia/Shanghai"}}, nil, "Asia/Shanghai"},
		{"EL6 copy", map[string]*vfs.Node{"/etc/sysconfig/clock": {Mode: 0o644, Data: []byte("ZONE=\"Asia/Pyongyang\"\nUTC=true\n")}}, nil, "Asia/Pyongyang"},
		{"debian", map[string]*vfs.Node{"/etc/timezone": {Mode: 0o644, Data: []byte("Europe/Moscow\n")}}, nil, "Europe/Moscow"},
		{"TZ wins", map[string]*vfs.Node{"/etc/timezone": {Mode: 0o644, Data: []byte("Europe/Moscow\n")}}, map[string]string{"TZ": ":UTC"}, "UTC"},
	} {
		nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755}, "/etc": {Mode: fs.ModeDir | 0o755}, "/etc/sysconfig": {Mode: fs.ModeDir | 0o755}}
		for p, n := range tc.nodes {
			n.Size = int64(len(n.Data))
			nodes[p] = n
		}
		base, err := vfs.NewBase(nodes)
		if err != nil {
			t.Fatal(err)
		}
		sh := shell.New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 1, "/", nil)
		if got := LocalZone(&shell.Proc{Sh: sh, Env: tc.env}).String(); got != tc.want {
			t.Errorf("%s: LocalZone() = %q, want %q", tc.name, got, tc.want)
		}
	}
}
