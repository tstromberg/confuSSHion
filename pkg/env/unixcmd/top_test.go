package unixcmd

import (
	"testing"
	"time"
)

func TestTopCount(t *testing.T) {
	tests := []struct {
		args []string
		want int
	}{
		{nil, 18},
		{[]string{"-b", "-n", "1"}, 1},
		{[]string{"-bn", "5"}, 5},
		{[]string{"-d", "2", "-s", "1", "3"}, 3},
		{[]string{"-d2", "7"}, 7},
		{[]string{"-U", "root"}, 18},
		{[]string{"-b", "all"}, -1},
		{[]string{"-b", "inf"}, -1},
		{[]string{"-b", "x"}, 18},
		{[]string{"--", "4"}, 4},
		{[]string{"--batch", "2"}, 2},
	}
	for _, tt := range tests {
		if got := TopCount(tt.args, "dsU", 18); got != tt.want {
			t.Errorf("TopCount(%q) = %d, want %d", tt.args, got, tt.want)
		}
	}
}

func TestTopFormats(t *testing.T) {
	for kb, want := range map[int]string{9999: "9999K", 10000: "10M", 262144: "256M", 14680064: "14G"} {
		if got := FormatK(kb); got != want {
			t.Errorf("FormatK(%d) = %q, want %q", kb, got, want)
		}
	}
	for _, tt := range []struct {
		d    time.Duration
		want string
	}{{0, "  0:00"}, {754 * time.Second, " 12:34"}, {70 * time.Hour, " 70.0H"}} {
		if got := FormatTopTime(tt.d); got != tt.want {
			t.Errorf("FormatTopTime(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
	if got := TopUptime(51*24*time.Hour + 6*time.Hour + 5*time.Second); got != "up 51+06:00:05" {
		t.Errorf("TopUptime = %q", got)
	}
}
