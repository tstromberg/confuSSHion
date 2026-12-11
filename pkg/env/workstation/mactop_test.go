package workstation

import (
	"testing"
	"time"
)

// TestMacTopFormats checks top-135's number formats against values seen in
// real macOS top output.
func TestMacTopFormats(t *testing.T) {
	for b, want := range map[int64]string{0: "0B", 2310144: "2256K", 9536512: "9313K", 17825792: "17M", 59055800320: "55G"} {
		if got := macHumanize(b); got != want {
			t.Errorf("macHumanize(%d) = %q, want %q", b, got, want)
		}
	}
	for _, tt := range []struct {
		d    time.Duration
		want string
	}{
		{35*time.Minute + 14560*time.Millisecond, "35:14.56"},
		{4*time.Hour + 6*time.Minute + 53*time.Second, "04:06:53"},
		{120 * time.Hour, "120 hrs"},
	} {
		if got := macTime(tt.d); got != tt.want {
			t.Errorf("macTime(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
	if got := macCPUPercent(906); got != "9.6%" {
		t.Errorf("macCPUPercent(906) = %q, want 9.6%% as globalstats.c prints 9.06%%", got)
	}
	if got := macPercent(25.0); got != "25.0" {
		t.Errorf("macPercent(25) = %q", got)
	}
}
