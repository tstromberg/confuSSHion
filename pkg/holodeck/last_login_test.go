package holodeck

import (
	"testing"
	"time"
)

func TestLoginProgramBanner(t *testing.T) {
	const banner = "Welcome\nLast login: Sat Jan  2 03:04:05 2027 from 192.0.2.7\nbye\n"
	for name, want := range map[string]string{
		"fedora":        "Welcome\nbye\n",
		"almalinux-ua":  "Welcome\nLast login: Sat Jan  2 03:04:05 from 192.0.2.7\nbye\n",
		"astra-linux":   "Last login: Sat Jan  2 03:04:05 UTC 2027 from 192.0.2.7 on pts/0\nWelcome\nbye\n",
		"ultrix":        "Welcome\nLast login: Sat Jan  2 03:04:05 from 192.0.2.7\nbye\n",
		"openbsd-arm64": "Welcome\nLast login: Sat Jan  2 03:04:05 on ttyp0 from 192.0.2.7\nbye\n",
		"netbsd-vax":    "Welcome\nLast login: Sat Jan  2 03:04:05 2027 from 192.0.2.7 on pts/0\nbye\n",
		"aix":           "Welcome\nbye\nLast login: Sat Jan  2 03:04:05 UTC 2027 on /dev/pts/0 from 192.0.2.7\n",
		"unixware":      "Welcome\nbye\nLast login: Sat Jan  2 03:04:05 2027 on pts/0\n\n",
		"unicos":        banner,
	} {
		if got := loginProgramBanner(name, banner, time.UTC); got != want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	if got := loginProgramBanner("fedora", "Welcome\n", time.UTC); got != "Welcome\n" {
		t.Errorf("a banner without a previous login = %q", got)
	}
}
