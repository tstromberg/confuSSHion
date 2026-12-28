package web

import "testing"

func TestBrowserThemeByPersona(t *testing.T) {
	for _, tc := range []struct {
		env, os, browser, desktop, toolkit string
	}{
		{"irix", "IRIX 6.5.30f", "Netscape Navigator 4.8", "4dwm", "sgi-motif"},
		{"solaris11", "Oracle Solaris 11.2 SPARC", "Firefox 17", "gnome2", "gtk2"},
		{"freebsd-arm64", "FreeBSD 15.1 arm64", "Firefox", "xfce", "gtk3"},
		{"freebsd-amd64", "FreeBSD 15.1 amd64", "Firefox", "xfce", "gtk3"},
		{"openbsd-arm64", "OpenBSD 8.0 arm64", "Firefox", "fvwm", "gtk3"},
		{"unixware", "SCO UnixWare 7.1.4", "Mozilla 1.2.1a", "cde", "classic-gecko"},
		{"arcaos", "ArcaOS 5.1.2", "Firefox", "os2", "pm"},
		{"os2", "OS/2 Warp 3", "IBM WebExplorer", "os2", "pm"},
		{"haiku", "Haiku R1/beta5", "WebPositive", "haiku", "haiku"},
		{"beos", "BeOS R5", "NetPositive", "beos", "be"},
		{"ultrix", "ULTRIX 4.5", "NCSA Mosaic", "dec-motif", "motif"},
		{"windows-311", "Windows for Workgroups 3.11", "NCSA Mosaic for Windows", "program-manager", "win16"},
		{"windows-95", "Windows 95 OSR2", "Internet Explorer 3", "classic", "win32"},
		{"windows-95", "Windows 95 OSR2 (i586, PWS 4.0)", "Internet Explorer 4", "classic", "win32"},
		{"windows-server-2022", "Windows Server 2022", "Microsoft Edge", "windows10", "fluent"},
		{"windows-server-2025", "Windows Server 2025", "Microsoft Edge", "windows11", "fluent"},
		{"netbsd-vax", "NetBSD 10.1/vax", "Lynx", "console", "text"},
		{"macos", "macOS Monterey", "Safari", "monterey", "cocoa"},
	} {
		t.Run(tc.os, func(t *testing.T) {
			got := webBrowserTheme(tc.env, tc.os)
			if got.Browser != tc.browser || got.Desktop != tc.desktop || got.Toolkit != tc.toolkit {
				t.Errorf("window = (%s, %s, %s), want (%s, %s, %s)", got.Browser, got.Desktop, got.Toolkit, tc.browser, tc.desktop, tc.toolkit)
			}
		})
	}

	for _, env := range []string{"aix", "multics", "unicos", "openvms", "os400", "zos", "wolfi", "openwrt", "hisilicon-dvr", "netlink-gpon"} {
		if got := webBrowserTheme(env, ""); got.Remote == "" {
			t.Errorf("%s should use a remote workstation browser", env)
		}
	}
}
