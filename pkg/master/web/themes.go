package web

import (
	"fmt"
	"strings"
)

// osCardPalette defines WCAG-verified colors for each OS's shareable card.svg.
type osCardPalette struct {
	bg     string
	panel  string
	border string
	accent string
	fg     string
	muted  string
	cmdBG  string
	cmd    string
	roast  string
}

type osThemeMeta struct {
	label     string
	menuLeft  string
	menuRight string
	card      osCardPalette
}

var (
	defaultCardPalette = osCardPalette{
		bg: "#0e1217", panel: "#141922", border: "#4a5568", accent: "#7dffaa",
		fg: "#f2f4f8", muted: "#b5c0cc", cmdBG: "#0a0d12", cmd: "#7dffaa", roast: "#ffd454",
	}

	osThemeCatalog = map[string]osThemeMeta{
		"solaris": {
			label:     "Sun Solaris CDE dtterm",
			menuLeft:  "Window   Edit   Options",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0f1720", panel: "#172433", border: "#4c6885", accent: "#ffd454",
				fg: "#f3f7fc", muted: "#bdd2e6", cmdBG: "#0c131b", cmd: "#ffd454", roast: "#94d4ff",
			},
		},
		"aix": {
			label:     "IBM AIX CDE dtterm",
			menuLeft:  "Window   Edit   Options",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0f151c", panel: "#17222e", border: "#46668a", accent: "#ffc43d",
				fg: "#fff3dc", muted: "#d6be96", cmdBG: "#090e14", cmd: "#ffc43d", roast: "#89c4f4",
			},
		},
		"hpux": {
			label:     "HP-UX VUE hpterm",
			menuLeft:  "Window   Edit   Options",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0c1414", panel: "#162626", border: "#467070", accent: "#7de8d8",
				fg: "#edf7f6", muted: "#a6cccc", cmdBG: "#081010", cmd: "#7de8d8", roast: "#ffd67a",
			},
		},
		"unixware": {
			label:     "SCO UnixWare 7 CDE dtterm",
			menuLeft:  "Window   Edit   Options",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0e161d", panel: "#18242e", border: "#338ba8", accent: "#5cd6ff",
				fg: "#eff6fa", muted: "#a8c7d8", cmdBG: "#091016", cmd: "#5cd6ff", roast: "#ffd466",
			},
		},
		"irix": {
			label:     "SGI IRIX 6.5 4Dwm winterm (X11 fixed font)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0e0e1e", panel: "#1a1836", border: "#7a68b8", accent: "#66e6ff",
				fg: "#f4f5ff", muted: "#c4c0e8", cmdBG: "#0a0a16", cmd: "#66e6ff", roast: "#ffd466",
			},
		},
		"ultrix": {
			label:     "DEC ULTRIX DECwindows: dxterm under mwm",
			menuLeft:  "File   Edit   Commands   Options   Print",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0a0a0a", panel: "#1c1c1c", border: "#9a9a9a", accent: "#e8e8e8",
				fg: "#f2f2f2", muted: "#b4b4b4", cmdBG: "#000000", cmd: "#ffffff", roast: "#c8c8c8",
			},
		},
		"vms": {
			label:     "DEC OpenVMS VT220 Green CRT",
			menuLeft:  "VT220",
			menuRight: "",
			card: osCardPalette{
				bg: "#040906", panel: "#0a170f", border: "#33aa55", accent: "#4dff88",
				fg: "#e6ffed", muted: "#9be2b1", cmdBG: "#020503", cmd: "#4dff88", roast: "#ffd166",
			},
		},
		"os2": {
			label:     "ArcaOS OS/2 Window",
			menuLeft:  "Ctrl+Esc = Window List", // the $i banner of the installed PROMPT=$i[$p]
			menuRight: "Type HELP = help",
			card: osCardPalette{
				bg: "#000000", panel: "#0c1a2e", border: "#5a7fbf", accent: "#7fb3ff",
				fg: "#e8e8e8", muted: "#b8c0cc", cmdBG: "#000000", cmd: "#ffffff", roast: "#ffd166",
			},
		},
		"unicos": {
			label:     "Cray UNICOS 10 Operator Console",
			menuLeft:  "CRAY J916",
			menuRight: "",
			card: osCardPalette{
				bg: "#0a0b0e", panel: "#14161c", border: "#c92a2a", accent: "#ffd43b",
				fg: "#f5f6fa", muted: "#c0c6d4", cmdBG: "#060709", cmd: "#ffd43b", roast: "#ff8c8c",
			},
		},
		"zos": {
			label:     "IBM z/OS UNIX shell (3279 display colors)",
			menuLeft:  "IBM z16",
			menuRight: "",
			card: osCardPalette{
				bg: "#000000", panel: "#05101c", border: "#4f8fe8", accent: "#40e0d0",
				fg: "#e8f4ff", muted: "#9fc4e8", cmdBG: "#000000", cmd: "#4dff4d", roast: "#ff6b6b",
			},
		},
		"os400": {
			label:     "IBM i PASE shell (5250 green screen)",
			menuLeft:  "IBM i",
			menuRight: "",
			card: osCardPalette{
				bg: "#000000", panel: "#061206", border: "#2fae4f", accent: "#4dff6a",
				fg: "#eaffee", muted: "#9ad9a8", cmdBG: "#000000", cmd: "#ffffff", roast: "#ff7ab6",
			},
		},
		"multics": {
			label:     "Multics MR12.8 on DPS8M (amber glass TTY)",
			menuLeft:  "DPS8M",
			menuRight: "",
			card: osCardPalette{
				bg: "#0d0800", panel: "#1a1100", border: "#b07800", accent: "#ffb000",
				fg: "#fff3d9", muted: "#d9b874", cmdBG: "#080500", cmd: "#ffc640", roast: "#ff8c5a",
			},
		},
		"nextstep": {
			label:     "NeXTSTEP 3.3 Terminal (Courier profile)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#d8d8d8", panel: "#f2f2f2", border: "#000000", accent: "#000000",
				fg: "#000000", muted: "#3a3a3a", cmdBG: "#e4e4e4", cmd: "#003875", roast: "#7a1414",
			},
		},
		"rhapsody": {
			label: "Rhapsody DR2 Terminal (Platinum, Courier profile)",
			card: osCardPalette{
				bg: "#cccccc", panel: "#eeeeee", border: "#555555", accent: "#000000",
				fg: "#000000", muted: "#444444", cmdBG: "#ffffff", cmd: "#003875", roast: "#7a1414",
			},
		},
		"macos": {
			label: "macOS Monterey Terminal (Basic, light appearance)",
			card: osCardPalette{
				bg: "#ececec", panel: "#ffffff", border: "#767676", accent: "#333333",
				fg: "#000000", muted: "#555555", cmdBG: "#f5f5f5", cmd: "#003875", roast: "#7a1414",
			},
		},
		"inferno": {
			label:     "Inferno wm/sh",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#f2f2f2", panel: "#ffffff", border: "#8b1a1a", accent: "#b22222",
				fg: "#111111", muted: "#4a4a4a", cmdBG: "#ececec", cmd: "#8b1a1a", roast: "#00507a",
			},
		},
		"plan9": {
			label:     "Bell Labs Plan 9 rio / rc",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#e8f4ef", panel: "#ffffea", border: "#55aaaa", accent: "#005a5a",
				fg: "#111111", muted: "#3f4a4a", cmdBG: "#f4f4d8", cmd: "#005a5a", roast: "#8b0000",
			},
		},
		"haiku": {
			label:     "Haiku Terminal",
			menuLeft:  "Terminal   Edit   Settings",
			menuRight: "",
			card: osCardPalette{
				bg: "#121212", panel: "#1d1d1d", border: "#ffd43b", accent: "#ffd43b",
				fg: "#f5f5f5", muted: "#c8c8c8", cmdBG: "#0a0a0a", cmd: "#ffd43b", roast: "#9ae6b4",
			},
		},
		"beos": {
			label:     "BeOS R5 Terminal",
			menuLeft:  "Terminal   Edit   Settings",
			menuRight: "",
			card: osCardPalette{
				bg: "#141418", panel: "#202028", border: "#f5c518", accent: "#f5c518",
				fg: "#f5f5f8", muted: "#c4c4d0", cmdBG: "#0c0c10", cmd: "#6ee2ff", roast: "#f5c518",
			},
		},
		"windows": {
			label:     "Windows 11 OpenSSH cmd.exe (Windows Terminal, Command Prompt profile)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0c0c0c", panel: "#1f1f1f", border: "#0078d4", accent: "#3a96dd",
				fg: "#f2f2f2", muted: "#bdbdbd", cmdBG: "#000000", cmd: "#cccccc", roast: "#f9f1a5",
			},
		},
		"winxp": {
			label:     "Windows XP Professional Command Prompt",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#000000", panel: "#0a1020", border: "#0054e3", accent: "#3c8cf8",
				fg: "#ececec", muted: "#b8c4d8", cmdBG: "#000000", cmd: "#cccccc", roast: "#ffd866",
			},
		},
		"winnt": {
			label:     "Windows NT 4.0 Command Prompt",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#000000", panel: "#0c0c0c", border: "#000080", accent: "#ffffff",
				fg: "#e8e8e8", muted: "#b8b8b8", cmdBG: "#000000", cmd: "#ffff66", roast: "#80d4ff",
			},
		},
		"win9x": {
			label:     "Windows 3.11 / 95 MS-DOS Prompt",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#000000", panel: "#0e0e14", border: "#000080", accent: "#c0c0c0",
				fg: "#e8e8e8", muted: "#b8b8b8", cmdBG: "#000000", cmd: "#cccccc", roast: "#ffff66",
			},
		},
		"netlink": {
			label: "Netlink GPON ONT via Windows telnet (Windows Terminal, Command Prompt profile)",
			card: osCardPalette{
				bg: "#0c0c0c", panel: "#1a1a1a", border: "#5a5a5a", accent: "#cccccc",
				fg: "#f2f2f2", muted: "#b4b4b4", cmdBG: "#000000", cmd: "#cccccc", roast: "#ffd466",
			},
		},
		"freebsd": {
			label:     "FreeBSD stock twm + xterm (X11 fixed font)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0b0d12", panel: "#161218", border: "#a83232", accent: "#ffd454",
				fg: "#f2f5fa", muted: "#c4b4b8", cmdBG: "#07080c", cmd: "#ffd454", roast: "#ff9999",
			},
		},
		"openbsd": {
			label:     "OpenBSD xenodm default session: fvwm + xterm",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0a1018", panel: "#121d2e", border: "#e0b422", accent: "#ffd84d",
				fg: "#f2f6fc", muted: "#b2c6de", cmdBG: "#070b12", cmd: "#ffd84d", roast: "#80d4ff",
			},
		},
		"netbsd": {
			label:     "NetBSD ctwm + uxterm (default X session)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0d0b0a", panel: "#1a1411", border: "#e06d1f", accent: "#ff9b54",
				fg: "#f8f4f0", muted: "#d4bfb2", cmdBG: "#080605", cmd: "#ff9b54", roast: "#ffd466",
			},
		},
		"dragonflybsd": {
			label:     "DragonFly BSD xterm (xinit, no window manager)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0a0e12", panel: "#141d26", border: "#cc3344", accent: "#ff6b7a",
				fg: "#f4f7fa", muted: "#b4c2d0", cmdBG: "#06090c", cmd: "#78e6d0", roast: "#ffd466",
			},
		},
		"hurd": {
			label:     "Debian GNU/Hurd xterm (xinit, no window manager)",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0a0c0f", panel: "#151a22", border: "#5e81ac", accent: "#7ce8ff",
				fg: "#eef2f6", muted: "#b2c0d2", cmdBG: "#06080b", cmd: "#7ce8ff", roast: "#ffd466",
			},
		},
		"debian": {
			label:     "Debian GNOME Terminal",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#101216", panel: "#1b141a", border: "#c70036", accent: "#ff7a9e",
				fg: "#f4f6fa", muted: "#c6b8c0", cmdBG: "#0b0c10", cmd: "#80f5b5", roast: "#ffd466",
			},
		},
		"raspios": {
			label:     "Raspberry Pi OS LXTerminal",
			menuLeft:  "File   Edit   Tabs",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#141016", panel: "#211622", border: "#c51a4a", accent: "#73d216",
				fg: "#f4f6f8", muted: "#ccb8c4", cmdBG: "#0d0a0f", cmd: "#73d216", roast: "#ff7a9e",
			},
		},
		"ubuntu": {
			label:     "Ubuntu GNOME Terminal",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#240018", panel: "#2c001e", border: "#e95420", accent: "#9fffa8",
				fg: "#ffffff", muted: "#e0c2d6", cmdBG: "#1a0011", cmd: "#9fffa8", roast: "#ffd466",
			},
		},
		"endeavouros": {
			label:     "EndeavourOS Konsole",
			menuLeft:  "File   Edit   View   Bookmarks   Settings",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#131124", panel: "#1b1833", border: "#7f3fbf", accent: "#6bc5ff",
				fg: "#f4f5fc", muted: "#b7b4d4", cmdBG: "#0d0b1a", cmd: "#6bc5ff", roast: "#ffd466",
			},
		},
		"nixos": {
			label:     "NixOS Terminal",
			menuLeft:  "File   Edit   View   Search   Terminal",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0e1522", panel: "#162133", border: "#5277c3", accent: "#7ebae4",
				fg: "#e8f1fa", muted: "#9bb3cf", cmdBG: "#090f19", cmd: "#7ebae4", roast: "#ffd466",
			},
		},
		"fedora": {
			label:     "Fedora Ptyxis",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#131720", panel: "#1a2130", border: "#3c6eb4", accent: "#7ec4ff",
				fg: "#f4f7fc", muted: "#b6c6de", cmdBG: "#0d1017", cmd: "#7ec4ff", roast: "#ffd466",
			},
		},
		"openeuler": {
			label:     "openEuler LoongArch64 Terminal",
			menuLeft:  "File   Edit   View   Search   Terminal",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0b1124", panel: "#111b3a", border: "#002fa7", accent: "#6eb5ff",
				fg: "#f4f7fc", muted: "#b2c4e6", cmdBG: "#080d1c", cmd: "#7dd4ff", roast: "#ff8c7a",
			},
		},
		"opensuse": {
			label:     "openSUSE Leap Konsole",
			menuLeft:  "File   Edit   View   Bookmarks   Plugins   Settings",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#0c1710", panel: "#13261a", border: "#73ba25", accent: "#9be04a",
				fg: "#f2faf4", muted: "#b4d4bd", cmdBG: "#08100b", cmd: "#9be04a", roast: "#ffd466",
			},
		},
		"almalinux": {
			label:     "AlmaLinux 9 GNOME Terminal",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0a1520", panel: "#102436", border: "#0069da", accent: "#ffd500",
				fg: "#f4f8fc", muted: "#b2cadf", cmdBG: "#071018", cmd: "#72d6ff", roast: "#ffd500",
			},
		},
		"astra": {
			label:     "Astra Linux Fly-Term",
			menuLeft:  "Файл   Правка   Вид   Параметры",
			menuRight: "Справка",
			card: osCardPalette{
				bg: "#0e131a", panel: "#16202c", border: "#2b6cb0", accent: "#7cc4ff",
				fg: "#f2f5f9", muted: "#b4c3d4", cmdBG: "#090d12", cmd: "#7cc4ff", roast: "#ff8c8c",
			},
		},
		"redstar": {
			label:     "Red Star OS 3.0 Terminal",
			menuLeft:  "파일   편집   보기   봉사기",
			menuRight: "도움말",
			card: osCardPalette{
				bg: "#160d0e", panel: "#241416", border: "#c81e2b", accent: "#ff6b6b",
				fg: "#faf2f2", muted: "#d9b4b8", cmdBG: "#0e0809", cmd: "#ffd166", roast: "#ff6b6b",
			},
		},
		"rhel": {
			label:     "Red Hat Enterprise Terminal",
			menuLeft:  "File   Edit   View   Search   Terminal",
			menuRight: "Help",
			card: osCardPalette{
				bg: "#121212", panel: "#1c1c1c", border: "#cc0000", accent: "#ff7a7a",
				fg: "#f5f5f5", muted: "#c2c2c2", cmdBG: "#0a0a0a", cmd: "#80e8ff", roast: "#ffd466",
			},
		},
		"gentoo": {
			label:     "Gentoo i3 / urxvt",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0c0a14", panel: "#151226", border: "#7a68b8", accent: "#cbbaff",
				fg: "#f4f2fc", muted: "#beb6d9", cmdBG: "#08060e", cmd: "#a4f59a", roast: "#cbbaff",
			},
		},
		"wolfi": {
			label:     "Wolfi container (wolfi-base) over SSH",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#0b0e1e", panel: "#121730", border: "#4a58ff", accent: "#8d9bff",
				fg: "#f2f4ff", muted: "#b4bce0", cmdBG: "#080a16", cmd: "#7dffcc", roast: "#ffd466",
			},
		},
		"openwrt": {
			label:     "OpenWrt over SSH in PuTTY",
			menuLeft:  "",
			menuRight: "",
			card: osCardPalette{
				bg: "#081016", panel: "#0e1d26", border: "#00b5e2", accent: "#6ce5ff",
				fg: "#f0f9fc", muted: "#a6ccd8", cmdBG: "#050b0f", cmd: "#6ce5ff", roast: "#ffd466",
			},
		},
		"hisilicon": {
			label: "HiLinux Hi3520D DVR UART (PuTTY serial, 115200 8N1)",
			card: osCardPalette{
				bg: "#0a0d0b", panel: "#121814", border: "#d9534f", accent: "#ff7875",
				fg: "#eef5f0", muted: "#9bb3a2", cmdBG: "#060807", cmd: "#7dffaa", roast: "#ffd466",
			},
		},
		"linux": {
			label:     "Linux Terminal",
			menuLeft:  "",
			menuRight: "",
			card:      defaultCardPalette,
		},
	}
)

// osTermTheme maps a honeypot env name and OS display string to one of the
// authentic per-OS native terminal skins defined in static/style.css.
// Order matters: more specific OS tokens (e.g. netbsd before vax, winnt before
// windows) are checked first so none fall through to the wrong console.
func osTermTheme(env, osName string) string {
	combined := strings.ToLower(env + " " + osName)
	switch {
	case strings.Contains(combined, "multics") || strings.Contains(combined, "dps8m"):
		return "multics"
	case strings.Contains(combined, "z/os") || strings.HasPrefix(combined, "zos ") || strings.Contains(combined, "os/390"):
		return "zos"
	case strings.Contains(combined, "os400") || strings.Contains(combined, "os/400") ||
		strings.Contains(combined, "ibm i ") || strings.Contains(combined, "as/400") || strings.Contains(combined, "iseries"):
		return "os400"
	case strings.Contains(combined, "rhapsody"):
		return "rhapsody"
	case strings.Contains(combined, "macos") || strings.Contains(combined, "mac os") ||
		strings.Contains(combined, "darwin") || strings.EqualFold(strings.TrimSpace(env), "osx"):
		return "macos"
	case strings.Contains(combined, "solaris") || strings.Contains(combined, "sunos"):
		return "solaris"
	case strings.Contains(combined, "arcaos") || strings.Contains(combined, "os/2"):
		return "os2"
	case strings.Contains(combined, "inferno"):
		return "inferno"
	case strings.Contains(combined, "aix"):
		return "aix"
	case strings.Contains(combined, "hpux") || strings.Contains(combined, "hp-ux"):
		return "hpux"
	case strings.Contains(combined, "unixware") || strings.Contains(combined, "uw7"):
		return "unixware"
	case strings.Contains(combined, "irix") || strings.Contains(combined, "sgi"):
		return "irix"
	case strings.Contains(combined, "ultrix") || strings.Contains(combined, "decstation"):
		return "ultrix"
	case strings.Contains(combined, "unicos") || strings.Contains(combined, "cray"):
		return "unicos"
	case strings.Contains(combined, "nextstep") || strings.Contains(combined, "openstep"):
		return "nextstep"
	case strings.Contains(combined, "plan9") || strings.Contains(combined, "plan 9") || strings.Contains(combined, "9front"):
		return "plan9"
	case strings.Contains(combined, "haiku"):
		return "haiku"
	case strings.Contains(combined, "beos"):
		return "beos"
	case strings.Contains(combined, "windows xp") || strings.Contains(combined, "winxp") || strings.Contains(combined, "windows-xp"):
		return "winxp"
	case strings.Contains(combined, "windows-311") || strings.Contains(combined, "workgroups 3.11") ||
		strings.Contains(combined, "windows-95") || strings.Contains(combined, "windows 95"):
		return "win9x"
	case strings.Contains(combined, "windows nt") || strings.Contains(combined, "winnt") ||
		strings.Contains(combined, "windows-nt") || strings.Contains(combined, "nt 4") || strings.Contains(combined, "nt 3.51"):
		return "winnt"
	case strings.Contains(combined, "windows"):
		return "windows"
	case strings.Contains(combined, "freebsd"):
		return "freebsd"
	case strings.Contains(combined, "openbsd"):
		return "openbsd"
	case strings.Contains(combined, "netbsd"):
		return "netbsd"
	case strings.Contains(combined, "dragonfly") || strings.Contains(combined, "dfly"):
		return "dragonflybsd"
	case strings.Contains(combined, "openvms") || strings.Contains(combined, "vms"):
		return "vms"
	case strings.Contains(combined, "hurd"):
		return "hurd"
	case strings.Contains(combined, "netlink") || strings.Contains(combined, "gpon"):
		return "netlink"
	case strings.Contains(combined, "hisilicon") || strings.Contains(combined, "hi3520") || strings.Contains(combined, "hilinux"):
		return "hisilicon"
	case strings.Contains(combined, "wolfi") || strings.Contains(combined, "chainguard"): // before "busybox"
		return "wolfi"
	case strings.Contains(combined, "openwrt") || strings.Contains(combined, "busybox"):
		return "openwrt"
	case strings.Contains(combined, "ubuntu"):
		return "ubuntu"
	case strings.Contains(combined, "endeavour") || strings.Contains(combined, "galadriel") || strings.Contains(combined, "archlinux"):
		return "endeavouros"
	case strings.Contains(combined, "nixos") || strings.Contains(combined, "minas-tirith"):
		return "nixos"
	case strings.Contains(combined, "fedora"):
		return "fedora"
	case strings.Contains(combined, "openeuler") || strings.Contains(combined, "loongarch") || strings.Contains(combined, "loongson"):
		return "openeuler"
	case strings.Contains(combined, "opensuse") || strings.Contains(combined, "suse"):
		return "opensuse"
	case strings.Contains(combined, "almalinux") || strings.Contains(combined, "alma"):
		return "almalinux"
	case strings.Contains(combined, "astra") || strings.Contains(combined, "smolensk"):
		return "astra"
	case strings.Contains(combined, "redstar") || strings.Contains(combined, "red star") ||
		strings.Contains(combined, "kaesong") || strings.Contains(combined, "pyongyang"):
		return "redstar"
	case strings.Contains(combined, "rhel") || strings.Contains(combined, "red hat") || strings.Contains(combined, "redhat"):
		return "rhel"
	case strings.Contains(combined, "gentoo"):
		return "gentoo"
	case strings.Contains(combined, "raspios") || strings.Contains(combined, "raspbian") || strings.Contains(combined, "raspberry"):
		return "raspios"
	case strings.Contains(combined, "debian") || strings.Contains(combined, "gandalf"):
		return "debian"
	default:
		return "linux"
	}
}

func osTermMetaFor(env, osName string) osThemeMeta {
	if meta, ok := osThemeCatalog[osTermTheme(env, osName)]; ok {
		return meta
	}
	return osThemeCatalog["linux"]
}

func osTermLabel(env, osName string) string {
	return osTermMetaFor(env, osName).label
}

func osTermTitle(env, osName, user, host string) string {
	if host == "" {
		host = "honeypot"
	}
	if user == "" {
		user = "root"
	}
	switch osTermTheme(env, osName) {
	case "solaris":
		return "dtterm — " + host
	case "aix":
		return "dtterm" // dtterm titles itself with its program name
	case "hpux":
		return "hpterm — " + host
	case "unixware":
		return "Terminal" // CDE dtterm's default title
	case "irix":
		return "winterm"
	case "ultrix":
		return "DECterm" // the name dxsession and dxterm's help give it
	case "vms":
		return "VT220 :: " + strings.ToUpper(host) + " :: 9600 8N1"
	case "os2":
		return "OS/2 Window"
	case "unicos":
		return "CRAY J916 :: UNICOS 10 :: " + strings.ToUpper(host)
	case "zos":
		return "z/OS UNIX :: " + strings.ToUpper(host)
	case "os400":
		return "IBM i PASE :: " + strings.ToUpper(host)
	case "multics":
		return "Multics :: " + host + " :: DPS8M"
	case "nextstep", "rhapsody":
		return "/bin/sh (ttyp0)"
	case "macos":
		return user + " — -bash — 80×24"
	case "plan9":
		return "rio / rc — " + host
	case "inferno":
		return "Shell /usr/" + user // wm/sh: its name and working directory
	case "haiku":
		return "Terminal 1: home: --" // "%T% i: %t" over tab "%1d: %p%e", shell in front
	case "beos":
		return "Terminal (BeOS 5) — " + host
	case "windows", "winxp":
		return `C:\WINDOWS\system32\cmd.exe` // the title cmd.exe gives its console
	case "winnt":
		if strings.Contains(strings.ToLower(env+" "+osName), "3.51") || strings.Contains(strings.ToLower(env), "351") {
			return `C:\WINNT35\system32\cmd.exe — ` + host
		}
		return `C:\WINNT\system32\cmd.exe — ` + host
	case "win9x":
		return "MS-DOS Prompt — " + host
	case "netbsd":
		return "uxterm" // the uxterm script titles the window with its name
	case "freebsd", "openbsd", "dragonflybsd", "hurd":
		return "xterm" // xterm's default title
	case "debian", "raspios", "ubuntu", "openwrt": // Debian's skel .bashrc and OpenWrt's /etc/profile: "\u@\h: \w"
		return user + "@" + host + ": ~"
	case "fedora", "almalinux", "rhel": // vte.sh / Red Hat's bashrc: "user@host:~"
		return user + "@" + host + ":~"
	case "openeuler":
		return user + "@" + host + ": ~ — openEuler"
	case "opensuse":
		return "~ : bash — Konsole" // Konsole's default tab title "%d : %n"
	case "astra":
		return user + "@" + host + ": ~ — Astra Linux Fly-Term"
	case "redstar":
		return "★ " + user + "@" + host + " — Red Star OS 3.0"
	case "gentoo":
		return "[1:term] urxvt — " + user + "@" + host
	case "wolfi": // /etc/profile sets no title, so the client's stays
		return user + "@" + host
	case "hisilicon":
		return "COM3 - PuTTY" // a serial session is titled by its port
	case "netlink":
		return "Telnet " + host // telnet.exe titles its console window
	default:
		if env != "" {
			return user + "@" + host + " (" + env + ")"
		}
		return user + "@" + host
	}
}

func osPromptFor(env, osName, user, host string) string {
	if user == "" {
		user = "user"
	}
	if host == "" {
		host = "honeypot"
	}
	sigil := "$"
	if user == "root" {
		sigil = "#"
	}
	switch osTermTheme(env, osName) {
	case "macos":
		return fmt.Sprintf("%s:~ %s%s ", host, user, sigil)
	case "nextstep", "rhapsody":
		return host + " " + sigil + " "
	case "irix":
		if user == "root" {
			return "# "
		}
		return host + " $ "
	case "windows":
		return fmt.Sprintf(`C:\Users\%s>`, user) // OpenSSH's default shell is cmd.exe
	case "winxp":
		return fmt.Sprintf(`C:\Documents and Settings\%s>`, user)
	case "winnt":
		if strings.Contains(strings.ToLower(env+" "+osName), "3.51") || strings.Contains(strings.ToLower(env), "351") {
			return `C:\WINNT35\system32> `
		}
		return `C:\WINNT\system32> `
	case "win9x":
		return `C:\WINDOWS>`
	case "vms":
		return "$ "
	case "os2":
		if user == "root" {
			return `[C:\root]`
		}
		return `[C:\home\` + user + `]`
	case "plan9":
		return host + "% "
	case "inferno":
		return "; "
	case "haiku", "beos":
		return "~> "
	case "aix": // ksh PS1 with the full working directory; root's home is /
		if user == "root" {
			return fmt.Sprintf("[root@%s]:/# ", host)
		}
		return fmt.Sprintf("[%s@%s]:/home/%s$ ", user, host, user)
	case "ultrix": // csh
		if user == "root" {
			return host + "# "
		}
		return host + "% "
	case "hpux":
		return fmt.Sprintf("%s %s ", host, sigil)
	case "unicos": // root's prompt names the host; other sh users get plain $
		if user == "root" {
			return host + "# "
		}
		return "$ "
	case "zos": // PS1 from IBM's sample /etc/profile: $LOGNAME:$PWD: >
		return fmt.Sprintf("%s:/u/%s: >", strings.ToUpper(user), strings.ToLower(user))
	case "os400": // the RPM bash with no PS1 set
		if strings.EqualFold(user, "qsecofr") {
			return "-bash-5.2# "
		}
		return "-bash-5.2$ "
	case "multics": // no prompt: the ready message follows each command
		return ""
	case "raspios", "freebsd", "dragonflybsd":
		return fmt.Sprintf("%s@%s:~ %s ", user, host, sigil)
	case "openbsd", "netbsd", "unixware":
		return host + sigil + " "
	case "opensuse":
		if user == "root" {
			return fmt.Sprintf("%s:~ # ", host)
		}
		return fmt.Sprintf("%s@%s:~> ", user, host)
	case "redstar", "almalinux", "fedora", "openeuler", "rhel", "endeavouros": // Red Hat / Arch bashrc PS1
		return fmt.Sprintf("[%s@%s ~]%s ", user, host, sigil)
	case "nixos": // NixOS bashrc PS1
		return fmt.Sprintf("[%s@%s:~]%s ", user, host, sigil)
	case "hisilicon":
		return "~ " + sigil + " "
	case "wolfi": // wolfi-baselayout's /etc/profile: PS1='\h:\w\$ '
		return host + ":~" + sigil + " "
	case "netlink":
		if user == "admin" { // uid 0, like root
			sigil = "#"
		}
		return "/root " + sigil + " " // BusyBox ash \w, no ~ for /root
	default:
		return fmt.Sprintf("%s@%s:~%s ", user, host, sigil)
	}
}
