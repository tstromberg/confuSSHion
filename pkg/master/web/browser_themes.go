package web

import "strings"

type browserButton struct {
	Icon, Label string
}

// Browser controls follow the application. The toolkit styles widgets and the
// desktop styles the surrounding window, including for remote workstations.
type browserTheme struct {
	Skin, Browser, Desktop, Toolkit string
	Menu, Address, Tabs, Status     string
	Badge, Extra, Search, Remote    string
	Inline, TextButtons             bool
	Buttons                         []browserButton
}

var (
	backButton    = browserButton{"←", "Back"}
	forwardButton = browserButton{"→", "Forward"}
	reloadButton  = browserButton{"↻", "Reload"}
	refreshButton = browserButton{"↻", "Refresh"}
	stopButton    = browserButton{"■", "Stop"}
	homeButton    = browserButton{"⌂", "Home"}
	findButton    = browserButton{"⌕", "Search"}
)

const mozillaMenu = "File   Edit   View   History   Bookmarks   Tools   Help"

func mosaicTheme(desktop, toolkit string) browserTheme {
	return browserTheme{
		Skin: "mosaic", Browser: "NCSA Mosaic", Desktop: desktop, Toolkit: toolkit,
		Menu: "File   Options   Navigate   Annotate   News   Help", Address: "URL",
		Badge: "NCSA", Status: "Done", TextButtons: true,
		Buttons: []browserButton{backButton, forwardButton, homeButton, reloadButton, {"＋", "Open"}},
	}
}

func firefoxTheme(desktop string) browserTheme {
	return browserTheme{
		Skin: "firefox", Browser: "Firefox", Desktop: desktop, Toolkit: "gtk3",
		Tabs: "top", Inline: true, Extra: "☰",
		Buttons: []browserButton{backButton, forwardButton, reloadButton},
	}
}

func chromiumTheme(desktop string) browserTheme {
	return browserTheme{
		Skin: "chromium", Browser: "Chromium", Desktop: desktop, Toolkit: "views",
		Tabs: "top", Inline: true, Extra: "⋮",
		Buttons: []browserButton{backButton, forwardButton, reloadButton},
	}
}

func ieTheme(desktop, browser, menu string) browserTheme {
	return browserTheme{
		Skin: "ie", Browser: browser, Desktop: desktop, Toolkit: "win32", Menu: menu,
		Address: "Address", Extra: "Go", Status: "Done",
		Buttons: []browserButton{backButton, forwardButton, stopButton, refreshButton, homeButton, findButton},
	}
}

func webBrowserTheme(env, osName string) browserTheme {
	os := strings.ToLower(env + " " + osName)
	desktopOS := osTermTheme(env, osName)
	switch desktopOS {
	case "haiku":
		return browserTheme{
			Skin: "haiku", Browser: "WebPositive", Desktop: "haiku", Toolkit: "haiku",
			Menu: "File   Edit   View   History   Bookmarks   Window", Tabs: "bottom", Inline: true, Status: "Done",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, homeButton},
		}
	case "beos":
		return browserTheme{
			Skin: "beos", Browser: "NetPositive", Desktop: "beos", Toolkit: "be",
			Menu: "File   Edit   Go   Bookmarks   View", Inline: true, Status: "Done",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, {"⌕", "Find site"}},
		}
	case "irix":
		return browserTheme{
			Skin: "netscape", Browser: "Netscape Navigator 4.8", Desktop: "4dwm", Toolkit: "sgi-motif",
			Menu: "File   Edit   View   Go   Communicator   Help", Address: "Location", Extra: "Bookmarks",
			Badge: "N", Status: "Document: Done",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, homeButton, findButton, stopButton},
		}
	case "unixware":
		return browserTheme{
			Skin: "mozilla", Browser: "Mozilla 1.2.1a", Desktop: "cde", Toolkit: "classic-gecko",
			Menu: "File   Edit   View   Go   Bookmarks   Tools   Window   Help", Address: "Location",
			Tabs: "bottom", Extra: "Search", Status: "Done",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, stopButton},
		}
	case "solaris":
		return browserTheme{
			Skin: "firefox17", Browser: "Firefox 17", Desktop: "gnome2", Toolkit: "gtk2",
			Menu: mozillaMenu, Tabs: "top", Inline: true, Search: "Search",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, homeButton},
		}
	case "ultrix":
		return mosaicTheme("dec-motif", "motif")
	case "hpux":
		return mosaicTheme("vue", "motif")
	case "unicos", "multics":
		theme := mosaicTheme("mwm", "motif")
		theme.Remote = "X workstation"
		return theme
	case "aix", "vms", "os400", "hurd", "openeuler":
		theme := firefoxTheme("gtk")
		theme.Remote = "Workstation"
		return theme
	case "zos":
		theme := chromiumTheme("windows11")
		theme.Browser, theme.Remote = "Google Chrome", "Workstation"
		return theme
	case "wolfi", "openwrt", "hisilicon", "netlink":
		theme := chromiumTheme("gtk")
		theme.Remote = "Workstation"
		return theme
	case "raspios":
		return chromiumTheme("pi")
	case "nextstep", "rhapsody":
		browser, desktop := "OmniWeb 2.x", "nextstep"
		if desktopOS == "rhapsody" {
			browser, desktop = "OmniWeb 3.x", "rhapsody"
		}
		return browserTheme{
			Skin: "omniweb", Browser: browser, Desktop: desktop, Toolkit: "appkit",
			Address: "URL", Inline: true, Status: "Done",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, {"◇", "Bookmarks"}},
		}
	case "plan9":
		return browserTheme{Skin: "rio", Browser: "Mothra", Desktop: "rio", Toolkit: "plan9"}
	case "inferno":
		return browserTheme{
			Skin: "inferno", Browser: "Charon", Desktop: "inferno", Toolkit: "limbo",
			Inline: true, Extra: "Help",
			Buttons: []browserButton{backButton, forwardButton, stopButton, homeButton, {"☆", "Bookmarks"}},
		}
	case "netbsd":
		if strings.Contains(os, "vax") {
			return browserTheme{
				Skin: "lynx", Browser: "Lynx", Desktop: "console", Toolkit: "text",
				Address: "URL", Status: "↑ ↓ Links   → Follow   ← Back   G Go",
			}
		}
		return firefoxTheme("xfce")
	case "os2":
		if strings.Contains(os, "arcaos") {
			return browserTheme{
				Skin: "firefox-os2", Browser: "Firefox", Desktop: "os2", Toolkit: "pm",
				Menu: mozillaMenu, Tabs: "top", Inline: true, Search: "Search",
				Buttons: []browserButton{backButton, forwardButton, reloadButton, homeButton},
			}
		}
		return browserTheme{
			Skin: "os2", Browser: "IBM WebExplorer", Desktop: "os2", Toolkit: "pm",
			Menu: "File   Edit   Navigate   Options   Help", Address: "URL", Status: "Ready",
			Buttons: []browserButton{backButton, forwardButton, reloadButton, homeButton},
		}
	case "macos":
		return browserTheme{
			Skin: "aqua", Browser: "Safari", Desktop: "monterey", Toolkit: "cocoa",
			Tabs: "bottom", Inline: true, Extra: "↑   +",
			Buttons: []browserButton{{"◫", "Sidebar"}, backButton, forwardButton},
		}
	case "redstar":
		return browserTheme{
			Skin: "naenara", Browser: "Naenara", Desktop: "redstar", Toolkit: "gtk2",
			Menu: "파일   편집   보기   방문 기록   북마크   도구   도움말", Tabs: "bottom", Inline: true,
			Search: "검색", Status: "완료",
			Buttons: []browserButton{{"←", "뒤로"}, {"→", "앞으로"}, {"↻", "새로 고침"}, {"⌂", "홈"}},
		}
	case "win9x", "winnt":
		if strings.Contains(os, "3.11") || strings.Contains(os, "3.51") || strings.Contains(os, "windows-311") || strings.Contains(os, "winnt351") {
			theme := mosaicTheme("program-manager", "win16")
			theme.Skin, theme.Browser = "mosaic-win", "NCSA Mosaic for Windows"
			theme.Menu = "File   Edit   Options   Navigate   Annotate   Starting Points   Help"
			theme.TextButtons = false
			return theme
		}
		// OSR2 shipped IE3. PWS 4.0 is a later installation, for which the
		// IE4-era view is an appropriate choice when the profile specifies it.
		if desktopOS == "win9x" && !strings.Contains(os, "pws 4") && !strings.Contains(os, "osr2.5") {
			return ieTheme("classic", "Internet Explorer 3", "File   Edit   View   Go   Favorites   Help")
		}
		return ieTheme("classic", "Internet Explorer 4", "File   Edit   View   Go   Favorites   Help")
	case "winxp":
		return ieTheme("luna", "Internet Explorer 6", "File   Edit   View   Favorites   Tools   Help")
	case "windows":
		desktop := "windows11"
		if strings.Contains(os, "server-2022") || strings.Contains(os, "server 2022") {
			desktop = "windows10"
		}
		return browserTheme{
			Skin: "edge", Browser: "Microsoft Edge", Desktop: desktop, Toolkit: "fluent",
			Tabs: "top", Inline: true, Extra: "⋯",
			Buttons: []browserButton{backButton, forwardButton, reloadButton},
		}
	case "freebsd", "dragonflybsd":
		return firefoxTheme("xfce")
	case "openbsd":
		return firefoxTheme("fvwm")
	default:
		return firefoxTheme("gtk")
	}
}
