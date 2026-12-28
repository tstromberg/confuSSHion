package web

import "strings"

// browserTheme selects the chrome for a recorded web shell. Its controls are
// decorative, including on platforms represented by a remote browser.
type browserTheme struct {
	Skin, Browser, Menu, Address string
	Tabs                         bool
}

func webBrowserTheme(env, osName string) browserTheme {
	switch osTermTheme(env, osName) {
	case "haiku":
		return browserTheme{Skin: "haiku", Browser: "WebPositive", Menu: "File   Edit   View   History   Bookmarks", Address: "Location", Tabs: true}
	case "beos":
		return browserTheme{Skin: "beos", Browser: "NetPositive", Menu: "File   Edit   View   Bookmarks   Options", Address: "Location"}
	case "irix":
		return browserTheme{Skin: "irix", Browser: "Netscape Navigator 4.0", Menu: "File   Edit   View   Go   Communicator   Help", Address: "Location"}
	case "unixware":
		return browserTheme{Skin: "motif", Browser: "Netscape Communicator", Menu: "File   Edit   View   Go   Communicator   Help", Address: "Location"}
	case "ultrix", "aix", "hpux", "vms":
		return browserTheme{Skin: "mosaic", Browser: "NCSA Mosaic", Menu: "File   Navigate   Options   Annotate   Help", Address: "Document URL"}
	case "unicos":
		return browserTheme{Skin: "mosaic", Browser: "NCSA Mosaic (X terminal)", Menu: "File   Navigate   Options   Annotate   Help", Address: "Document URL"}
	case "nextstep":
		return browserTheme{Skin: "nextstep", Browser: "OmniWeb", Address: "URL"}
	case "rhapsody":
		return browserTheme{Skin: "platinum", Browser: "OmniWeb", Address: "URL"}
	case "plan9":
		return browserTheme{Skin: "rio", Browser: "Mothra", Address: "URL"}
	case "inferno":
		return browserTheme{Skin: "inferno", Browser: "Charon", Address: "URL"}
	case "os2":
		return browserTheme{Skin: "os2", Browser: "IBM WebExplorer", Menu: "File   Edit   Navigate   Options   Help", Address: "URL"}
	case "macos":
		return browserTheme{Skin: "aqua", Browser: "Safari", Tabs: true}
	case "redstar":
		return browserTheme{Skin: "platinum", Browser: "Naenara", Menu: "파일   편집   보기   방문 기록", Tabs: true}
	case "win9x", "winnt":
		os := strings.ToLower(env + " " + osName)
		if strings.Contains(os, "3.11") || strings.Contains(os, "3.51") || strings.Contains(os, "windows-311") || strings.Contains(os, "winnt351") {
			return browserTheme{Skin: "win16", Browser: "NCSA Mosaic", Menu: "File   Edit   Navigate   Options   Help", Address: "URL"}
		}
		return browserTheme{Skin: "classic", Browser: "Internet Explorer 4", Menu: "File   Edit   View   Go   Favorites   Help", Address: "Address"}
	case "winxp":
		return browserTheme{Skin: "luna", Browser: "Internet Explorer 6", Menu: "File   Edit   View   Favorites   Tools   Help", Address: "Address"}
	case "windows":
		return browserTheme{Skin: "edge", Browser: "Microsoft Edge", Tabs: true}
	case "raspios", "openwrt", "hisilicon", "netlink":
		// Present embedded admin sessions in a representative client browser.
		return browserTheme{Skin: "chromium", Browser: "Chromium", Tabs: true}
	case "multics", "zos", "os400", "wolfi":
		return browserTheme{Skin: "text", Browser: "Text browser", Address: "URL"}
	default:
		return browserTheme{Skin: "firefox", Browser: "Firefox", Tabs: true}
	}
}
