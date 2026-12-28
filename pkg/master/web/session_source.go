package web

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type sessionSourceView struct {
	IPLookup, Client, ClientLabel, Language, TimeZone, LocalTime, LocalDateTime string
	Target, Platform, Protocol                                                  string
}

func sessionSource(sess *store.Session, headers []httpHeaderView) sessionSourceView {
	source := sessionSourceView{ClientLabel: "Client"}
	if addr, ok := parseIPString(sess.RemoteIP); ok {
		source.IPLookup = "https://www.virustotal.com/gui/ip-address/" + addr.WithZone("").String()
	}
	source.Target = sanitizeOneLine(sess.Hostname, 0)
	osName := sanitizeOneLine(sess.OS, 0)
	arch := sanitizeOneLine(sess.Arch, 0)
	// Some personas already include the architecture at the end of the OS name.
	if arch != "" {
		if name, ok := strings.CutSuffix(osName, " "+arch); ok {
			osName = name
		}
	}
	source.Platform = osName
	if arch != "" && !strings.EqualFold(osName, arch) {
		if osName == "" {
			source.Platform = arch
		} else {
			source.Platform += " / " + arch
		}
	}
	if auth := strings.TrimSpace(sess.AuthMethod); auth != "" {
		source.Protocol = store.SessionProto(auth)
		if scheme, _, _ := strings.Cut(strings.ToLower(auth), "/"); scheme == "http" || scheme == "https" {
			source.Protocol = scheme
		}
	}
	if _, rawPort, err := net.SplitHostPort(strings.TrimSpace(sess.LocalAddr)); err == nil {
		if port, err := strconv.ParseUint(rawPort, 10, 16); err == nil && port != 0 {
			listener := fmt.Sprintf("%d/tcp", port)
			if source.Protocol != "" {
				listener += " (" + source.Protocol + ")"
			}
			source.Protocol = listener
		}
	}
	if sess.Redis != nil {
		return source
	}
	source.Client = sanitizeTerminal(sess.ClientVersion)
	if !sess.IsHTTP() {
		return source
	}

	source.ClientLabel = "User-agent"
	var userAgent string
	for _, header := range headers {
		switch strings.ToLower(header.Name) {
		case "user-agent":
			if userAgent == "" {
				userAgent = sanitizeTerminal(header.Value)
			}
		case "accept-language":
			if source.Language == "" {
				value := sanitizeOneLine(header.Value, 120)
				if value != "*" {
					source.Language = value
				}
			}
		case "timezone", "time-zone", "x-timezone", "x-time-zone":
			if source.TimeZone != "" {
				continue
			}
			// Only explicit UTC or a zone name is evidence of client time.
			// In particular, "Local" would use the renderer's own time zone.
			value := strings.TrimSpace(header.Value)
			if len(value) > 80 || (value != "UTC" && !strings.Contains(value, "/")) {
				continue
			}
			loc, err := time.LoadLocation(value)
			if err != nil {
				continue
			}
			source.TimeZone = loc.String()
			if !sess.StartTime.IsZero() {
				local := sess.StartTime.In(loc)
				source.LocalTime = local.Format("2006-01-02 15:04:05 MST")
				source.LocalDateTime = local.Format(time.RFC3339)
			}
		}
	}
	if userAgent != "" {
		source.Client = userAgent
	}
	return source
}
