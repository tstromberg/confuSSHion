package web

import (
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type sessionSourceView struct {
	IPLookup, Client, ClientLabel, Language, TimeZone, LocalTime, LocalDateTime string
}

func sessionSource(sess *store.Session, headers []httpHeaderView) sessionSourceView {
	source := sessionSourceView{ClientLabel: "Client"}
	if addr, ok := parseIPString(sess.RemoteIP); ok {
		source.IPLookup = "https://www.virustotal.com/gui/ip-address/" + addr.WithZone("").String()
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
