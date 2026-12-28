package web

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type xferRecord struct {
	tool       string
	target     string
	status     string
	rx         int64
	tx         int64
	durationMS int64
	omitted    int64
}

// parseXferEvent decodes a sensor "xfer" telemetry event of the form:
//
//	tool=nc target="185.221.64.112:4545" rx=0 tx=0 duration_ms=10002 status="connection timed out"
func parseXferEvent(raw string) (xferRecord, bool) {
	var rec xferRecord
	s := strings.TrimSpace(raw)
	for s != "" {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		key, rest, ok := strings.Cut(s, "=")
		if !ok || key == "" {
			break
		}
		var val string
		if strings.HasPrefix(rest, `"`) {
			quoted, err := strconv.QuotedPrefix(rest)
			if err != nil {
				break
			}
			unq, err := strconv.Unquote(quoted)
			if err != nil {
				break
			}
			val = unq
			s = rest[len(quoted):]
		} else {
			var tail string
			val, tail, _ = strings.Cut(rest, " ")
			s = tail
		}
		switch key {
		case "tool":
			rec.tool = val
		case "target":
			rec.target = val
		case "status":
			rec.status = val
		case "rx":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 0 {
				rec.rx = n
			}
		case "tx":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 0 {
				rec.tx = n
			}
		case "omitted":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
				rec.omitted = n
			}
		case "duration_ms":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 0 {
				rec.durationMS = n
			}
		}
	}
	return rec, rec.tool != ""
}

func formatXferBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatXferCount(rx, tx int64) string {
	switch {
	case rx > 0 && tx > 0:
		return fmt.Sprintf("%s received, %s sent", formatXferBytes(rx), formatXferBytes(tx))
	case rx > 0:
		return fmt.Sprintf("%s received", formatXferBytes(rx))
	case tx > 0:
		return fmt.Sprintf("%s sent", formatXferBytes(tx))
	default:
		return "0 B transferred"
	}
}

func formatXferDuration(ms int64) string {
	if ms < 100 {
		return ""
	}
	d := time.Duration(ms) * time.Millisecond
	if d < 10*time.Second {
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

// formatXferNote renders a parsed xfer event into a concise, uniform terminal
// note suitable for nc, scp, sftp, wget, curl, bash /dev/tcp, and harvesters.
func formatXferNote(raw string) string {
	rec, ok := parseXferEvent(raw)
	if !ok {
		return sanitizeOneLine(raw, 200)
	}
	head := sanitizeOneLine(rec.tool, 32)
	if rec.target != "" {
		head += " " + sanitizeOneLine(rec.target, 120)
	}
	var parts []string
	if rec.status != "" && rec.rx > 0 && isHTTPStatus(rec.status) {
		parts = append(parts, sanitizeOneLine(rec.status, 80))
		parts = append(parts, formatXferCount(rec.rx, rec.tx))
	} else {
		parts = append(parts, formatXferCount(rec.rx, rec.tx))
		if rec.status != "" {
			parts = append(parts, sanitizeOneLine(rec.status, 80))
		}
	}
	detail := strings.Join(parts, " · ")
	if dur := formatXferDuration(rec.durationMS); dur != "" {
		detail += " (" + dur + ")"
	}
	if rec.omitted > 0 {
		detail += fmt.Sprintf(" · %d additional transfers omitted", rec.omitted)
	}
	return head + " — " + detail
}

func summarizeXferAction(raw string) httpAction {
	rec, ok := parseXferEvent(raw)
	if !ok {
		return httpAction{Label: "Transfer", Detail: sanitizeOneLine(raw, 200)}
	}
	var parts []string
	if rec.tool != "" {
		parts = append(parts, sanitizeOneLine(rec.tool, 32))
	}
	if rec.status != "" && rec.rx > 0 && isHTTPStatus(rec.status) {
		parts = append(parts, sanitizeOneLine(rec.status, 80), formatXferCount(rec.rx, rec.tx))
	} else {
		parts = append(parts, formatXferCount(rec.rx, rec.tx))
		if rec.status != "" {
			parts = append(parts, sanitizeOneLine(rec.status, 80))
		}
	}
	detail := strings.Join(parts, " · ")
	if dur := formatXferDuration(rec.durationMS); dur != "" {
		detail += " (" + dur + ")"
	}
	if rec.omitted > 0 {
		detail += fmt.Sprintf(" · %d additional transfers omitted", rec.omitted)
	}
	return httpAction{
		Label:  "Transfer",
		Detail: detail,
		Code:   sanitizeOneLine(rec.target, 120),
	}
}

func isHTTPStatus(s string) bool {
	return len(s) >= 3 && s[0] >= '1' && s[0] <= '5' && s[1] >= '0' && s[1] <= '9' && s[2] >= '0' && s[2] <= '9'
}
