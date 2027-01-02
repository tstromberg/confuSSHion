package kubeapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// made is what a cluster makes up as it runs workloads, by where it shows.
var made = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`), "TIME"},
	{regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), "UID"},
	{regexp.MustCompile(`[0-9a-f]{64}`), "HASH"},
	{regexp.MustCompile(`10\.42\.0\.\d+`), "PODIP"},
	{regexp.MustCompile(`10\.43\.\d+\.\d+`), "SVCIP"},
	{regexp.MustCompile(`\b(web|kube-controller|cj|j1|st|evil|badimg|crash|nocmd|coredns|local-path-provisioner|metrics-server)([.-])[0-9a-z]+(-[0-9a-z]{5})?\b`), "$1${2}ID"},
	{regexp.MustCompile(`\.18f[0-9a-f]{13}`), ".EVENT"},
	{regexp.MustCompile(`\d+\.\d+s \(\d+\.\d+s including waiting\)`), "TOOK"},
	{regexp.MustCompile(`kube-api-access-[a-z0-9]{5}`), "kube-api-access-ID"},
}

// lasts matches where a table shows how long something took or has been, how
// often an event happened by then, or a port the cluster picked.
var lasts = regexp.MustCompile(`rows\[\d+\]\.cells\[\d+\]$`)

// unmade returns o with what was made up removed from its fields' names.
func unmade(o map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range o {
		for _, m := range made {
			k = m.re.ReplaceAllString(k, m.to)
		}
		if strings.HasSuffix(k, "-template-hash") || strings.HasSuffix(k, "-revision-hash") {
			v = "ID"
		}
		out[k] = v
	}
	return out
}

// differences lists where got is not as want, apart from what was made up.
func differences(at string, got, want any) []string {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s: %v, want %v", at, got, want)}
		}
		var out []string
		g, w = unmade(g), unmade(w)
		names := maps.Clone(w)
		maps.Copy(names, g)
		for _, k := range slices.Sorted(maps.Keys(names)) {
			_, has := g[k]
			_, wants := w[k]
			if has != wants {
				out = append(out, fmt.Sprintf("%s.%s: present is %v, want %v (%.200v)", at, k, has, wants, names[k]))
				continue
			}
			out = append(out, differences(at+"."+k, g[k], w[k])...)
		}
		return out
	case []any:
		g, ok := got.([]any)
		if missing, extra := unmatched(g, w); ok && len(missing)+len(extra) > 0 {
			return []string{fmt.Sprintf("%s: lacks %q, has %q", at, missing, extra)}
		}
		if !ok || len(g) != len(w) {
			return []string{fmt.Sprintf("%s: %d entries, want %d:\n  %.1500v\n  %.1500v", at, len(g), len(w), got, want)}
		}
		var out []string
		for i := range w {
			out = append(out, differences(fmt.Sprintf("%s[%d]", at, i), g[i], w[i])...)
		}
		return out
	case string:
		g, _ := got.(string)
		for _, m := range made {
			g, w = m.re.ReplaceAllString(g, m.to), m.re.ReplaceAllString(w, m.to)
		}
		if g != w && !lasts.MatchString(at) {
			return []string{fmt.Sprintf("%s: %q, want %q", at, g, w)}
		}
	default:
		if got != want && !strings.HasSuffix(at, "nodePort") && !strings.HasSuffix(at, ".count") && !lasts.MatchString(at) {
			return []string{fmt.Sprintf("%s: %v, want %v", at, got, want)}
		}
	}
	return nil
}

// ordered sorts a list's entries, as a cluster lists by name and names have
// random parts.
func ordered(v any) any {
	o, ok := v.(map[string]any)
	if !ok {
		return v
	}
	for _, field := range []string{"items", "rows"} {
		if l, ok := o[field].([]any); ok {
			// A cluster that has run for a day has forgotten how its node came up.
			l = slices.DeleteFunc(l, func(x any) bool { return strings.HasPrefix(label(x), "lima-k3sref") })
			o[field] = l
			slices.SortStableFunc(l, func(a, b any) int { return strings.Compare(label(a), label(b)) })
		}
	}
	return o
}

// unmatched returns the labels only want or only got has.
func unmatched(got, want []any) (missing, extra []string) {
	n := map[string]int{}
	for _, x := range want {
		n[label(x)]++
	}
	for _, x := range got {
		n[label(x)]--
	}
	for _, l := range slices.Sorted(maps.Keys(n)) {
		switch {
		case n[l] > 0:
			missing = append(missing, l)
		case n[l] < 0:
			extra = append(extra, l)
		}
	}
	return missing, extra
}

func label(v any) string {
	o, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	if inner, ok := o["object"].(map[string]any); ok {
		o = inner
	}
	s := str(o, "metadata", "name") + str(o, "reason") + str(o, "message")
	if cells := items(v, "cells"); strings.Contains(s, ".18f") && len(cells) > 6 {
		s += fmt.Sprint(cells[2], cells[6]) // as an event itself would say
	}
	for _, m := range made {
		s = m.re.ReplaceAllString(s, m.to)
	}
	return s
}

// TestWorkloads deploys what was deployed on a real cluster and compares
// what both said of it 25 seconds later.
func TestWorkloads(t *testing.T) { synctest.Test(t, testWorkloads) }

func testWorkloads(t *testing.T) {
	time.Sleep(27*365*24*time.Hour + 26*time.Second) // the capture began late in a minute
	a := testApp(t, 0)                               // as young as the real one
	waited := false
	steps := exchanges(t, "workloads.json")
	for i := range steps {
		e := &steps[i]
		if e.Method == http.MethodGet && !waited {
			waited = true
			time.Sleep(16 * time.Second) // the real one took 10 to start the first
		}
		got := e.send(t, a)
		name := e.Method + " " + e.Path
		if e.Header["Accept"] != "" {
			name += " as table"
		}
		if got.Status != e.Status {
			t.Errorf("%s: status %d, want %d: %.300s", name, got.Status, e.Status, got.Body)
			continue
		}
		var g, w any
		if err := json.Unmarshal(got.Body, &g); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(e.Response), &w); err != nil {
			t.Fatal(err)
		}
		// The capture caught this one at the very moment of its second restart.
		settled := func(list any) any {
			for _, field := range []string{"items", "rows"} {
				if l := items(list, field); l != nil {
					list.(map[string]any)[field] = slices.DeleteFunc(l, func(x any) bool { return label(x) == "nocmd" })
				}
			}
			return list
		}
		g, w = settled(g), settled(w)
		for _, d := range differences("", ordered(g), ordered(w)) {
			if !strings.HasPrefix(d, ".metadata.resourceVersion") && !strings.Contains(d, ".resourceVersion:") {
				t.Errorf("%s: %s", name, d)
			}
		}
	}
}
