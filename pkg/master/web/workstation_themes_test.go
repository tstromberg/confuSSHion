package web

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
)

func TestWorkstationTerminalRendering(t *testing.T) {
	tmpl, err := template.New("parts.html").Funcs(templateFuncs("test")).ParseFS(assetsFS, "templates/parts.html")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env, osName, family, title, prompt string
	}{
		{"macos", "macOS Monterey 12.7.6", "mac", "mara — -bash — 80×24", "studio:~ mara$ "},
		{"rhapsody", "Rhapsody DR2 5.1", "platinum", "/bin/sh (ttyp0)", "studio $ "},
		{"nextstep", "NeXTSTEP 3.3", "next", "/bin/sh (ttyp0)", "studio $ "},
		{"irix", "IRIX 6.5.30f", "sgi", "winterm", "studio $ "},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			for _, full := range []bool{false, true} {
				tv := newTerm(tc.env, tc.osName, "mara", "studio", full)
				if tv.Skin != tc.env || tv.Family != tc.family || tv.Title != tc.title {
					t.Fatalf("wrong workstation window: %+v", tv)
				}
				if tv.Menu != "" {
					t.Errorf("invented in-window menu: %q", tv.Menu)
				}
				wantPrompt := tc.prompt
				if !full {
					wantPrompt = "$ "
				}
				if tv.Prompt != wantPrompt {
					t.Errorf("prompt = %q, want %q", tv.Prompt, wantPrompt)
				}
				var html bytes.Buffer
				if err := tmpl.ExecuteTemplate(&html, "term", tv); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(html.String(), `data-os-term="`+tc.env+`"`) ||
					!strings.Contains(html.String(), "term-"+tc.family) {
					t.Errorf("rendered terminal lost its theme: %s", html.String())
				}
			}
			// OS-only session metadata must select the same skin as worker metadata.
			if got := osTermTheme("", tc.osName); got != tc.env {
				t.Errorf("OS-only skin = %q, want %q", got, tc.env)
			}
		})
	}
	if got := osPromptFor("irix", "IRIX", "root", "o2-edit"); got != "# " {
		t.Errorf("IRIX root prompt = %q", got)
	}
}

func TestWorkstationFontsEmbedded(t *testing.T) {
	css, err := assetsFS.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"x11-fixed-7x13", "x11-courier-12", "dejavu-sans-mono"} {
		asset := "fonts/" + name + ".woff2"
		if !strings.Contains(string(css), "url("+asset+")") {
			t.Errorf("font %s is not used by CSS", name)
		}
		data, err := assetsFS.ReadFile("static/" + asset)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(data, []byte("wOF2")) {
			t.Errorf("%s is not a WOFF2 font", name)
		}
	}
}
