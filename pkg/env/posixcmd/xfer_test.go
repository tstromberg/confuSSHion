package posixcmd

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// payloadServer answers as the server the real curl 8.24 and wget 1.25 were
// run against to get the output the tests below want.
func payloadServer(_ context.Context, r *fetch.Request) (*fetch.Response, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, err
	}
	resp := &fetch.Response{URL: r.URL, Addr: "185.221.64.112", Header: http.Header{}}
	answer := func(code int, status, body string) (*fetch.Response, error) {
		resp.Code, resp.Status, resp.Length, resp.Body = code, status, int64(len(body)), []byte(body)
		if r.Head {
			resp.Body = nil
		}
		return resp, nil
	}
	switch p := u.Path; {
	case u.Scheme == "ftp" && p == "/bot":
		return answer(200, "complete", "as "+u.User.String()+"\n")
	case u.Scheme == "ftp":
		return nil, &textproto.Error{Code: 550, Msg: "No such file"}
	case p == "/cut":
		resp.Code, resp.Status, resp.Length, resp.Body = 200, "200 OK", 9000, []byte(strings.Repeat("A", 5000))
		return resp, io.ErrUnexpectedEOF
	case p == "/redir" && r.NoRedirect:
		resp.Header.Set("Location", "/one")
		return answer(302, "302 Found", "moved\n")
	case p == "/redir":
		resp.URL, resp.Redirects = "http://h.example/one", 1
		return answer(200, "200 OK", "one\n")
	case p == "/headers":
		var lines []string
		for name, values := range r.Header {
			lines = append(lines, name+": "+strings.Join(values, ","))
		}
		slices.Sort(lines)
		return answer(200, "200 OK", strings.Join(lines, "\n")+"\n")
	case p == "/one", p == "/two", p == "/get.php":
		return answer(200, "200 OK", strings.TrimPrefix(u.RequestURI(), "/")+"\n")
	default:
		return answer(404, "404 Not Found", "nf\n")
	}
}

// xferRun is what running a command line left behind.
type xferRun struct {
	out, errs string
	samples   []string // the "op path" of each sample
	sources   map[string]string
	transfers []vfs.Transfer
	fsys      *vfs.FS
}

func runXfer(t *testing.T, cmd string, busybox bool) *xferRun {
	t.Helper()
	nodes := map[string]*vfs.Node{"/dev/null": {Mode: fs.ModeCharDevice | 0o666, Owner: "root", Group: "root"}}
	for _, dir := range []string{"/", "/dev", "/bin", "/tmp"} {
		nodes[dir] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	}
	cfg := TransferConfig{remote: payloadServer, WgetUA: "Wget/1.25.0", CurlUA: "curl/8.24.0", BusyBoxWget: busybox}
	cmds := map[string]shell.Command{
		"/bin/curl": NewCurlCommand(cfg), "/bin/wget": NewWgetCommand(cfg), "/bin/cat": cmdCat,
	}
	for name := range cmds {
		nodes[name] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 64}
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	r := &xferRun{sources: make(map[string]string)}
	r.fsys = &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	note := func(op, p string) {
		r.samples = append(r.samples, op+" "+p)
		r.sources[p] = r.fsys.SourceURL(p)
	}
	r.fsys.OnSampleWrite = func(p string, _ []byte, _ bool) { note("write", p) }
	r.fsys.OnPartialSample = func(p string, _ []byte) { note("partial", p) }
	r.fsys.OnTransfer = func(tr vfs.Transfer) { r.transfers = append(r.transfers, tr) }
	sh := shell.New(r.fsys, 100, "/tmp", map[string]string{"PATH": "/bin"})
	var out, errs strings.Builder
	sh.Stdin, sh.Stdout, sh.Stderr, sh.Cmds = strings.NewReader(""), &out, &errs, cmds
	sh.RunCommand(t.Context(), strings.ReplaceAll(cmd, "U/", "http://h.example/"))
	r.out, r.errs = out.String(), errs.String()
	return r
}

// TestTransferOptions checks options against what the real programs do. A
// case asks for one URL unless it says otherwise, so that no option's value
// is taken for one.
func TestTransferOptions(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cmd, want string // standard output
		asked     int    // URLs asked for, if not 1
	}{
		{"curl -s -o a U/one -o b U/two; cat a b", "one\ntwo\n", 2},
		{"curl -s -o a U/one U/two", "two\n", 2},
		{"curl -s -O -O U/one U/two; cat one two", "one\ntwo\n", 2},
		{"curl -s --output-dir d --create-dirs -o a U/one; cat d/a", "one\n", 0},
		{"curl -s -o /dev/null -w '%{http_code}' U/one", "200", 0},
		{"curl -s -L -w '%{http_code} %{num_redirects} %{url_effective}\\n' U/redir", "one\n200 1 http://h.example/one\n", 0},
		{"curl -s -w '[%{http_code} %{size_download} %{redirect_url} %{scheme} %{http_version} %{method} 100%%]\\n' U/redir", "moved\n[302 6 http://h.example/one http 1.1 GET 100%]\n", 0},
		{"curl --proto '=http' --tlsv1.2 -sSf U/one", "one\n", 0},
		{"curl -s --url U/one", "one\n", 0},
		{"curl -sG -d a=b --data-urlencode 'c=d e' U/get.php", "get.php?a=b&c=d%20e\n", 0},
		{"curl -sO 'U/get.php?f=bot'; cat get.php", "get.php?f=bot\n", 0},
		{"curl -fsS U/missing; echo rc=$?", "rc=22\n", 0},
		{"curl -sI U/one", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n", 0},
		{"curl -s ftp://h.example/bot", "as anonymous:ftp%40example.com\n", 0},
		{"curl -s ftp://h.example/gone; echo rc=$?", "rc=78\n", 0},
		{"curl -s -H 'X-Key: k' -b a=b -e r -H 'Accept:' U/headers", "Cookie: a=b\nReferer: r\nUser-Agent: curl/8.24.0\nX-Key: k\n", 0},
		{"curl -s -H 'Bad\nName: x' -H 'X: a\r\nY: b' U/headers", "Accept: */*\nUser-Agent: curl/8.24.0\n", 0},
		{"wget -q -O- U/redir", "one\n", 0},
		{"wget -q 'U/get.php?f=a/b'; cat 'get.php?f=a%2Fb'", "get.php?f=a/b\n", 0},
		{"wget -q --user-agent=botnet --header='X-Key: k' -O- U/headers", "Accept-Encoding: identity\nAccept: */*\nConnection: Keep-Alive\nUser-Agent: botnet\nX-Key: k\n", 0},
		{"wget -q -Pnp/dd U/one; cat np/dd/one", "one\n", 0},
		{"wget -q --tries 1 -e robots=off --limit-rate 9k -O- U/one", "one\n", 0},
		{"wget -qnc U/one; cat one", "one\n", 0},
		{"wget -cqO x U/one; cat x", "one\n", 0},
		{"wget -q --spider U/one; echo rc=$?; cat one", "rc=0\n", 0},
		{"wget -q --spider U/missing; echo rc=$?", "rc=8\n", 0},
		{"wget -q -O f U/missing; echo rc=$?; cat f", "rc=8\n", 0},
		{"echo U/one >l; echo U/two >>l; wget -q -i l; cat one two", "one\ntwo\n", 2},
		{"wget -q -O- ftp://h.example/bot", "as anonymous:-wget%40\n", 0},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			t.Parallel()
			r := runXfer(t, tt.cmd, false)
			if r.out != tt.want {
				t.Errorf("stdout = %q, want %q (stderr %q)", r.out, tt.want, r.errs)
			}
			if len(r.transfers) != max(tt.asked, 1) {
				t.Errorf("transfers = %+v, want %d", r.transfers, max(tt.asked, 1))
			}
		})
	}
}

// TestTransferCutShort checks that what arrived of a broken download is
// saved, kept as a partial sample, and reported as the real programs do.
func TestTransferCutShort(t *testing.T) {
	for _, tt := range []struct {
		cmd, status, errs, sample string
		busybox                   bool
	}{
		{"curl -sS -o x U/cut", "rc=18\n", "curl: (18) end of response with 4000 bytes missing\n", "/tmp/x", false},
		{"curl -s U/cut >x", "rc=18\n", "", "/dev/stdout/cut", false},
		{"wget -O x U/cut", "rc=4\n", "Connection closed at byte 5000. Giving up.\n", "/tmp/x", false},
		{"wget -O x U/cut", "rc=1\n", "wget: connection closed prematurely\n", "/tmp/x", true},
	} {
		r := runXfer(t, tt.cmd+"; echo rc=$?", tt.busybox)
		if r.out != tt.status || !strings.Contains(r.errs, tt.errs) {
			t.Errorf("%q = %q, stderr %q, want %q and %q", tt.cmd, r.out, r.errs, tt.status, tt.errs)
		}
		if len(r.samples) == 0 || r.samples[0] != "partial "+tt.sample || r.sources[tt.sample] != "http://h.example/cut" {
			t.Errorf("%q recorded %q from %q", tt.cmd, r.samples, r.sources)
		}
		if got, err := r.fsys.ReadFile("/tmp/x"); err != nil || len(got) != 5000 {
			t.Errorf("%q saved %d bytes, %v, want 5000", tt.cmd, len(got), err)
		}
	}
}

// TestTransferAlwaysCaptured checks that a payload is kept even if curl or
// wget has nowhere to put it, as it is not fetched again.
func TestTransferAlwaysCaptured(t *testing.T) {
	for _, cmd := range []string{"curl -s -o /dev/null U/one", "curl -s -o /nodir/x U/one", "wget -q -O /dev/null U/one", "wget -q -O- U/one"} {
		if r := runXfer(t, cmd, false); !slices.Equal(r.samples, []string{"write /dev/stdout/one"}) {
			t.Errorf("%q recorded %q", cmd, r.samples)
		}
	}
}

// TestTransferAbandoned checks that a download its command was stopped in
// the middle of is recorded so that the whole of it is still harvested.
func TestTransferAbandoned(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cfg := TransferConfig{remote: func(ctx context.Context, r *fetch.Request) (*fetch.Response, error) {
		cancel()
		return &fetch.Response{URL: r.URL, Status: "200 OK", Code: 200, Body: []byte("part")}, ctx.Err()
	}}
	var got []vfs.Transfer
	fsys := &vfs.FS{OnTransfer: func(tr vfs.Transfer) { got = append(got, tr) }}
	u := &url.URL{Scheme: "http", Host: "h.example", Path: "/bot"}
	resp, err := cfg.transfer(ctx, fsys, "wget", u, &request{Request: fetch.Request{URL: u.String()}})
	if resp == nil || err == nil || len(got) != 1 || got[0].Status != vfs.TransferAbandoned || got[0].Received != 4 {
		t.Errorf("transfer = %+v, %v, recorded %+v", resp, err, got)
	}
}

// TestTransferHarvestMarks checks the records that keep a URL from being
// fetched again: those for a mere look must not read as downloads.
func TestTransferHarvestMarks(t *testing.T) {
	for cmd, want := range map[string]string{
		"curl -s U/one": "curl 200 OK", "curl -sI U/one": "curl-head 200 OK", "curl -s U/redir": "curl 302 Found",
		"wget -q U/one": "wget 200 OK", "wget -q --spider U/one": "wget-head 200 OK", "curl -s U/cut": "curl 200 OK, cut short",
	} {
		r := runXfer(t, cmd, false)
		if len(r.transfers) != 1 || r.transfers[0].Tool+" "+r.transfers[0].Status != want {
			t.Errorf("%q recorded %+v, want %s", cmd, r.transfers, want)
		}
	}
}
