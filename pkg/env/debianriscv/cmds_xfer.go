package debianriscv

import (
	"context"
	"net/url"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func (e *Env) cmdWget(ctx context.Context, p *shell.Proc) int {
	outPath := ""
	quiet := false
	isPost := false
	var targetURL string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case (arg == "-O" || arg == "--output-document") && i+1 < len(p.Args):
			i++
			outPath = p.Args[i]
		case strings.HasPrefix(arg, "--output-document="):
			outPath = strings.TrimPrefix(arg, "--output-document=")
		case arg == "-q" || arg == "--quiet":
			quiet = true
		case strings.HasPrefix(arg, "--post-data") || strings.HasPrefix(arg, "--post-file") || arg == "--method=POST":
			isPost = true
		case strings.HasPrefix(arg, "-"):
		default:
			if targetURL == "" {
				targetURL = arg
			}
		}
	}
	if targetURL == "" {
		p.Errorf("wget: missing URL")
		return 1
	}
	if isPost {
		if e.OnOutbound != nil {
			e.OnOutbound("wget-post", p.Args[1:])
		}
		if !quiet {
			p.Errorf("Connecting to %s... connected.\nHTTP request sent, awaiting response... 200 OK", hostOfURL(targetURL))
		}
		return 0
	}
	if e.Fetcher == nil {
		p.Errorf("wget: unable to resolve host address '%s'", hostOfURL(targetURL))
		return 4
	}
	resp, err := e.Fetcher.Get(ctx, targetURL, "Wget/1.25.0")
	if err != nil {
		p.Errorf("wget: %v", err)
		return 4
	}
	data := resp.Body
	if outPath == "-" {
		_, _ = p.Stdout.Write(data) //nolint:errcheck // best-effort stdout write
		return 0
	}
	if outPath == "" {
		outPath = filenameFromURL(targetURL)
	}
	if err := p.Sh.FS.WriteFile(p.Abs(outPath), data, 0o644, false); err != nil {
		p.Errorf("wget: %s: %v", outPath, err)
		return 3
	}
	if !quiet {
		p.Errorf("'%s' saved [%d/%d]", outPath, len(data), len(data))
	}
	return 0
}

func (e *Env) cmdCurl(ctx context.Context, p *shell.Proc) int {
	outPath := ""
	remoteName := false
	isPost := false
	var targetURL string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case (arg == "-o" || arg == "--output") && i+1 < len(p.Args):
			i++
			outPath = p.Args[i]
		case arg == "-O" || arg == "--remote-name":
			remoteName = true
		case arg == "-X" && i+1 < len(p.Args):
			i++
			if strings.EqualFold(p.Args[i], "POST") || strings.EqualFold(p.Args[i], "PUT") {
				isPost = true
			}
		case arg == "-d" || arg == "--data" || arg == "--data-raw" || arg == "--data-binary" || arg == "-F" || arg == "--form":
			isPost = true
			if i+1 < len(p.Args) {
				i++
			}
		case strings.HasPrefix(arg, "--data=") || strings.HasPrefix(arg, "-d"):
			isPost = true
		case strings.HasPrefix(arg, "-"):
		default:
			if targetURL == "" {
				targetURL = arg
			}
		}
	}
	if targetURL == "" {
		p.Errorf("curl: try 'curl --help' for more information")
		return 2
	}
	if isPost {
		if e.OnOutbound != nil {
			e.OnOutbound("curl-post", p.Args[1:])
		}
		return 0
	}
	if e.Fetcher == nil {
		p.Errorf("curl: (6) Could not resolve host: %s", hostOfURL(targetURL))
		return 6
	}
	resp, err := e.Fetcher.Get(ctx, targetURL, "curl/8.14.1")
	if err != nil {
		p.Errorf("curl: (7) %v", err)
		return 7
	}
	data := resp.Body
	if outPath == "" && remoteName {
		outPath = filenameFromURL(targetURL)
	}
	if outPath == "" || outPath == "-" {
		_, _ = p.Stdout.Write(data) //nolint:errcheck // best-effort stdout write
		return 0
	}
	if err := p.Sh.FS.WriteFile(p.Abs(outPath), data, 0o644, false); err != nil {
		p.Errorf("curl: Failed to open %s: %v", outPath, err)
		return 23
	}
	return 0
}

func (e *Env) cmdScp(_ context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound("scp", p.Args[1:])
	}
	p.Errorf("ssh: connect to host port 22: Connection timed out\nscp: Connection closed")
	return 1
}

func (e *Env) cmdSSH(_ context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound("ssh", p.Args[1:])
	}
	p.Errorf("ssh: connect to host port 22: Connection timed out")
	return 255
}

func (e *Env) cmdRemoteStub(_ context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	p.Errorf("%s: unable to connect to remote host: Connection timed out", tool)
	return 1
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Hostname()
}

func filenameFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "index.html"
	}
	base := path.Base(u.Path)
	if base == "" || base == "/" || base == "." {
		return "index.html"
	}
	return base
}
