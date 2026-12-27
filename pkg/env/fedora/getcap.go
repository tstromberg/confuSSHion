package fedora

import (
	"context"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdGetcap reads the synthetic filesystem. Fedora's virtual files have no
// file-capability attributes, so only verbose mode lists existing entries.
func cmdGetcap(ctx context.Context, p *shell.Proc) int {
	const usage = "usage: getcap [-v] [-n] [-r] [-h] filename [ ... ]"
	var recursive, verbose bool
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		option := args[0]
		args = args[1:]
		if option == "--" {
			break
		}
		for _, flag := range option[1:] {
			switch flag {
			case 'r':
				recursive = true
			case 'v':
				verbose = true
			case 'n': // The virtual files have no namespace-specific attributes.
			case 'h':
				p.Printf("%s\n", usage)
				return 0
			default:
				p.Errorf("%s", usage)
				return 1
			}
		}
	}
	if len(args) == 0 {
		p.Errorf("%s", usage)
		return 1
	}
	status := 0
	var visit func(string)
	visit = func(name string) {
		if ctx.Err() != nil {
			status = 1
			return
		}
		abs := p.Abs(name)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			p.Errorf("%s (%v)", name, err)
			status = 1
			return
		}
		if verbose {
			p.Printf("%s\n", name)
		}
		if recursive && node.Mode.IsDir() {
			children, err := p.Sh.FS.ReadDir(abs)
			if err != nil {
				p.Errorf("%s (%v)", name, err)
				status = 1
				return
			}
			for _, child := range children {
				visit(path.Join(name, child))
			}
		}
	}
	for _, target := range args {
		visit(target)
	}
	return status
}
