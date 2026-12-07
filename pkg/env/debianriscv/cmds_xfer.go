package debianriscv

import (
	"context"
	"path"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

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

func (e *Env) cmdRemoteStub(ctx context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	p.Errorf("%s: unable to connect to remote host: Connection timed out", tool)
	return 1
}
