package main

import (
	"context"
	"log"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
)

// drainTimeout is how long a stopping honeypot lets open SSH and telnet
// sessions run on. TimeoutStopSec in deploy/systemd/confusshion.service
// leaves room past it for the disconnects, saves and final upload after it.
const drainTimeout = 30 * time.Second

// shutdown stops a honeypot that was told to stop. It refuses new SSH and
// telnet logins and lets open ones finish for up to drain, then
// disconnects the rest and cancels the serving context, which stops the other
// decoys. It returns once every session has saved its end time, or after a
// few more seconds. The deferred closes in run then upload what was saved.
func shutdown(
	cancel context.CancelFunc, srv *ssh.Server, telnetSrv *telnetServer,
	conns *sshPersonaState, deck *holodeck.Holodeck, drain time.Duration,
) {
	started := time.Now()
	log.Printf("Stopping: refusing new logins, waiting up to %s for %d open SSH/telnet connections", drain, conns.openConns())

	ctx, cancelWait := context.WithTimeout(context.Background(), drain)
	defer cancelWait()
	telnetSrv.close()
	// Shutdown closes the SSH listeners, then waits for SSH connections; its
	// error only says the deadline passed or a listener was already closed.
	_ = srv.Shutdown(ctx) //nolint:errcheck // see above
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for conns.openConns() > 0 && ctx.Err() == nil { // telnet connections
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}

	cut := conns.disconnectAll()
	cancel()
	deck.WaitSessions(5 * time.Second)
	log.Printf("Stopped in %s; disconnected %d connections still open at the deadline",
		time.Since(started).Round(time.Millisecond), cut)
}
