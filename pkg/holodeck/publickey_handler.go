package holodeck

import (
	"strings"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/store"
	gossh "golang.org/x/crypto/ssh"
	"k8s.io/klog/v2"
)

// PasswordHandler accepts every password login and records the username,
// password, remote IP, and client version.
func (h *Holodeck) PasswordHandler(ctx ssh.Context, password string) bool {
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()
	klog.Infof("Password auth [%s] user=%q from=%s client=%q", sid, ctx.User(), remoteIP, clientVer)

	h.setAuthRecord(sid, &authRecord{
		method:        "password",
		password:      password,
		clientVersion: clientVer,
	})
	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           sid,
			RemoteIP:      remoteIP,
			User:          ctx.User(),
			Method:        "password",
			Secret:        password,
			ClientVersion: clientVer,
			Accepted:      true,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record password auth: %v", err)
		}
	}
	return true
}

// KeyboardInteractiveHandler prompts for a password, accepts any answer, and
// records the attempt.
func (h *Holodeck) KeyboardInteractiveHandler(ctx ssh.Context, challenger gossh.KeyboardInteractiveChallenge) bool {
	answers, err := challenger(ctx.User(), "", []string{"Password: "}, []bool{false})
	if err != nil {
		return false
	}
	secret := ""
	if len(answers) > 0 {
		secret = answers[0]
	}
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()
	klog.Infof("Keyboard-interactive auth [%s] user=%q from=%s client=%q", sid, ctx.User(), remoteIP, clientVer)

	h.setAuthRecord(sid, &authRecord{
		method:        "keyboard-interactive",
		password:      secret,
		clientVersion: clientVer,
	})
	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           sid,
			RemoteIP:      remoteIP,
			User:          ctx.User(),
			Method:        "keyboard-interactive",
			Secret:        secret,
			ClientVersion: clientVer,
			Accepted:      true,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record keyboard-interactive auth: %v", err)
		}
	}
	return true
}

// PublicKeyHandler records public key authentication attempts. When
// requirePubKey is enabled, it enforces h.auth; otherwise it accepts any key
// (honeypot mode).
func (h *Holodeck) PublicKeyHandler(ctx ssh.Context, key ssh.PublicKey) bool {
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()
	txt := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
	klog.Infof("Public key auth [%s] user=%q from=%s client=%q", sid, ctx.User(), remoteIP, clientVer)

	accepted := true
	authUser := ""
	if h.auth != nil {
		if user := h.auth.ValidKey(txt); user != nil {
			authUser = user.Username
		} else if h.requirePubKey {
			accepted = false
		}
	}
	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           sid,
			RemoteIP:      remoteIP,
			User:          ctx.User(),
			Method:        "publickey",
			Secret:        txt,
			ClientVersion: clientVer,
			Accepted:      accepted,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record publickey auth: %v", err)
		}
	}
	if !accepted {
		return false
	}
	h.setAuthRecord(sid, &authRecord{
		authUser:      authUser,
		method:        "publickey",
		publicKey:     txt,
		clientVersion: clientVer,
	})
	return true
}

func (h *Holodeck) setAuthRecord(sid string, rec *authRecord) {
	now := time.Now().UTC()
	rec.recordedAt = now
	h.mu.Lock()
	if len(h.authRecords) >= maxAuthRecords {
		cutoff := now.Add(-authRecordTTL)
		for k, v := range h.authRecords {
			if v.recordedAt.Before(cutoff) {
				delete(h.authRecords, k)
			}
		}
		if len(h.authRecords) >= maxAuthRecords {
			clear(h.authRecords)
		}
	}
	h.authRecords[sid] = rec
	h.mu.Unlock()
}

func (h *Holodeck) popAuthRecord(sid string) *authRecord {
	h.mu.Lock()
	rec := h.authRecords[sid]
	delete(h.authRecords, sid)
	h.mu.Unlock()
	return rec
}
