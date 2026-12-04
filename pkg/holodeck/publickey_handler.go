package holodeck

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/store"
	gossh "golang.org/x/crypto/ssh"
	"k8s.io/klog/v2"
)

// RecordSSHRequest persists the client-supplied channel request for analysis.
func (h *Holodeck) RecordSSHRequest(ctx context.Context, sid, typ, value string, payload []byte, wantReply bool) {
	if h.store != nil {
		if err := h.store.RecordSSHRequest(context.WithoutCancel(ctx), sid, typ, value, payload, wantReply); err != nil {
			klog.Errorf("record SSH request: %v", err)
		}
	}
}

// PasswordHandler evaluates password logins, records every attempt (accepted
// or rejected), and simulates realistic PAM timing when AuthDelay is enabled.
func (h *Holodeck) PasswordHandler(ctx ssh.Context, password string) bool {
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()
	accepted, reason := h.shouldAcceptSecret(remoteIP, password)
	h.sleepAuthDelay(ctx, accepted)

	klog.Infof("Password auth [%s] user=%q from=%q local=%q client=%q accepted=%t password=%q reason=%q",
		sid, ctx.User(), ctx.RemoteAddr(), ctx.LocalAddr(), clientVer, accepted, password, reason)

	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           sid,
			RemoteIP:      remoteIP,
			User:          ctx.User(),
			Method:        "password",
			Secret:        password,
			ClientVersion: clientVer,
			Accepted:      accepted,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record password auth: %v", err)
		}
	}
	if !accepted {
		return false
	}
	h.setAuthRecord(sid, &authRecord{
		method:        "password",
		password:      password,
		clientVersion: clientVer,
	})
	return true
}

// KeyboardInteractiveHandler prompts for a password, evaluates the answer
// using the same policy as PasswordHandler, and records the attempt.
func (h *Holodeck) KeyboardInteractiveHandler(ctx ssh.Context, challenger gossh.KeyboardInteractiveChallenge) bool {
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()

	answers, err := challenger(ctx.User(), "", []string{"Password: "}, []bool{false})
	if err != nil {
		klog.Infof("Keyboard-interactive auth [%s] user=%q from=%q local=%q client=%q accepted=false err=%q",
			sid, ctx.User(), ctx.RemoteAddr(), ctx.LocalAddr(), clientVer, err)
		return false
	}
	secret := ""
	if len(answers) > 0 {
		secret = answers[0]
	}
	accepted, reason := h.shouldAcceptSecret(remoteIP, secret)
	h.sleepAuthDelay(ctx, accepted)

	klog.Infof("Keyboard-interactive auth [%s] user=%q from=%q local=%q client=%q accepted=%t password=%q reason=%q",
		sid, ctx.User(), ctx.RemoteAddr(), ctx.LocalAddr(), clientVer, accepted, secret, reason)

	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           sid,
			RemoteIP:      remoteIP,
			User:          ctx.User(),
			Method:        "keyboard-interactive",
			Secret:        secret,
			ClientVersion: clientVer,
			Accepted:      accepted,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record keyboard-interactive auth: %v", err)
		}
	}
	if !accepted {
		return false
	}
	h.setAuthRecord(sid, &authRecord{
		method:        "keyboard-interactive",
		password:      secret,
		clientVersion: clientVer,
	})
	return true
}

// PublicKeyHandler records public key authentication attempts. Valid keys from
// h.auth are accepted; unknown keys are rejected so clients fall back to
// keyboard-interactive/password auth (unless AcceptAnyPubKey is set).
func (h *Holodeck) PublicKeyHandler(ctx ssh.Context, key ssh.PublicKey) bool {
	sid := ctx.SessionID()
	remoteIP := hostIP(ctx.RemoteAddr().String())
	clientVer := ctx.ClientVersion()
	txt := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
	fp := gossh.FingerprintSHA256(key)

	accepted := h.acceptAnyPubKey
	authUser := ""
	if h.auth != nil {
		if user := h.auth.ValidKey(txt); user != nil {
			accepted = true
			authUser = user.Username
		} else {
			accepted = false
		}
	}

	klog.Infof("Public key auth [%s] user=%q from=%q local=%q client=%q key_type=%q fp=%q public_key=%q accepted=%t auth_user=%q",
		sid, ctx.User(), ctx.RemoteAddr(), ctx.LocalAddr(), clientVer, key.Type(), fp, txt, accepted, authUser)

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

func (h *Holodeck) shouldAcceptSecret(remoteIP, secret string) (accepted bool, reason string) {
	if h.authRejectFirst <= 0 {
		return true, ""
	}
	if secret == "" {
		return false, "empty password"
	}

	now := time.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()

	if len(h.ipAuthAttempts) >= maxAuthRecords {
		cutoff := now.Add(-ipAuthTTL)
		for k, st := range h.ipAuthAttempts {
			if st.lastSeen.Before(cutoff) {
				delete(h.ipAuthAttempts, k)
			}
		}
		if len(h.ipAuthAttempts) >= maxAuthRecords {
			clear(h.ipAuthAttempts)
		}
	}

	st := h.ipAuthAttempts[remoteIP]
	if st == nil || now.Sub(st.lastSeen) > ipAuthTTL {
		st = &ipAuthState{}
		h.ipAuthAttempts[remoteIP] = st
	}
	st.lastSeen = now
	st.attempts++
	if st.attempts <= h.authRejectFirst {
		return false, fmt.Sprintf("rejecting initial attempt %d/%d", st.attempts, h.authRejectFirst)
	}
	return true, ""
}

func (h *Holodeck) sleepAuthDelay(ctx context.Context, accepted bool) {
	if !h.authDelay {
		return
	}
	minD, maxD := 350*time.Millisecond, 750*time.Millisecond
	if accepted {
		minD, maxD = 120*time.Millisecond, 320*time.Millisecond
	}
	d := authRandDuration(minD, maxD)
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func authRandDuration(minD, maxD time.Duration) time.Duration {
	span := int64(maxD - minD)
	if span <= 0 {
		return minD
	}
	v, err := rand.Int(rand.Reader, big.NewInt(span+1))
	if err != nil {
		return minD + time.Duration(span/2)
	}
	return minD + time.Duration(v.Int64())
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

// claimAuthSession returns a unique session ID for a channel on the SSH
// connection identified by fullSID, plus a snapshot of the connection's
// authRecord without deleting it (so multiplexed channels retain auth metadata
// and never collide on SQLite's primary key).
func (h *Holodeck) claimAuthSession(fullSID string) (string, *authRecord) {
	short := fullSID
	if len(short) > 12 {
		short = short[:12]
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	var recCopy *authRecord
	if rec := h.authRecords[fullSID]; rec != nil {
		cp := *rec
		recCopy = &cp
	}

	if len(h.sessionCounts) >= maxAuthRecords {
		clear(h.sessionCounts)
	}
	h.sessionCounts[fullSID]++
	seq := h.sessionCounts[fullSID]
	if seq == 1 {
		return short, recCopy
	}
	return fmt.Sprintf("%s-%d", short, seq), recCopy
}
