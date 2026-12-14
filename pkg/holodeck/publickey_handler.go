package holodeck

import (
	"context"
	"crypto/rand"
	"fmt"
	"io/fs"
	"math/big"
	"path"
	"strings"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
	"k8s.io/klog/v2"
)

var concreteAuthBehaviors = []AuthBehavior{
	AuthFirst,
	AuthSecond,
	AuthThird,
	AuthCanary,
	AuthPubKey,
}

var commonSSHUsernames = map[string]bool{
	"root": true, "admin": true, "administrator": true, "user": true,
	"ubuntu": true, "debian": true, "centos": true, "ec2-user": true,
	"opc": true, "oracle": true, "postgres": true, "mysql": true,
	"git": true, "pi": true, "ops": true, "deploy": true, "devops": true,
	"www-data": true, "nginx": true, "test": true, "guest": true,
	"support": true, "freebsd": true, "openbsd": true, "vagrant": true,
	"ansible": true, "jenkins": true, "hadoop": true, "redis": true,
	"docker": true, "ftp": true, "sysadmin": true, "operator": true,
	"web": true, "dev": true, "service": true, "backup": true,
	"monitor": true, "node": true, "app": true,
}

// ResolveAuthBehavior validates an auth mode string and resolves "auto" to a
// randomly selected concrete AuthBehavior.
func ResolveAuthBehavior(raw string) (AuthBehavior, error) {
	switch AuthBehavior(strings.ToLower(strings.TrimSpace(raw))) {
	case "", AuthAuto:
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(concreteAuthBehaviors))))
		if err != nil {
			return "", fmt.Errorf("select random auth behavior: %w", err)
		}
		return concreteAuthBehaviors[n.Int64()], nil
	case AuthFirst:
		return AuthFirst, nil
	case AuthSecond:
		return AuthSecond, nil
	case AuthThird:
		return AuthThird, nil
	case AuthCanary:
		return AuthCanary, nil
	case AuthPubKey:
		return AuthPubKey, nil
	default:
		return "", fmt.Errorf("unknown auth behavior %q (valid: auto, first, second, third, canary, pubkey)", raw)
	}
}

func credKind(method string) string {
	if method == "publickey" {
		return "publickey"
	}
	return "password"
}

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
	accepted, reason := h.shouldAcceptSecret(ctx, remoteIP, ctx.User(), password)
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

// CheckPassword applies the SSH password policy to a login on another
// service, such as "pgsql/password", and records the attempt under that
// method. Each service keeps its own attempt count and pinned credential,
// as a real host's services have their own accounts. known reports whether
// the service has an account named user; unknown users are always refused.
func (h *Holodeck) CheckPassword(ctx context.Context, method, remoteAddr, clientVersion, user, password string, known bool) bool {
	return h.checkServicePassword(ctx, method, remoteAddr, clientVersion, user, password, known, false)
}

// CheckPasswordFirst accepts the first password attempt (including empty
// passwords) for known accounts on services like PostgreSQL where single-shot
// scanners disconnect if the initial login is rejected, while still enforcing
// per-IP credential pinning and recording every attempt.
func (h *Holodeck) CheckPasswordFirst(ctx context.Context, method, remoteAddr, clientVersion, user, password string, known bool) bool {
	return h.checkServicePassword(ctx, method, remoteAddr, clientVersion, user, password, known, true)
}

// SetServicePassword records a password set or changed in-session for a
// non-SSH service (such as PostgreSQL CREATE ROLE / ALTER USER) so subsequent
// connections from remoteAddr authenticate against the new credential.
func (h *Holodeck) SetServicePassword(ctx context.Context, method, remoteAddr, user, password string) {
	remoteIP := hostIP(remoteAddr)
	if remoteIP == "" || method == "" {
		return
	}
	h.updateUserPassword(ctx, remoteIP+"|"+method, user, password)
}

func (h *Holodeck) checkServicePassword(ctx context.Context, method, remoteAddr, clientVersion, user, password string, known, acceptFirst bool) bool {
	remoteIP := hostIP(remoteAddr)
	accepted, reason := false, "no such account"
	if h.requirePubKey {
		reason = "public key auth required"
	} else if harvest, ok := leak.Parse(password); ok {
		accepted, reason = true, harvest.String()
	} else if known {
		key := remoteIP + "|" + method
		if pw, ok := h.lookupIPPassword(ctx, key, user); ok {
			if password == pw {
				accepted, reason = true, "matches password set in session"
			} else {
				accepted, reason = false, "does not match password set in session"
			}
		} else if acceptFirst {
			if locked := h.lookupLockedCred(ctx, key); locked.user != "" {
				accepted, reason = matchLockedCred(key, locked, user, "password", password)
			} else {
				accepted, reason = h.checkOrClaimCred(ctx, key, user, "password", password)
			}
		} else {
			accepted, reason = h.shouldAcceptSecret(ctx, key, user, password)
		}
	}
	h.sleepAuthDelay(ctx, accepted)
	klog.Infof("%s auth user=%q from=%q client=%q accepted=%t password=%q reason=%q",
		method, user, remoteAddr, clientVersion, accepted, password, reason)
	if h.store != nil {
		att := &store.AuthAttempt{
			TS: time.Now().UTC(), RemoteIP: remoteIP, User: user, Method: method,
			Secret: password, ClientVersion: clientVersion, Accepted: accepted,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record %s auth: %v", method, err)
		}
	}
	return accepted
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
	accepted, reason := h.shouldAcceptSecret(ctx, remoteIP, ctx.User(), secret)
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
	reason := ""
	switch {
	case h.auth != nil:
		if user := h.auth.ValidKey(txt); user != nil {
			accepted = true
			authUser = user.Username
		} else {
			accepted = false
		}
	case h.hasPlantedKey(ctx, ctx.User(), txt):
		accepted = true
		reason = "planted authorized_keys"
	case accepted:
		accepted, reason = h.checkOrClaimCred(ctx, remoteIP, ctx.User(), "publickey", txt)
	default:
	}

	klog.Infof("Public key auth [%s] user=%q from=%q local=%q client=%q key_type=%q fp=%q public_key=%q accepted=%t auth_user=%q reason=%q",
		sid, ctx.User(), ctx.RemoteAddr(), ctx.LocalAddr(), clientVer, key.Type(), fp, txt, accepted, authUser, reason)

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

func (h *Holodeck) isRealisticUsername(user string) bool {
	if user == "" {
		return false
	}
	if commonSSHUsernames[strings.ToLower(user)] {
		return true
	}
	if curEnv := h.currentEnv(); curEnv != nil {
		if usr, ok := curEnv.LookupPersonaUser(user); ok && env.IsInteractiveUser(usr) {
			return true
		}
	}
	return false
}

func (h *Holodeck) lookupLockedCred(ctx context.Context, remoteIP string) lockedCred {
	h.mu.Lock()
	locked, known := h.ipLockedCreds[remoteIP]
	h.mu.Unlock()
	if known {
		return locked
	}
	if h.store != nil {
		cred, err := h.store.FirstAcceptedCred(ctx, remoteIP)
		if err != nil {
			klog.Errorf("lookup first accepted cred for %s: %v", remoteIP, err)
			return lockedCred{}
		}
		if cred.User != "" {
			locked = lockedCred{
				since:  cred.TS,
				user:   cred.User,
				kind:   credKind(cred.Method),
				secret: cred.Secret,
			}
		}
	}
	h.mu.Lock()
	if existing, ok := h.ipLockedCreds[remoteIP]; ok && existing.user != "" {
		h.mu.Unlock()
		return existing
	}
	if len(h.ipLockedCreds) >= maxAuthRecords {
		clear(h.ipLockedCreds)
	}
	h.ipLockedCreds[remoteIP] = locked
	h.mu.Unlock()
	return locked
}

func (h *Holodeck) checkOrClaimCred(ctx context.Context, remoteIP, user, kind, secret string) (accepted bool, reason string) {
	if locked := h.lookupLockedCred(ctx, remoteIP); locked.user != "" {
		return matchLockedCred(remoteIP, locked, user, kind, secret)
	}
	if user == "" {
		return true, ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if existing := h.ipLockedCreds[remoteIP]; existing.user != "" {
		return matchLockedCred(remoteIP, existing, user, kind, secret)
	}
	if len(h.ipLockedCreds) >= maxAuthRecords {
		clear(h.ipLockedCreds)
	}
	h.ipLockedCreds[remoteIP] = lockedCred{since: time.Now().UTC(), user: user, kind: kind, secret: secret}
	return true, ""
}

func formatPinnedCred(remoteIP string, locked lockedCred) string {
	pin := fmt.Sprintf("%s:%q", locked.user, previewText(locked.secret, 40))
	if locked.kind == "publickey" {
		keyDesc := previewText(locked.secret, 32)
		if pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(locked.secret)); err == nil {
			keyDesc = gossh.FingerprintSHA256(pub)
		}
		pin = fmt.Sprintf("%s:%s", locked.user, keyDesc)
	}
	if !locked.since.IsZero() {
		return fmt.Sprintf("ip %s pinned to %s (%s, since %s)",
			remoteIP, pin, locked.kind, locked.since.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("ip %s pinned to %s (%s)", remoteIP, pin, locked.kind)
}

func matchLockedCred(remoteIP string, locked lockedCred, user, kind, secret string) (accepted bool, reason string) {
	if locked.user != user {
		return false, formatPinnedCred(remoteIP, locked) + ": wrong user"
	}
	if locked.kind != kind {
		return false, fmt.Sprintf("%s: wrong auth method (attempted %s)", formatPinnedCred(remoteIP, locked), kind)
	}
	if locked.secret != secret {
		return false, fmt.Sprintf("%s: wrong %s", formatPinnedCred(remoteIP, locked), kind)
	}
	return true, ""
}

func (h *Holodeck) bumpIPAttempts(remoteIP string) int {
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
	return st.attempts
}

type plantedKeyEntry struct {
	keys       map[string]struct{}
	user       string
	adminGroup bool
}

func isAuthorizedKeysPath(p string) bool {
	base := strings.ToLower(path.Base(p))
	return base == "authorized_keys" || base == "authorized_keys2" || base == "administrators_authorized_keys"
}

func authorizedKeysUser(p string) string {
	cleaned := path.Clean(p)
	lower := strings.ToLower(cleaned)
	switch {
	case strings.HasPrefix(cleaned, "/root/"), cleaned == "/etc/dropbear/authorized_keys":
		return "root"
	case lower == "/c/programdata/ssh/administrators_authorized_keys",
		lower == "/c/winnt/system32/.ssh/authorized_keys",
		lower == "/c/winnt35/system32/.ssh/authorized_keys":
		return "Administrator"
	case strings.HasPrefix(cleaned, "/boot/home/"):
		return "user"
	default:
	}
	for _, prefix := range []string{"/home/", "/export/home/", "/usr/home/"} {
		if after, ok := strings.CutPrefix(cleaned, prefix); ok {
			if user, _, hasSlash := strings.Cut(after, "/"); hasSlash && user != "" {
				return user
			}
		}
	}
	for _, prefix := range []string{"/c/users/", "/c/documents and settings/", "/c/winnt/profiles/"} {
		if strings.HasPrefix(lower, prefix) {
			after := cleaned[len(prefix):]
			if user, _, hasSlash := strings.Cut(after, "/"); hasSlash && user != "" {
				if strings.EqualFold(user, "default") {
					return "Administrator"
				}
				return user
			}
		}
	}
	return ""
}

func parseAuthorizedKeys(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	const maxKeysPerFile = 128
	seen := make(map[string]struct{})
	var keys []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		canonical := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(pub)))
		if canonical == "" {
			continue
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		keys = append(keys, canonical)
		if len(keys) >= maxKeysPerFile {
			break
		}
	}
	return keys
}

func (h *Holodeck) syncPlantedKeys(ctx context.Context, remoteIP, keyPath string, n *vfs.Node, removed bool) {
	if remoteIP == "" || keyPath == "" {
		return
	}
	user := authorizedKeysUser(keyPath)
	mapKey := remoteIP + "|" + keyPath

	var keys []string
	if !removed && n != nil && !n.Mode.IsDir() && n.Mode&fs.ModeSymlink == 0 {
		keys = parseAuthorizedKeys(n.Data)
	}

	h.mu.Lock()
	if len(keys) == 0 {
		delete(h.plantedKeys, mapKey)
	} else {
		if len(h.plantedKeys) >= maxAuthRecords {
			clear(h.plantedKeys)
		}
		set := make(map[string]struct{}, len(keys))
		for _, k := range keys {
			set[k] = struct{}{}
		}
		h.plantedKeys[mapKey] = plantedKeyEntry{
			user:       user,
			keys:       set,
			adminGroup: strings.EqualFold(path.Base(keyPath), "administrators_authorized_keys"),
		}
	}
	h.mu.Unlock()

	if len(keys) > 0 {
		klog.Infof("Authorized SSH keys updated from=%s path=%q user=%q keys=%d", remoteIP, keyPath, user, len(keys))
	}
	if h.store != nil {
		if err := h.store.ReplacePlantedKeys(ctx, remoteIP, keyPath, user, keys); err != nil {
			klog.Errorf("persist planted keys for %s (%s): %v", keyPath, remoteIP, err)
		}
	}
}

func (h *Holodeck) isWindowsAdmin(user string) bool {
	if strings.EqualFold(user, "Administrator") {
		return true
	}
	if h.env != nil {
		if u, ok := h.env.LookupPersonaUser(user); ok && strings.EqualFold(u.Group, "Administrators") {
			return true
		}
	}
	return false
}

func (h *Holodeck) hasPlantedKey(ctx context.Context, user, pubkey string) bool {
	if pubkey == "" {
		return false
	}
	isAdmin := h.isWindowsAdmin(user)
	h.mu.Lock()
	for _, entry := range h.plantedKeys {
		matches := entry.user == "" || strings.EqualFold(entry.user, user) || (entry.adminGroup && isAdmin)
		if !matches {
			continue
		}
		if _, ok := entry.keys[pubkey]; ok {
			h.mu.Unlock()
			return true
		}
	}
	h.mu.Unlock()

	if h.store == nil {
		return false
	}
	found, err := h.store.HasPlantedKey(ctx, user, pubkey)
	if err != nil {
		klog.Errorf("lookup planted key for %s: %v", user, err)
		return false
	}
	if !found && isAdmin && !strings.EqualFold(user, "Administrator") {
		found, err = h.store.HasPlantedKey(ctx, "Administrator", pubkey)
		if err != nil {
			klog.Errorf("lookup admin planted key for %s: %v", user, err)
			return false
		}
	}
	return found
}

// sessionPassword returns user's current password as seen from remoteIP:
// one set in a session there, else the password they logged in with. It is
// "" after a key login or for an account nobody has logged in to.
// sessionPassword returns the password user, a persona account name, has
// from remoteIP: one changed in a session, or else the one it logged in with.
func (h *Holodeck) sessionPassword(remoteIP, user string) string {
	h.mu.Lock()
	pw := h.ipPasswords[remoteIP][user]
	c := h.ipLockedCreds[remoteIP]
	h.mu.Unlock()
	if pw != "" {
		return pw
	}
	if c.kind == "password" && c.user != "" && (c.user == user || h.accountName(c.user) == user) {
		return c.secret
	}
	return ""
}

// accountName maps a login name to the persona account it reaches, which is
// the name a session's shell runs as and reports password changes under:
// OpenVMS, z/OS and IBM i fold logins to upper case, and Multics takes
// Person.Project.
func (h *Holodeck) accountName(login string) string {
	if cur := h.currentEnv(); cur != nil {
		if usr, _ := cur.LookupPersonaUser(login); usr.Name != "" {
			return usr.Name
		}
	}
	return login
}

func (h *Holodeck) updateUserPassword(ctx context.Context, remoteIP, user, password string) {
	if remoteIP == "" || user == "" || password == "" {
		return
	}
	const maxUsersPerIP = 64
	h.mu.Lock()
	lockedUser := h.ipLockedCreds[remoteIP].user
	h.mu.Unlock()
	sameAccount := lockedUser == user || lockedUser != "" && h.accountName(lockedUser) == user
	h.mu.Lock()
	if len(h.ipPasswords) >= maxAuthRecords {
		clear(h.ipPasswords)
	}
	byUser := h.ipPasswords[remoteIP]
	if byUser == nil {
		byUser = make(map[string]string)
		h.ipPasswords[remoteIP] = byUser
	}
	if _, exists := byUser[user]; !exists && len(byUser) >= maxUsersPerIP {
		clear(byUser)
	}
	byUser[user] = password
	if existing, ok := h.ipLockedCreds[remoteIP]; ok && sameAccount && existing.user == lockedUser {
		h.ipLockedCreds[remoteIP] = lockedCred{user: existing.user, kind: "password", secret: password}
	}
	h.mu.Unlock()

	klog.Infof("Password changed in session for user=%q from=%s", user, remoteIP)
	if h.store != nil {
		if err := h.store.SetIPPassword(ctx, remoteIP, user, password); err != nil {
			klog.Errorf("persist password change for %s@%s: %v", user, remoteIP, err)
		}
	}
}

func (h *Holodeck) lookupIPPassword(ctx context.Context, remoteIP, user string) (string, bool) {
	if remoteIP == "" || user == "" {
		return "", false
	}
	h.mu.Lock()
	if byUser := h.ipPasswords[remoteIP]; byUser != nil {
		if pw, ok := byUser[user]; ok {
			h.mu.Unlock()
			return pw, true
		}
	}
	h.mu.Unlock()

	if h.store == nil {
		return "", false
	}
	pw, found, err := h.store.LookupIPPassword(ctx, remoteIP, user)
	if err != nil {
		klog.Errorf("lookup changed password for %s@%s: %v", user, remoteIP, err)
		return "", false
	}
	if !found {
		return "", false
	}
	h.mu.Lock()
	if len(h.ipPasswords) >= maxAuthRecords {
		clear(h.ipPasswords)
	}
	byUser := h.ipPasswords[remoteIP]
	if byUser == nil {
		byUser = make(map[string]string)
		h.ipPasswords[remoteIP] = byUser
	}
	byUser[user] = pw
	h.mu.Unlock()
	return pw, true
}

func (h *Holodeck) shouldAcceptSecret(ctx context.Context, remoteIP, user, secret string) (accepted bool, reason string) {
	if secret == "" {
		return false, "empty password"
	}
	if h, ok := leak.Parse(secret); ok {
		return true, h.String()
	}

	updated, changed := h.lookupIPPassword(ctx, remoteIP, h.accountName(user))
	if refusal := h.loginRefusal(ctx, remoteIP, user, changed); refusal != "" {
		return false, refusal
	}

	// If this IP changed the password for user inside a session (e.g. via
	// chpasswd, passwd, or net user), enforce that updated password.
	if changed {
		if secret == updated {
			return true, ""
		}
		return false, fmt.Sprintf("ip %s changed %q password in-session to %q: wrong password", remoteIP, user, previewText(updated, 40))
	}

	// Once an IP has logged in successfully, enforce that exact (user, secret).
	if locked := h.lookupLockedCred(ctx, remoteIP); locked.user != "" {
		return matchLockedCred(remoteIP, locked, user, "password", secret)
	}

	switch h.authBehavior {
	case AuthSecond:
		threshold := max(h.authRejectFirst, 1)
		if attempts := h.bumpIPAttempts(remoteIP); attempts <= threshold {
			return false, fmt.Sprintf("rejecting initial attempt %d/%d", attempts, threshold)
		}
	case AuthThird:
		threshold := max(h.authRejectFirst, 2)
		if attempts := h.bumpIPAttempts(remoteIP); attempts <= threshold {
			return false, fmt.Sprintf("rejecting initial attempt %d/%d", attempts, threshold)
		}
	case AuthCanary:
		attempts := h.bumpIPAttempts(remoteIP)
		if attempts == 1 && !h.isRealisticUsername(user) {
			return false, fmt.Sprintf("rejecting unknown username %q on initial attempt", user)
		}
	default:
		// AuthFirst / AuthPubKey password fallback accept the first non-empty attempt.
		if h.authRejectFirst > 0 {
			if attempts := h.bumpIPAttempts(remoteIP); attempts <= h.authRejectFirst {
				return false, fmt.Sprintf("rejecting initial attempt %d/%d", attempts, h.authRejectFirst)
			}
		}
	}

	return h.checkOrClaimCred(ctx, remoteIP, user, "password", secret)
}

// loginRefusal reports why the persona, as remoteIP's overlay shows it,
// refuses every password for user, or "" if it does not: a disabled account,
// one whose shell is not a login shell, such as daemon's nologin, or one
// whose password the system's own database locks, unless the client set a
// password for it in a session. Unknown users are left to the auth policy.
// The superuser's password is not held locked: several personas lock root as
// their real images do, and refusing it would close the most tried login.
func (h *Holodeck) loginRefusal(ctx context.Context, remoteIP, user string, changed bool) string {
	curEnv := h.currentEnv()
	if curEnv == nil {
		return ""
	}
	usr, known := curEnv.LookupPersonaUser(user)
	switch {
	case !known:
		return ""
	case usr.Locked:
		return fmt.Sprintf("account %q is disabled", usr.Name)
	case !env.LoginShell(usr.Shell):
		return fmt.Sprintf("account %q has no login shell (%s)", usr.Name, usr.Shell)
	case changed || usr.UID == 0:
		return ""
	}
	fsys := h.OverlayFS(ctx, remoteIP, "root")
	if fsys == nil {
		return ""
	}
	if field, locked := env.PasswordLocked(fsys, usr.Name); locked {
		return fmt.Sprintf("account %q password %q is locked", usr.Name, previewText(field, 12))
	}
	return ""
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
