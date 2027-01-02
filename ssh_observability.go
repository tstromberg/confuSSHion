package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	gossh "golang.org/x/crypto/ssh"
	"k8s.io/klog/v2"
)

const (
	// maxChannelPreviewBytes caps raw input preview logged when a session
	// channel receives data without executing a shell or exec request.
	maxChannelPreviewBytes = 160

	// loginGraceTime matches OpenSSH's default LoginGraceTime (2m), preventing
	// stalled pre-auth scanners from holding connections open indefinitely.
	loginGraceTime = 2 * time.Minute

	// sshIdleTimeout ends connections without traffic, unless a program
	// sleeps.
	sshIdleTimeout = 10 * time.Minute
)

type (
	connStatsContextKey struct{}
	requestRecorderKey  struct{}
)

var connStatsKey = connStatsContextKey{}

// connStats tracks connection-wide SSH lifecycle and byte counters.
type connStats struct {
	startedAt          time.Time
	conn               net.Conn
	sid                string
	user               string
	clientVersion      string
	bytesIn            atomic.Int64
	bytesOut           atomic.Int64
	channels           atomic.Int32
	sessions           atomic.Int32
	mu                 sync.Mutex
	closed             atomic.Bool
	algorithmsRecorded atomic.Bool
	graceCleared       atomic.Bool
	ioErr              atomic.Pointer[error] // the first failed read or write
}

// fail notes why the connection ended. Later errors are only its consequences.
func (s *connStats) fail(err error) {
	s.ioErr.CompareAndSwap(nil, &err)
}

// endReason says which side ended the connection, and how.
func (s *connStats) endReason() string {
	errp := s.ioErr.Load()
	switch {
	case errp == nil || errors.Is(*errp, net.ErrClosed):
		return "closed by server"
	case errors.Is(*errp, io.EOF):
		return "closed by client"
	case errors.Is(*errp, os.ErrDeadlineExceeded):
		return "timed out by server" // the login grace, idle or session limit
	default:
		return (*errp).Error() // such as a reset, or the kernel's own timeout
	}
}

func (s *connStats) clearLoginGrace() {
	if s == nil || s.conn == nil {
		return
	}
	if s.graceCleared.CompareAndSwap(false, true) {
		_ = s.conn.SetDeadline(time.Time{}) //nolint:errcheck // best-effort clear pre-auth deadline
	}
}

func (s *connStats) setMeta(sid, user, clientVersion string) {
	s.mu.Lock()
	if sid != "" {
		s.sid = sid
	}
	if user != "" {
		s.user = user
	}
	if clientVersion != "" {
		s.clientVersion = clientVersion
	}
	s.mu.Unlock()
}

func (s *connStats) snapshot(ctx ssh.Context) (sid, user, clientVersion string) {
	s.mu.Lock()
	sid = s.sid
	user = s.user
	clientVersion = s.clientVersion
	s.mu.Unlock()

	if ctx != nil {
		if sid == "" {
			sid = ctxString(ctx, ssh.ContextKeySessionID)
		}
		if user == "" {
			user = ctxString(ctx, ssh.ContextKeyUser)
		}
		if clientVersion == "" {
			clientVersion = ctxString(ctx, ssh.ContextKeyClientVersion)
		}
	}
	return sid, user, clientVersion
}

// loggingConn wraps a net.Conn to count encrypted transport bytes and log a
// single disconnect summary when the connection closes.
type loggingConn struct {
	net.Conn

	ctx     ssh.Context
	stats   *connStats
	onClose func()
	busy    atomic.Int64 // until when a program sleeps, in Unix nanoseconds
}

func (c *loggingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.stats.bytesIn.Add(int64(n))
	}
	if err != nil {
		c.stats.fail(err)
	}
	return n, err
}

func (c *loggingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.stats.bytesOut.Add(int64(n))
	}
	if err != nil {
		c.stats.fail(err)
	}
	return n, err
}

// hold keeps the connection from timing out while a program sleeps for d.
func (c *loggingConn) hold(d time.Duration) {
	c.busy.Store(time.Now().Add(min(d, clock.MaxSession)).UnixNano())
	_ = c.SetDeadline(time.Now().Add(sshIdleTimeout)) //nolint:errcheck // best-effort idle timeout
}

// SetDeadline puts an idle timeout off for as long as a program sleeps, up to
// the end of the longest session.
func (c *loggingConn) SetDeadline(t time.Time) error {
	if busy := time.Unix(0, c.busy.Load()).Add(sshIdleTimeout); !t.IsZero() && busy.After(t) {
		t = busy
		if last := c.stats.startedAt.Add(clock.MaxSession); t.After(last) {
			t = last
		}
	}
	return c.Conn.SetDeadline(t) //nolint:wrapcheck // as the net.Conn it stands for
}

func (c *loggingConn) Close() error {
	err := c.Conn.Close()
	if c.stats.closed.CompareAndSwap(false, true) {
		if c.onClose != nil {
			c.onClose()
		}
		sid, user, clientVer := c.stats.snapshot(c.ctx)
		dur := time.Since(c.stats.startedAt).Round(time.Millisecond)
		klog.Infof("conn[%s] disconnected from=%q local=%q user=%q client=%q reason=%q duration=%s rx=%dB tx=%dB channels=%d sessions=%d",
			shortSID(sid), c.RemoteAddr(), c.LocalAddr(), user, clientVer, c.stats.endReason(), dur,
			c.stats.bytesIn.Load(), c.stats.bytesOut.Load(),
			c.stats.channels.Load(), c.stats.sessions.Load())
	}
	return err
}

func connStatsFromCtx(ctx ssh.Context) *connStats {
	if ctx == nil {
		return nil
	}
	if stats, ok := ctx.Value(connStatsKey).(*connStats); ok {
		return stats
	}
	return nil
}

func ctxString(ctx ssh.Context, key any) string {
	if ctx == nil {
		return ""
	}
	if val, ok := ctx.Value(key).(string); ok {
		return val
	}
	return ""
}

func shortSID(sid string) string {
	if sid == "" {
		return "preauth"
	}
	if len(sid) > 12 {
		return sid[:12]
	}
	return sid
}

type sshCryptoProfile int

const (
	// sshProfileModern uses Go's modern defaults (OpenSSH >= 9.9: mlkem768, ed25519, chacha20).
	sshProfileModern sshCryptoProfile = iota
	// sshProfilePrePQ matches OpenSSH 6.5–9.8 and modern Dropbear (curve25519/ed25519/chacha20, no mlkem768).
	sshProfilePrePQ
	// sshProfileDropbearLegacy matches pre-2020 Dropbear (e.g. 2015.67 on HiSilicon DVR,
	// 2016.74 on Netlink GPON): curve25519/ECDH + DH group14/1 SHA-1 (no DHGEX),
	// CTR/CBC ciphers, non-ETM HMACs, and ECDSA/ssh-rsa/ssh-dss host keys (no Ed25519
	// or rsa-sha2-*).
	sshProfileDropbearLegacy
	// sshProfileLegacyDH matches Sun_SSH_2.2 and pre-5.7 OpenSSH (e.g. Red Star OpenSSH 5.3,
	// UnixWare 5.2p1, ULTRIX 3.8.1p1): DH-only KEX, CTR/CBC ciphers, non-ETM HMACs, RSA+DSA host keys only.
	sshProfileLegacyDH
	// sshProfileWindowsCompat advertises both modern (ML-KEM, Curve25519, ECDH, AEAD, ETM)
	// and legacy (DH-SHA1, CBC, HMAC-SHA1) algorithms so every Windows flavor completes
	// handshakes with both modern clients and older SSH scanners/bots.
	sshProfileWindowsCompat
)

// parseOpenSSHVersion parses major.minor from an SSH-2.0-OpenSSH_* banner.
func parseOpenSSHVersion(banner string) (major, minor int, ok bool) {
	s := strings.TrimPrefix(banner, "SSH-2.0-")
	var rest string
	switch {
	case strings.HasPrefix(s, "OpenSSH_for_Windows_"):
		rest = strings.TrimPrefix(s, "OpenSSH_for_Windows_")
	case strings.HasPrefix(s, "OpenSSH_"):
		rest = strings.TrimPrefix(s, "OpenSSH_")
	default:
		return 0, 0, false
	}
	majStr, rem, found := strings.Cut(rest, ".")
	if !found || majStr == "" {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(majStr)
	if err != nil {
		return 0, 0, false
	}
	end := 0
	for end < len(rem) && rem[end] >= '0' && rem[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, 0, false
	}
	minVer, err := strconv.Atoi(rem[:end])
	if err != nil {
		return 0, 0, false
	}
	return maj, minVer, true
}

// sshProfileFor chooses an authentic SSH algorithm/host-key tier for info.
func sshProfileFor(info env.Info) sshCryptoProfile {
	if strings.HasPrefix(info.Name, "windows") {
		return sshProfileWindowsCompat
	}
	if info.UseLegacySunSSH {
		return sshProfileLegacyDH
	}
	if maj, minVer, ok := parseOpenSSHVersion(info.SSHBanner); ok {
		switch {
		case maj < 5 || (maj == 5 && minVer < 7):
			return sshProfileLegacyDH
		case maj < 9 || (maj == 9 && minVer < 9):
			return sshProfilePrePQ
		default:
			return sshProfileModern
		}
	}
	if _, rest, ok := strings.Cut(info.SSHBanner, "dropbear_"); ok {
		yrStr, _, _ := strings.Cut(rest, ".")
		if yr, err := strconv.Atoi(yrStr); err == nil && yr < 2020 {
			return sshProfileDropbearLegacy
		}
		return sshProfilePrePQ
	}
	if strings.Contains(info.SSHBanner, "9front") {
		return sshProfilePrePQ
	}
	return sshProfileModern
}

// useLegacyHostKeys reports whether a persona's SSH server predates ECDSA/Ed25519
// host keys and should only expose RSA and DSA host keys.
func useLegacyHostKeys(info env.Info) bool {
	return sshProfileFor(info) == sshProfileLegacyDH
}

// solarisSSHConfig returns a gossh.ServerConfig tuned to resemble Solaris 11.2
// Sun_SSH_2.2 (DH-only KEX, CTR/CBC ciphers, non-ETM HMACs) while remaining
// compatible with modern OpenSSH, Go SSH clients, and legacy scanners.
func solarisSSHConfig(ctx ssh.Context, isSolaris bool) *gossh.ServerConfig {
	return personaSSHConfig(ctx, env.Info{UseLegacySunSSH: isSolaris})
}

// personaSSHConfig returns a gossh.ServerConfig whose KEX, ciphers, and MACs
// match the persona's advertised SSH implementation and era.
func personaSSHConfig(ctx ssh.Context, info env.Info) *gossh.ServerConfig {
	cfg := &gossh.ServerConfig{
		MaxAuthTries: 6,
		AuthLogCallback: func(conn gossh.ConnMetadata, method string, err error) {
			sid := hex.EncodeToString(conn.SessionID())
			clientVer := string(conn.ClientVersion())
			if stats := connStatsFromCtx(ctx); stats != nil {
				stats.setMeta(sid, conn.User(), clientVer)
				if err == nil {
					stats.clearLoginGrace()
				}
				if meta, ok := conn.(gossh.AlgorithmsConnMetadata); ok && stats.algorithmsRecorded.CompareAndSwap(false, true) {
					if data, jsonErr := json.Marshal(meta.Algorithms()); jsonErr == nil {
						klog.V(2).Infof("conn[%s] negotiated user=%q from=%q local=%q client=%q algorithms=%s",
							sid, conn.User(), conn.RemoteAddr(), conn.LocalAddr(), clientVer, data)
						if record, ok := ctx.Value(requestRecorderKey{}).(func(context.Context, string, string, string, []byte, bool)); ok {
							record(ctx, sid, "negotiated-algorithms", string(data), nil, false)
						}
					}
				}
			}
			// Password, keyboard-interactive, and publickey are logged in detail
			// by Holodeck handlers; log other methods (e.g. "none", "gssapi-with-mic").
			switch method {
			case "password", "keyboard-interactive", "publickey":
			default:
				klog.V(2).Infof("auth[%s] probe method=%q user=%q from=%q local=%q client=%q err=%q",
					sid, method, conn.User(), conn.RemoteAddr(), conn.LocalAddr(), clientVer, err)
			}
		},
	}
	switch sshProfileFor(info) {
	case sshProfileDropbearLegacy:
		cfg.KeyExchanges = []string{
			"curve25519-sha256@libssh.org",
			gossh.KeyExchangeECDHP256,
			gossh.KeyExchangeECDHP384,
			gossh.KeyExchangeECDHP521,
			gossh.InsecureKeyExchangeDH14SHA1,
			gossh.InsecureKeyExchangeDH1SHA1,
		}
		cfg.Ciphers = []string{
			gossh.CipherAES128CTR,
			gossh.CipherAES256CTR,
			gossh.InsecureCipherAES128CBC,
			gossh.InsecureCipherTripleDESCBC,
		}
		cfg.MACs = []string{
			gossh.HMACSHA256,
			gossh.HMACSHA512,
			gossh.HMACSHA1,
			gossh.InsecureHMACSHA196,
		}
	case sshProfileLegacyDH:
		cfg.KeyExchanges = []string{
			gossh.KeyExchangeDHGEXSHA256,
			gossh.KeyExchangeDH14SHA256,
			gossh.InsecureKeyExchangeDHGEXSHA1,
			gossh.InsecureKeyExchangeDH14SHA1,
			gossh.InsecureKeyExchangeDH1SHA1,
		}
		cfg.Ciphers = []string{
			gossh.CipherAES128CTR,
			gossh.CipherAES192CTR,
			gossh.CipherAES256CTR,
			gossh.InsecureCipherAES128CBC,
			gossh.InsecureCipherTripleDESCBC,
		}
		cfg.MACs = []string{
			gossh.HMACSHA256,
			gossh.HMACSHA512,
			gossh.HMACSHA1,
			gossh.InsecureHMACSHA196,
		}
	case sshProfilePrePQ:
		cfg.KeyExchanges = []string{
			gossh.KeyExchangeCurve25519,
			gossh.KeyExchangeECDHP256,
			gossh.KeyExchangeECDHP384,
			gossh.KeyExchangeECDHP521,
			gossh.KeyExchangeDHGEXSHA256,
			gossh.KeyExchangeDH14SHA256,
		}
	case sshProfileWindowsCompat:
		cfg.KeyExchanges = []string{
			gossh.KeyExchangeMLKEM768X25519,
			gossh.KeyExchangeCurve25519,
			"curve25519-sha256@libssh.org",
			gossh.KeyExchangeECDHP256,
			gossh.KeyExchangeECDHP384,
			gossh.KeyExchangeECDHP521,
			gossh.KeyExchangeDH16SHA512,
			gossh.KeyExchangeDH14SHA256,
			gossh.KeyExchangeDHGEXSHA256,
			gossh.InsecureKeyExchangeDHGEXSHA1,
			gossh.InsecureKeyExchangeDH14SHA1,
			gossh.InsecureKeyExchangeDH1SHA1,
		}
		cfg.Ciphers = []string{
			gossh.CipherAES128GCM,
			gossh.CipherAES256GCM,
			gossh.CipherChaCha20Poly1305,
			gossh.CipherAES128CTR,
			gossh.CipherAES192CTR,
			gossh.CipherAES256CTR,
			gossh.InsecureCipherAES128CBC,
			gossh.InsecureCipherTripleDESCBC,
		}
		cfg.MACs = []string{
			gossh.HMACSHA256ETM,
			gossh.HMACSHA512ETM,
			gossh.HMACSHA256,
			gossh.HMACSHA512,
			gossh.HMACSHA1,
			gossh.InsecureHMACSHA196,
		}
	case sshProfileModern:
	default:
	}
	return cfg
}

// filterHostKeysForProfile returns the subset/wrapping of signers authentic for
// profile. Pre-2020 Dropbear (2015.67, 2016.74) supported ECDSA, ssh-rsa, and
// ssh-dss, but neither ssh-ed25519 nor rsa-sha2-256/512 (added in 2020.79).
func filterHostKeysForProfile(signers []gossh.Signer, profile sshCryptoProfile) []gossh.Signer {
	if profile != sshProfileDropbearLegacy {
		return signers
	}
	out := make([]gossh.Signer, 0, len(signers))
	for _, s := range signers {
		switch s.PublicKey().Type() {
		case gossh.KeyAlgoED25519:
			continue
		case gossh.KeyAlgoRSA:
			if algSigner, ok := s.(gossh.AlgorithmSigner); ok {
				if restricted, err := gossh.NewSignerWithAlgorithms(algSigner, []string{gossh.KeyAlgoRSA}); err == nil {
					out = append(out, restricted)
					continue
				}
			}
			out = append(out, s)
		default:
			out = append(out, s)
		}
	}
	return out
}

// dynamicRSASigner implements gossh.MultiAlgorithmSigner backed by sshState so
// gliderlabs/ssh's post-callback srv.HostSigners pass always installs the
// active persona's RSA key with the right algorithm list (ssh-rsa only for
// pre-2020 Dropbear; rsa-sha2-* + ssh-rsa otherwise).
type dynamicRSASigner struct {
	state *sshPersonaState
}

var _ gossh.MultiAlgorithmSigner = (*dynamicRSASigner)(nil)

func (d *dynamicRSASigner) current() (gossh.Signer, sshCryptoProfile) {
	cur, signers := d.state.snapshot()
	var profile sshCryptoProfile
	if cur != nil {
		profile = sshProfileFor(cur.Info())
	}
	return rsaSignerFrom(signers), profile
}

func (d *dynamicRSASigner) PublicKey() gossh.PublicKey {
	s, _ := d.current()
	if s == nil {
		return nil
	}
	return s.PublicKey()
}

func (d *dynamicRSASigner) Algorithms() []string {
	_, profile := d.current()
	if profile == sshProfileDropbearLegacy {
		return []string{gossh.KeyAlgoRSA}
	}
	return []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSA}
}

func (d *dynamicRSASigner) Sign(rng io.Reader, data []byte) (*gossh.Signature, error) {
	s, _ := d.current()
	if s == nil {
		return nil, errors.New("no active RSA host key")
	}
	return s.Sign(rng, data)
}

func (d *dynamicRSASigner) SignWithAlgorithm(rng io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	s, profile := d.current()
	if s == nil {
		return nil, errors.New("no active RSA host key")
	}
	if profile == sshProfileDropbearLegacy && algorithm != "" && algorithm != gossh.KeyAlgoRSA {
		return nil, fmt.Errorf("algorithm %q disabled for Dropbear legacy profile", algorithm)
	}
	if algSigner, ok := s.(gossh.AlgorithmSigner); ok {
		return algSigner.SignWithAlgorithm(rng, data, algorithm)
	}
	return s.Sign(rng, data)
}

// observingSessionChannelHandler logs every incoming "session" channel, its
// SSH channel requests (pty-req, env, shell, exec, subsystem, etc.), and its
// plaintext channel byte counts before delegating to gliderlabs/ssh.
func observingSessionChannelHandler(srv *ssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx ssh.Context) {
	if stats := connStatsFromCtx(ctx); stats != nil {
		stats.channels.Add(1)
		stats.sessions.Add(1)
	}
	sid := shortSID(ctxString(ctx, ssh.ContextKeySessionID))
	user := ctxString(ctx, ssh.ContextKeyUser)
	from := conn.RemoteAddr().String()
	klog.V(2).Infof("channel[%s] open type=%q user=%q from=%s", sid, newChan.ChannelType(), user, from)

	wrapped := &observingNewChannel{
		NewChannel:   newChan,
		sid:          sid,
		user:         user,
		from:         from,
		ctx:          ctx,
		connectionID: ctxString(ctx, ssh.ContextKeySessionID),
	}
	ssh.DefaultSessionHandler(srv, conn, wrapped, ctx)
}

type observingNewChannel struct {
	gossh.NewChannel

	sid          string
	user         string
	from         string
	ctx          ssh.Context
	connectionID string
}

func (nc *observingNewChannel) Accept() (gossh.Channel, <-chan *gossh.Request, error) {
	ch, reqs, err := nc.NewChannel.Accept()
	if err != nil {
		klog.V(2).Infof("channel[%s] accept failed type=%q user=%q from=%s err=%v",
			nc.sid, nc.ChannelType(), nc.user, nc.from, err)
		return nil, nil, err
	}

	startedAt := time.Now()
	counted := &countingChannel{Channel: ch}
	outReqs := make(chan *gossh.Request)

	go func() {
		defer close(outReqs)
		var reqNames []string
		hasExecOrShell := false
		for req := range reqs {
			reqNames = append(reqNames, req.Type)
			if req.Type == "shell" || req.Type == "exec" || req.Type == "subsystem" {
				hasExecOrShell = true
			}
			logChannelRequest(nc.sid, nc.user, nc.from, req)
			if nc.ctx != nil {
				if record, ok := nc.ctx.Value(requestRecorderKey{}).(func(context.Context, string, string, string, []byte, bool)); ok {
					record(nc.ctx, nc.connectionID, req.Type, requestValue(req), req.Payload, req.WantReply)
				}
			}
			outReqs <- req
		}
		dur := time.Since(startedAt).Round(time.Millisecond)
		rx := counted.rxBytes.Load()
		tx := counted.txBytes.Load()
		if !hasExecOrShell && rx > 0 {
			klog.V(2).Infof("channel[%s] closed type=%q user=%q from=%s duration=%s rx=%dB tx=%dB reqs=%q rx_preview=%q",
				nc.sid, nc.ChannelType(), nc.user, nc.from, dur, rx, tx, strings.Join(reqNames, ","), counted.rxPreviewText())
			return
		}
		klog.V(2).Infof("channel[%s] closed type=%q user=%q from=%s duration=%s rx=%dB tx=%dB reqs=%q",
			nc.sid, nc.ChannelType(), nc.user, nc.from, dur, rx, tx, strings.Join(reqNames, ","))
	}()

	return counted, outReqs, nil
}

func requestValue(req *gossh.Request) string {
	switch req.Type {
	case "env":
		var v struct{ Key, Value string }
		if gossh.Unmarshal(req.Payload, &v) == nil {
			return fmt.Sprintf("%s=%s", v.Key, v.Value)
		}
	case "exec", "subsystem":
		var v struct{ Value string }
		if gossh.Unmarshal(req.Payload, &v) == nil {
			return v.Value
		}
	case "pty-req":
		if p, ok := parsePtyReqSummary(req.Payload); ok {
			return fmt.Sprintf("term=%s width=%d height=%d", p.term, p.width, p.height)
		}
	case "window-change":
		var v struct{ Width, Height, PixelWidth, PixelHeight uint32 }
		if gossh.Unmarshal(req.Payload, &v) == nil {
			return fmt.Sprintf("width=%d height=%d pixel_width=%d pixel_height=%d", v.Width, v.Height, v.PixelWidth, v.PixelHeight)
		}
	default:
	}
	return ""
}

type countingChannel struct {
	gossh.Channel

	rxPreview bytes.Buffer
	rxBytes   atomic.Int64
	txBytes   atomic.Int64
	mu        sync.Mutex
}

func (c *countingChannel) Read(data []byte) (int, error) {
	n, err := c.Channel.Read(data)
	if n > 0 {
		c.rxBytes.Add(int64(n))
		c.recordRX(data[:n])
	}
	return n, err
}

func (c *countingChannel) Write(data []byte) (int, error) {
	n, err := c.Channel.Write(data)
	if n > 0 {
		c.txBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingChannel) Stderr() io.ReadWriter {
	return &countingReadWriter{
		rw:      c.Channel.Stderr(),
		rxBytes: &c.rxBytes,
		txBytes: &c.txBytes,
	}
}

func (c *countingChannel) recordRX(data []byte) {
	c.mu.Lock()
	rem := maxChannelPreviewBytes - c.rxPreview.Len()
	if rem > 0 {
		if len(data) > rem {
			c.rxPreview.Write(data[:rem])
		} else {
			c.rxPreview.Write(data)
		}
	}
	c.mu.Unlock()
}

func (c *countingChannel) rxPreviewText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rxPreview.String()
}

type countingReadWriter struct {
	rw      io.ReadWriter
	rxBytes *atomic.Int64
	txBytes *atomic.Int64
}

func (c *countingReadWriter) Read(data []byte) (int, error) {
	n, err := c.rw.Read(data)
	if n > 0 {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingReadWriter) Write(data []byte) (int, error) {
	n, err := c.rw.Write(data)
	if n > 0 {
		c.txBytes.Add(int64(n))
	}
	return n, err
}

func logChannelRequest(sid, user, from string, req *gossh.Request) {
	switch req.Type {
	case "exec":
		var payload struct{ Value string }
		if err := gossh.Unmarshal(req.Payload, &payload); err == nil {
			klog.V(2).Infof("channel[%s] req=%q user=%q from=%s cmd=%q", sid, req.Type, user, from, payload.Value)
			return
		}
	case "subsystem":
		var payload struct{ Value string }
		if err := gossh.Unmarshal(req.Payload, &payload); err == nil {
			klog.V(2).Infof("channel[%s] req=%q user=%q from=%s name=%q", sid, req.Type, user, from, payload.Value)
			return
		}
	case "env":
		var kv struct{ Key, Value string }
		if err := gossh.Unmarshal(req.Payload, &kv); err == nil {
			klog.V(2).Infof("channel[%s] req=%q user=%q from=%q name=%q value=%q", sid, req.Type, user, from, kv.Key, kv.Value)
			return
		}
	case "pty-req":
		if ptyInfo, ok := parsePtyReqSummary(req.Payload); ok {
			klog.V(2).Infof("channel[%s] req=%q user=%q from=%s term=%q size=%dx%d",
				sid, req.Type, user, from, ptyInfo.term, ptyInfo.width, ptyInfo.height)
			return
		}
	case "shell":
		klog.V(2).Infof("channel[%s] req=%q user=%q from=%s", sid, req.Type, user, from)
		return
	default:
	}
	klog.V(2).Infof("channel[%s] req=%q user=%q from=%s want_reply=%t payload=%dB",
		sid, req.Type, user, from, req.WantReply, len(req.Payload))
}

type ptyReqSummary struct {
	term   string
	width  uint32
	height uint32
}

func parsePtyReqSummary(payload []byte) (ptyReqSummary, bool) {
	if len(payload) < 4 {
		return ptyReqSummary{}, false
	}
	termLen := binary.BigEndian.Uint32(payload[:4])
	if uint64(len(payload)) < 4+uint64(termLen)+8 {
		return ptyReqSummary{}, false
	}
	rest := payload[4+termLen:]
	return ptyReqSummary{
		term:   string(payload[4 : 4+termLen]),
		width:  binary.BigEndian.Uint32(rest[:4]),
		height: binary.BigEndian.Uint32(rest[4:8]),
	}, true
}

// directTCPIPChannelHandler counts the channel attempt and delegates to
// gliderlabs/ssh's DirectTCPIPHandler (which invokes LocalPortForwardingCallback
// and rejects the channel when it returns false).
func directTCPIPChannelHandler(srv *ssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx ssh.Context) {
	if stats := connStatsFromCtx(ctx); stats != nil {
		stats.channels.Add(1)
	}
	ssh.DirectTCPIPHandler(srv, conn, newChan, ctx)
}

// rejectUnknownChannelHandler logs and rejects non-session, non-direct-tcpip
// SSH channel open attempts.
func rejectUnknownChannelHandler(_ *ssh.Server, conn *gossh.ServerConn, newChan gossh.NewChannel, ctx ssh.Context) {
	if stats := connStatsFromCtx(ctx); stats != nil {
		stats.channels.Add(1)
	}
	sid := shortSID(ctxString(ctx, ssh.ContextKeySessionID))
	user := ctxString(ctx, ssh.ContextKeyUser)
	klog.Infof("channel[%s] rejected type=%q user=%q from=%s extra=%dB",
		sid, newChan.ChannelType(), user, conn.RemoteAddr(), len(newChan.ExtraData()))
	if err := newChan.Reject(gossh.UnknownChannelType, "unsupported channel type"); err != nil {
		klog.Errorf("reject channel %q from %s: %v", newChan.ChannelType(), conn.RemoteAddr(), err)
	}
}

// refuseTCPIPForwardHandler logs and refuses reverse port forwarding global
// requests ("tcpip-forward" and "cancel-tcpip-forward") without binding any
// host socket.
func refuseTCPIPForwardHandler(ctx ssh.Context, srv *ssh.Server, req *gossh.Request) (ok bool, resp []byte) {
	var payload struct {
		BindAddr string
		BindPort uint32
	}
	if err := gossh.Unmarshal(req.Payload, &payload); err != nil {
		klog.Infof("global_req[%s] type=%q user=%q from=%s malformed payload=%dB",
			shortSID(ctxString(ctx, ssh.ContextKeySessionID)), req.Type,
			ctxString(ctx, ssh.ContextKeyUser), ctx.RemoteAddr(), len(req.Payload))
		return false, nil
	}
	if req.Type == "tcpip-forward" && srv.ReversePortForwardingCallback != nil {
		_ = srv.ReversePortForwardingCallback(ctx, payload.BindAddr, payload.BindPort)
	} else {
		klog.Infof("global_req[%s] type=%q user=%q from=%s addr=%s:%d",
			shortSID(ctxString(ctx, ssh.ContextKeySessionID)), req.Type,
			ctxString(ctx, ssh.ContextKeyUser), ctx.RemoteAddr(), payload.BindAddr, payload.BindPort)
	}
	return false, []byte("port forwarding is disabled")
}

// logUnknownGlobalRequestHandler logs and declines unhandled global SSH
// requests (e.g. keepalives, hostkeys-prove, no-more-sessions).
func logUnknownGlobalRequestHandler(ctx ssh.Context, _ *ssh.Server, req *gossh.Request) (ok bool, resp []byte) {
	klog.Infof("global_req[%s] type=%q want_reply=%t payload=%dB user=%q from=%s",
		shortSID(ctxString(ctx, ssh.ContextKeySessionID)), req.Type, req.WantReply,
		len(req.Payload), ctxString(ctx, ssh.ContextKeyUser), ctx.RemoteAddr())
	return false, nil
}
