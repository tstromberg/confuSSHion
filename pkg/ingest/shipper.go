package ingest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"k8s.io/klog/v2"
)

const (
	defaultSyncInterval    = 20 * time.Second
	defaultCheckinInterval = 2 * time.Minute
	authBatchLimit         = 200
	sessionBatchLimit      = 32
	requestBatchLimit      = 16
	verdictQueueSize       = 128
	authCursorKey          = "master_last_auth_id"
)

// Shipper durably syncs sessions, request records, raw auth attempts, live
// checkins, and Beamline verdicts from a honeypot's SQLite store to master.
type Shipper struct {
	lastCheckin     time.Time
	store           *store.Store
	client          *Client
	wake            chan struct{}
	verdicts        chan VerdictUpdate
	stop            chan struct{}
	sensor          string
	envName         string
	hostname        string
	osName          string
	arch            string
	publicHost      string
	interval        time.Duration
	checkinInterval time.Duration
	metaGen         uint64
	syncedGen       uint64
	sshPort         int
	telnetPort      int
	metaMu          sync.RWMutex
	wg              sync.WaitGroup
	stopOnce        sync.Once
}

// NewShipper creates a background shipper backed by st.
func NewShipper(st *store.Store, client *Client, sensor, hostname, osName, arch string) *Shipper {
	return &Shipper{
		store:           st,
		client:          client,
		wake:            make(chan struct{}, 1),
		verdicts:        make(chan VerdictUpdate, verdictQueueSize),
		stop:            make(chan struct{}),
		sensor:          sensor,
		hostname:        hostname,
		osName:          osName,
		arch:            arch,
		interval:        defaultSyncInterval,
		checkinInterval: defaultCheckinInterval,
		metaGen:         1,
	}
}

// SetInterval overrides the periodic sync interval (primarily for tests).
func (s *Shipper) SetInterval(d time.Duration) {
	if d > 0 {
		s.interval = d
	}
}

// SetCheckinInterval overrides the periodic checkin heartbeat interval.
func (s *Shipper) SetCheckinInterval(d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	s.metaMu.Lock()
	s.checkinInterval = d
	s.metaMu.Unlock()
}

// SetEndpoints configures the sensor's optional public hostname/IP override and
// active SSH/Telnet listening ports reported in checkins.
func (s *Shipper) SetEndpoints(publicHost string, sshPort, telnetPort int) {
	if s == nil {
		return
	}
	s.metaMu.Lock()
	s.publicHost = publicHost
	s.sshPort = sshPort
	s.telnetPort = telnetPort
	s.metaGen++
	s.metaMu.Unlock()
}

// SetPersona updates the sensor's canonical persona env, hostname, OS display
// name, arch, and active Telnet port (e.g. at startup or on OS rotation) and
// triggers an immediate checkin.
func (s *Shipper) SetPersona(envName, hostname, osName, arch string, telnetPort int) {
	if s == nil {
		return
	}
	s.metaMu.Lock()
	s.envName = envName
	s.hostname = hostname
	s.osName = osName
	s.arch = arch
	s.telnetPort = telnetPort
	s.metaGen++
	s.metaMu.Unlock()
	s.Trigger()
}

// SetIdentity updates the sensor's reported hostname, OS display name, and arch
// when the honeypot rotates to a new OS personality.
func (s *Shipper) SetIdentity(hostname, osName, arch string) {
	if s == nil {
		return
	}
	s.metaMu.Lock()
	s.hostname = hostname
	s.osName = osName
	s.arch = arch
	s.metaGen++
	s.metaMu.Unlock()
	s.Trigger()
}

func (s *Shipper) identity() (hostname, osName, arch string) {
	s.metaMu.RLock()
	hostname, osName, arch = s.hostname, s.osName, s.arch
	s.metaMu.RUnlock()
	return hostname, osName, arch
}

// Start launches the background sync loop until ctx is canceled or Close is called.
func (s *Shipper) Start(ctx context.Context) {
	if s == nil || s.store == nil || s.client == nil {
		return
	}
	s.wg.Add(1)
	go s.loop(ctx)
}

// Trigger wakes the background loop to upload newly closed sessions right away.
func (s *Shipper) Trigger() {
	if s == nil {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// SendVerdictAsync enqueues a retroactive Beamline verdict update.
func (s *Shipper) SendVerdictAsync(digest []byte, rawVerdict string) {
	if s == nil || len(digest) == 0 || rawVerdict == "" {
		return
	}
	upd := VerdictUpdate{
		Sensor:  s.sensor,
		SHA256:  hex.EncodeToString(digest),
		Verdict: rawVerdict,
	}
	select {
	case s.verdicts <- upd:
	default:
		klog.Warningf("master verdict queue full; dropping %s", upd.SHA256)
	}
}

// Close stops the sync loop after one final best-effort flush.
func (s *Shipper) Close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		close(s.stop)
	})
	s.wg.Wait()
}

// SyncOnce flushes pending verdicts, checkins, unsynced sessions, and auth batches once.
func (s *Shipper) SyncOnce(ctx context.Context) {
	if s == nil || s.store == nil || s.client == nil {
		return
	}
	s.syncCheckin(ctx)
	s.drainVerdicts(ctx)
	s.syncSessions(ctx)
	s.syncRequests(ctx)
	s.syncAuth(ctx)
}

func (s *Shipper) syncCheckin(ctx context.Context) {
	now := time.Now()
	s.metaMu.RLock()
	need := s.metaGen != s.syncedGen || s.lastCheckin.IsZero() || now.Sub(s.lastCheckin) >= s.checkinInterval
	gen := s.metaGen
	payload := Checkin{
		Sensor:     s.sensor,
		Env:        s.envName,
		Hostname:   s.hostname,
		OS:         s.osName,
		Arch:       s.arch,
		PublicHost: s.publicHost,
		SSHPort:    s.sshPort,
		TelnetPort: s.telnetPort,
	}
	s.metaMu.RUnlock()
	if !need || (payload.Env == "" && payload.Hostname == "") {
		return
	}
	if err := s.client.SendCheckin(ctx, &payload); err != nil {
		klog.Warningf("master checkin failed: %v", err)
		return
	}
	s.metaMu.Lock()
	s.lastCheckin = now
	if s.metaGen == gen {
		s.syncedGen = gen
	}
	s.metaMu.Unlock()
}

func (s *Shipper) loop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	// Catch up anything buffered while the honeypot was previously offline.
	s.SyncOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stop:
			flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			s.SyncOnce(flushCtx)
			cancel()
			return
		case <-s.wake:
			s.SyncOnce(ctx)
		case <-ticker.C:
			s.SyncOnce(ctx)
		case upd := <-s.verdicts:
			if err := s.client.SendVerdict(ctx, &upd); err != nil {
				klog.Warningf("master verdict upload %s failed: %v", upd.SHA256, err)
			}
		}
	}
}

func (s *Shipper) drainVerdicts(ctx context.Context) {
	for {
		select {
		case upd := <-s.verdicts:
			if err := s.client.SendVerdict(ctx, &upd); err != nil {
				klog.Warningf("master verdict upload %s failed: %v", upd.SHA256, err)
			}
		default:
			return
		}
	}
}

func (s *Shipper) syncSessions(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		sids, err := s.store.ListUnsyncedSessions(ctx, sessionBatchLimit)
		if err != nil {
			klog.Errorf("master shipper list unsynced sessions: %v", err)
			return
		}
		if len(sids) == 0 {
			return
		}
		for _, sid := range sids {
			if ctx.Err() != nil {
				return
			}
			bundle, err := s.buildSessionBundle(ctx, sid)
			if err != nil {
				klog.Errorf("master shipper build bundle %s: %v", sid, err)
				continue
			}
			if err := s.client.SendSession(ctx, bundle); err != nil {
				klog.Warningf("master upload session %s failed: %v", sid, err)
				return
			}
			if err := s.store.MarkSessionSynced(ctx, sid, time.Now().UTC()); err != nil {
				klog.Errorf("master shipper mark synced %s: %v", sid, err)
			}
		}
		if len(sids) < sessionBatchLimit {
			return
		}
	}
}

func (s *Shipper) syncRequests(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		records, err := s.store.ListUnsyncedRequestRecords(ctx, requestBatchLimit)
		if err != nil {
			klog.Errorf("master shipper list request records: %v", err)
			return
		}
		if len(records) == 0 {
			return
		}
		batch := &RequestBatch{Sensor: s.sensor, Records: make([]RequestRecord, 0, len(records))}
		for i := range records {
			local := records[i]
			batch.Records = append(batch.Records, RequestRecord{
				LocalID: local.ID, TS: local.TS, Sensor: s.sensor, Protocol: local.Protocol,
				Env: local.Env, Hostname: local.Hostname, OS: local.OS, Arch: local.Arch,
				RemoteAddr: local.RemoteAddr, RemoteIP: local.RemoteIP, LocalAddr: local.LocalAddr,
				Port: local.Port, Method: local.Method, Target: local.Target, Host: local.Host,
				UserAgent: local.UserAgent, Headers: local.Headers, Body: local.Body,
				BodyBytes: local.BodyBytes, BodyComplete: local.BodyComplete, Status: local.Status,
				ResponseBytes: local.ResponseBytes, ResponseHeaders: local.ResponseHeaders,
				ResponsePreview: local.ResponsePreview,
				Disposition:     local.Disposition, SessionSID: local.SessionSID,
			})
		}
		if err := s.client.SendRequestBatch(ctx, batch); err != nil {
			klog.Warningf("master upload request batch (%d records) failed: %v", len(batch.Records), err)
			return
		}
		for i := range records {
			if err := s.store.MarkRequestRecordSynced(ctx, records[i].ID, time.Now().UTC()); err != nil {
				klog.Errorf("master shipper mark request record %d synced: %v", records[i].ID, err)
				return
			}
		}
		if len(records) < requestBatchLimit {
			return
		}
	}
}

func (s *Shipper) syncAuth(ctx context.Context) {
	rawCursor, err := s.store.GetSyncState(ctx, authCursorKey)
	if err != nil {
		klog.Errorf("master shipper get auth cursor: %v", err)
		return
	}
	var cursor int64
	if rawCursor != "" {
		cursor, err = strconv.ParseInt(rawCursor, 10, 64)
		if err != nil {
			cursor = 0
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		attempts, err := s.store.ListAuthAttemptsAfter(ctx, cursor, authBatchLimit)
		if err != nil {
			klog.Errorf("master shipper list auth after %d: %v", cursor, err)
			return
		}
		if len(attempts) == 0 {
			return
		}
		host, osName, arch := s.identity()
		batch := &AuthBatch{
			Sensor:   s.sensor,
			Hostname: host,
			OS:       osName,
			Arch:     arch,
			Attempts: make([]AuthAttempt, 0, len(attempts)),
		}
		var maxID int64
		for i := range attempts {
			att := attempts[i]
			if att.ID > maxID {
				maxID = att.ID
			}
			batch.Attempts = append(batch.Attempts, AuthAttempt{
				LocalID:       att.ID,
				TS:            att.TS,
				SID:           att.SID,
				RemoteIP:      att.RemoteIP,
				User:          att.User,
				Method:        att.Method,
				Secret:        att.Secret,
				ClientVersion: att.ClientVersion,
				Accepted:      att.Accepted,
			})
		}
		if err := s.client.SendAuthBatch(ctx, batch); err != nil {
			klog.Warningf("master upload auth batch (%d attempts) failed: %v", len(batch.Attempts), err)
			return
		}
		cursor = maxID
		if err := s.store.SetSyncState(ctx, authCursorKey, strconv.FormatInt(cursor, 10)); err != nil {
			klog.Errorf("master shipper save auth cursor %d: %v", cursor, err)
			return
		}
		if len(attempts) < authBatchLimit {
			return
		}
	}
}

func (s *Shipper) buildSessionBundle(ctx context.Context, sid string) (*SessionBundle, error) {
	sess, err := s.store.GetSession(ctx, sid)
	if err != nil {
		return nil, fmt.Errorf("load session %s: %w", sid, err)
	}
	connID, err := s.store.SessionConnection(ctx, sid)
	if err != nil {
		klog.Warningf("load session connection %s: %v", sid, err)
	}

	bundle := &SessionBundle{
		Sensor:        s.sensor,
		SID:           sess.SID,
		ConnectionID:  connID,
		Env:           sess.Env,
		Hostname:      sess.Hostname,
		OS:            sess.OS,
		Arch:          sess.Arch,
		User:          sess.User,
		AuthUser:      sess.AuthUser,
		AuthMethod:    sess.AuthMethod,
		Password:      sess.Password,
		PublicKey:     sess.PublicKey,
		ClientVersion: sess.ClientVersion,
		RemoteAddr:    sess.RemoteAddr,
		RemoteIP:      sess.RemoteIP,
		LocalAddr:     sess.LocalAddr,
		LoginCommand:  sess.LoginCommand,
		StartTime:     sess.StartTime,
		EndTime:       sess.EndTime,
		LLMCalls:      sess.LLMCalls,
		RXBytes:       sess.RXBytes,
		TXBytes:       sess.TXBytes,
		Events:        uploadedEvents(sess.Events),
	}
	if sess.Keystrokes != "" {
		var ks KeystrokeStats
		if uErr := json.Unmarshal([]byte(sess.Keystrokes), &ks); uErr == nil {
			bundle.Keystrokes = &ks
		}
	}

	if connID != "" {
		if attempts, attErr := s.store.ListAuthAttempts(ctx, connID); attErr == nil {
			for i := range attempts {
				att := attempts[i]
				bundle.AuthAttempts = append(bundle.AuthAttempts, AuthAttempt{
					LocalID:       att.ID,
					TS:            att.TS,
					SID:           att.SID,
					RemoteIP:      att.RemoteIP,
					User:          att.User,
					Method:        att.Method,
					Secret:        att.Secret,
					ClientVersion: att.ClientVersion,
					Accepted:      att.Accepted,
				})
			}
		}
		if reqs, reqErr := s.store.ListSSHRequests(ctx, connID); reqErr == nil {
			for i := range reqs {
				req := reqs[i]
				bundle.SSHRequests = append(bundle.SSHRequests, SSHRequest{
					TS:        req.TS,
					Type:      req.Type,
					Value:     req.Value,
					Payload:   req.Payload,
					WantReply: req.WantReply,
				})
			}
		}
	}

	if refs, refErr := s.store.ListSampleRefsBySession(ctx, sid); refErr == nil {
		for i := range refs {
			ref := refs[i]
			var size int64
			var verdict string
			var hdr []byte
			if meta, metaErr := s.store.GetBlobMeta(ctx, ref.SHA256); metaErr != nil {
				klog.Warningf("load blob meta %x: %v", ref.SHA256, metaErr)
			} else if meta != nil {
				size = meta.Size
				verdict = meta.Verdict
				hdr = meta.Data
			}
			bundle.Samples = append(bundle.Samples, Sample{
				TS:       ref.TS,
				LoginSID: ref.SID,
				SHA256:   ref.HexSHA256(),
				Size:     size,
				Op:       ref.Op,
				Path:     ref.Path,
				Command:  ref.Command,
				FileType: DetectFileType(ref.Path, hdr),
				Verdict:  verdict,
			})
		}
	}

	if fallbacks, fbErr := s.store.ListLLMFallbacksBySession(ctx, sid); fbErr == nil {
		for i := range fallbacks {
			fb := &fallbacks[i]
			bundle.LLMFallbacks = append(bundle.LLMFallbacks, LLMFallback{
				TS:           fb.TS,
				Path:         fb.Path,
				Args:         truncateUTF8(fb.Args, 512),
				Command:      truncateUTF8(fb.Command, 1024),
				IsBaseBinary: fb.IsBaseBinary,
				Cached:       fb.Cached,
				ElapsedMS:    fb.ElapsedMS,
				ExitCode:     fb.ExitCode,
				Stdout:       truncateUTF8(fb.Stdout, 1024),
				Stderr:       truncateUTF8(fb.Stderr, 1024),
				Error:        truncateUTF8(fb.Error, 512),
			})
		}
	}

	if unsup, uErr := s.store.ListShellUnsupportedBySession(ctx, sid); uErr == nil {
		for i := range unsup {
			u := &unsup[i]
			bundle.Unsupported = append(bundle.Unsupported, ShellUnsupported{
				TS:      u.TS,
				Kind:    truncateUTF8(u.Kind, 128),
				Detail:  truncateUTF8(u.Detail, 512),
				Command: truncateUTF8(u.Command, 1024),
			})
		}
	}

	return bundle, nil
}

// uploadedEvents reserves the shared output budget for captured requests and
// exchanges before spending any of it on server replies. Event order is unchanged.
func uploadedEvents(events []store.Event) []Event {
	out := make([]Event, len(events))
	remaining := MaxSessionOutputBytes
	for i, ev := range events {
		out[i] = Event{TS: ev.TS, Kind: ev.Kind, Input: truncateUTF8(ev.Input, MaxEventOutputBytes), ExitCode: ev.ExitCode}
		if out[i].OutputEvidence() != OutputReply {
			out[i].Output = truncateUTF8(ev.Output, min(MaxEventOutputBytes, remaining))
			remaining -= len(out[i].Output)
		}
	}
	for i, ev := range events {
		if out[i].OutputEvidence() == OutputReply {
			out[i].Output = truncateUTF8(ev.Output, min(MaxEventOutputBytes, remaining))
			remaining -= len(out[i].Output)
		}
	}
	return out
}

func truncateUTF8(src string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(src) <= maxBytes {
		return src
	}
	const marker = "\n...[truncated]..."
	if maxBytes <= len(marker) {
		return marker[:maxBytes]
	}
	cut := maxBytes - len(marker)
	for cut > 0 && !utf8.RuneStart(src[cut]) {
		cut--
	}
	return src[:cut] + marker
}
