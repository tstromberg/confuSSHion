package ingest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"iter"
	"slices"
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

	// defaultBacklogSlice is how long one pass spends on each kind of backlog
	// before the others, and the checkin, get their turn.
	defaultBacklogSlice = 15 * time.Second

	authCursorKey = "master_last_auth_id"

	// deferredRetryInterval is how long a session that could not be uploaded
	// waits before the next try.
	deferredRetryInterval = time.Hour
)

// Encoded JSON budgets for the lists in a session bundle that would otherwise
// exceed MaxPayloadBytes. They sum to 3.4 MiB, leaving room for the bundle's
// scalar fields.
const (
	eventsBudget      = 2 << 20
	samplesBudget     = 512 << 10
	authBudget        = 256 << 10
	sshRequestsBudget = 256 << 10
	fallbacksBudget   = 256 << 10
	unsupportedBudget = 128 << 10

	// requestsBudget caps the encoded records in one request batch.
	requestsBudget = 3 << 20

	maxLoginCommandBytes = 64 << 10
	maxSSHRequestBytes   = 4 << 10

	// sshRequestEnds is how many requests are read from each end of a
	// connection with more than MaxPayloadBytes of them.
	sshRequestEnds = 128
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
	deferred        map[string]time.Time // last failed try by session ID; used only by syncSessions
	sensor          string
	envName         string
	hostname        string
	osName          string
	arch            string
	publicHost      string
	interval        time.Duration
	checkinInterval time.Duration
	backlogSlice    time.Duration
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
		deferred:        make(map[string]time.Time),
		sensor:          sensor,
		hostname:        hostname,
		osName:          osName,
		arch:            arch,
		interval:        defaultSyncInterval,
		checkinInterval: defaultCheckinInterval,
		backlogSlice:    defaultBacklogSlice,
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

// SyncOnce makes one pass over pending checkins, verdicts, sessions, request
// records, and auth attempts. A backlog too long for one pass wakes the loop for
// another.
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

// syncSessions uploads completed sessions, oldest first. A session that cannot
// be built or that the master refuses is deferred, so that it never holds up
// the sessions behind it; any other failure ends the pass.
func (s *Shipper) syncSessions(ctx context.Context) {
	start := time.Now()
	for {
		if ctx.Err() != nil {
			return
		}
		// Deferred sessions stay unsynced and sort first, so look past them.
		limit := sessionBatchLimit + len(s.deferred)
		sids, err := s.store.ListUnsyncedSessions(ctx, limit)
		if err != nil {
			klog.Errorf("master shipper list unsynced sessions: %v", err)
			return
		}
		for _, sid := range sids {
			if ctx.Err() != nil {
				return
			}
			if time.Since(s.deferred[sid]) < deferredRetryInterval {
				continue
			}
			bundle, err := s.buildSessionBundle(ctx, sid)
			if err != nil {
				klog.Errorf("master shipper build bundle %s, deferred for %s: %v", sid, deferredRetryInterval, err)
				s.deferred[sid] = time.Now()
				continue
			}
			if err := s.client.SendSession(ctx, bundle); err != nil {
				if !payloadRejected(err) {
					klog.Warningf("master upload session %s failed: %v", sid, err)
					return
				}
				klog.Errorf("master rejected session %s, deferred for %s: %v", sid, deferredRetryInterval, err)
				s.deferred[sid] = time.Now()
				continue
			}
			delete(s.deferred, sid)
			if err := s.store.MarkSessionSynced(ctx, sid, time.Now().UTC()); err != nil {
				klog.Errorf("master shipper mark synced %s: %v", sid, err)
				return
			}
		}
		if len(sids) < limit {
			return
		}
		if time.Since(start) >= s.backlogSlice {
			s.Trigger()
			return
		}
	}
}

func (s *Shipper) syncRequests(ctx context.Context) {
	start := time.Now()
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
		size := 0
		for i := range records {
			local := records[i]
			rec := RequestRecord{
				LocalID: local.ID, TS: local.TS, Sensor: s.sensor, Protocol: local.Protocol,
				Env: local.Env, Hostname: local.Hostname, OS: local.OS, Arch: local.Arch,
				RemoteAddr: local.RemoteAddr, RemoteIP: local.RemoteIP, LocalAddr: local.LocalAddr,
				Port: local.Port, Method: local.Method, Target: local.Target, Host: local.Host,
				UserAgent: local.UserAgent, Headers: local.Headers, Body: local.Body,
				BodyBytes: local.BodyBytes, BodyComplete: local.BodyComplete, Status: local.Status,
				ResponseBytes: local.ResponseBytes, ResponseHeaders: local.ResponseHeaders,
				ResponsePreview: local.ResponsePreview,
				Disposition:     local.Disposition, SessionSID: local.SessionSID,
			}
			raw, err := json.Marshal(&rec)
			if err != nil {
				klog.Errorf("master shipper encode request record %d: %v", local.ID, err)
				return
			}
			size += len(raw) + 1 // the separating comma
			if size > requestsBudget && i > 0 {
				break // the rest go in the next batch
			}
			batch.Records = append(batch.Records, rec)
		}
		if err := s.client.SendRequestBatch(ctx, batch); err != nil {
			klog.Warningf("master upload request batch (%d records) failed: %v", len(batch.Records), err)
			return
		}
		for i := range batch.Records {
			if err := s.store.MarkRequestRecordSynced(ctx, records[i].ID, time.Now().UTC()); err != nil {
				klog.Errorf("master shipper mark request record %d synced: %v", records[i].ID, err)
				return
			}
		}
		if len(records) < requestBatchLimit && len(batch.Records) == len(records) {
			return
		}
		if time.Since(start) >= s.backlogSlice {
			s.Trigger()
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

	start := time.Now()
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
		if time.Since(start) >= s.backlogSlice {
			s.Trigger()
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
		reqs, reqErr := s.sshRequests(ctx, sid, connID)
		if reqErr != nil {
			klog.Warningf("load ssh requests of session %s: %v", sid, reqErr)
		}
		bundle.SSHRequests = reqs
	}

	if refs, refErr := s.store.ListSampleRefsBySession(ctx, sid); refErr == nil {
		// A script that reads itself line by line records one ref per read.
		type refKey struct{ sha256, op, path, command string }
		seen := make(map[refKey]bool)
		for i := range refs {
			ref := refs[i]
			key := refKey{string(ref.SHA256), ref.Op, ref.Path, ref.Command}
			if seen[key] {
				continue
			}
			seen[key] = true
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

	if err := fitBundle(bundle); err != nil {
		return nil, fmt.Errorf("fit session %s: %w", sid, err)
	}
	return bundle, nil
}

// sshRequests returns the channel requests received on connID. Every session of
// a connection uploads them, so if they could not fit in a bundle only those at
// the ends are read: a bot can push a hundred megabytes through a thousand
// sessions, and loading it all for each starves the honeypot of memory.
func (s *Shipper) sshRequests(ctx context.Context, sid, connID string) ([]SSHRequest, error) {
	total, err := s.store.SSHRequestBytes(ctx, connID)
	if err != nil {
		return nil, err
	}
	var reqs []store.SSHRequest
	oversized := total > MaxPayloadBytes
	if oversized {
		// One more than is kept, so that truncateUTF8 marks the cut.
		reqs, err = s.store.ListSSHRequestEnds(ctx, connID, sshRequestEnds, maxSSHRequestBytes+1, maxSSHRequestBytes/2+1)
	} else {
		reqs, err = s.store.ListSSHRequests(ctx, connID)
	}
	if err != nil {
		return nil, err
	}
	out := make([]SSHRequest, 0, len(reqs))
	for _, req := range reqs {
		if oversized {
			req.Value = truncateUTF8(req.Value, maxSSHRequestBytes)
			req.Payload = truncateUTF8(req.Payload, maxSSHRequestBytes)
		}
		out = append(out, SSHRequest{
			TS:        req.TS,
			Type:      req.Type,
			Value:     req.Value,
			Payload:   req.Payload,
			WantReply: req.WantReply,
		})
	}
	if oversized {
		out = slices.Concat(headTail(out, sshRequestsBudget))
		klog.Infof("master session %s: %d bytes of ssh requests on its connection, keeping %d from the ends", sid, total, len(out))
	}
	return out, nil
}

// fitBundle trims b to what the master accepts. A bundle already within
// MaxPayloadBytes is left alone; otherwise each list loses its middle. The
// opening moves identify a bot, and the last ones show what it came for.
func fitBundle(b *SessionBundle) error {
	raw, err := json.Marshal(b) //nolint:gosec // G117: attackers' passwords are evidence, and only the size is used here
	if err != nil {
		return fmt.Errorf("encode bundle: %w", err)
	}
	if len(raw) <= MaxPayloadBytes {
		return nil
	}
	events, samples, auths, reqs := len(b.Events), len(b.Samples), len(b.AuthAttempts), len(b.SSHRequests)

	b.LoginCommand = truncateUTF8(b.LoginCommand, maxLoginCommandBytes)
	for i := range b.SSHRequests {
		req := &b.SSHRequests[i]
		req.Value = truncateUTF8(req.Value, maxSSHRequestBytes)
		req.Payload = truncateUTF8(req.Payload, maxSSHRequestBytes)
	}
	if head, tail := headTail(b.Events, eventsBudget); len(head)+len(tail) < events {
		// Mark the gap, or the transcript would read as if nothing were missing.
		gap := Event{
			TS:     b.Events[len(head)].TS,
			Kind:   "omitted",
			Output: fmt.Sprintf("[%d events omitted]\n", events-len(head)-len(tail)),
		}
		b.Events = slices.Concat(head, []Event{gap}, tail)
	}
	b.Samples = slices.Concat(headTail(b.Samples, samplesBudget))
	b.AuthAttempts = slices.Concat(headTail(b.AuthAttempts, authBudget))
	b.SSHRequests = slices.Concat(headTail(b.SSHRequests, sshRequestsBudget))
	b.LLMFallbacks = slices.Concat(headTail(b.LLMFallbacks, fallbacksBudget))
	b.Unsupported = slices.Concat(headTail(b.Unsupported, unsupportedBudget))

	klog.Warningf("master session %s trimmed from %d bytes: kept %d/%d events, %d/%d samples, %d/%d auth attempts, %d/%d ssh requests",
		b.SID, len(raw), len(b.Events), events, len(b.Samples), samples,
		len(b.AuthAttempts), auths, len(b.SSHRequests), reqs)
	return nil
}

// headTail returns the first and last items whose encoded elements together fit
// in budget bytes. The head may use half of it, and the tail whatever is left.
func headTail[T any](items []T, budget int) (head, tail []T) {
	size := func(i int) int {
		raw, err := json.Marshal(&items[i])
		if err != nil {
			return budget + 1
		}
		return len(raw) + 1 // the separating comma
	}
	lo, hi, used := 0, len(items), 0
	for ; lo < hi; lo++ {
		n := size(lo)
		if used+n > budget/2 {
			break
		}
		used += n
	}
	for ; hi > lo; hi-- {
		n := size(hi - 1)
		if used+n > budget {
			break
		}
		used += n
	}
	return items[:lo], items[hi:]
}

// uploadedEvents reserves the shared output budget for captured requests and
// exchanges before spending any of it on server replies, and spends it from both
// ends of the session inward. Event order is unchanged.
func uploadedEvents(events []store.Event) []Event {
	out := make([]Event, len(events))
	for i, ev := range events {
		out[i] = Event{TS: ev.TS, Kind: ev.Kind, Input: truncateUTF8(ev.Input, MaxEventOutputBytes), ExitCode: ev.ExitCode}
	}
	remaining := MaxSessionOutputBytes
	for _, replies := range []bool{false, true} {
		for i := range endsInward(len(events)) {
			if (out[i].OutputEvidence() == OutputReply) != replies {
				continue
			}
			out[i].Output = truncateUTF8(events[i].Output, min(MaxEventOutputBytes, remaining))
			remaining -= len(out[i].Output)
		}
	}
	return out
}

// endsInward yields every index below n, alternating from both ends: 0, n-1,
// 1, n-2, and so on.
func endsInward(n int) iter.Seq[int] {
	return func(yield func(int) bool) {
		for lo, hi := 0, n-1; lo <= hi; lo, hi = lo+1, hi-1 {
			if !yield(lo) || (lo < hi && !yield(hi)) {
				return
			}
		}
	}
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
