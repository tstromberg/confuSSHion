// Package humanoid distinguishes human terminal operators from automated bots
// using neuromuscular keystroke biometrics (inter-keystroke cadence entropy,
// burst-pause chunking, mid-line typo-fix reflexes, read-think-type latency)
// combined with behavioral forensics (Damerau-Levenshtein typo-repair pairs,
// closed-loop output following, and terminal resize ergonomics).
package humanoid

import (
	"bytes"
	"math"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

const (
	maxIKISamples   = 256
	maxThinkSamples = 64

	minIKIMS = 10
	maxIKIMS = 5000

	fastDigraphMaxMS   = 250
	burstPauseMinMS    = 400
	burstPauseMaxMS    = 4000
	hesitationMinMS    = 140
	hesitationMaxMS    = 3500
	maxThinkLatencyMS  = 300_000
	minMeaningfulWrite = 16
)

// Tracker observes raw Read and Write slices on an interactive SSH or Telnet
// session and extracts anonymized keystroke biometrics without retaining any
// typed characters or secrets.
type Tracker struct {
	now                  func() time.Time
	lastKeyAt            time.Time
	lastPrintableAt      time.Time
	lastOutputAt         time.Time
	ikiSamples           []int
	thinkSamples         []int
	totalReads           int
	singleCharReads      int
	burstReads           int
	keystrokes           int
	backspaces           int
	editResumes          int
	backspaceHesitations int
	arrowKeys            int
	tabKeys              int
	controlKeys          int
	burstPauses          int
	pastedLines          int
	fastRunLen           int
	mu                   sync.Mutex
	sawCharOnLine        bool
	sawEraseOnLine       bool
	lineResumeCounted    bool
	awaitingFirstKey     bool
}

// NewTracker returns a Tracker backed by the system clock.
func NewTracker() *Tracker {
	return &Tracker{now: time.Now}
}

// NewTrackerWithClock returns a Tracker using a custom clock (for tests).
func NewTrackerWithClock(now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{now: now}
}

// RecordWrite notes server output sent to the client so the tracker can measure
// output-to-first-keystroke ("read-think-type") reaction latency. Tiny writes
// such as single-character echo are ignored so they do not reset think time.
func (t *Tracker) RecordWrite(data []byte) {
	if t == nil || len(data) == 0 {
		return
	}
	if len(data) < minMeaningfulWrite && !bytes.Contains(data, []byte("\n")) {
		return
	}
	ts := t.now()
	t.mu.Lock()
	t.lastOutputAt = ts
	t.awaitingFirstKey = true
	t.mu.Unlock()
}

// RecordRead observes one raw read chunk from an interactive SSH or Telnet client.
func (t *Tracker) RecordRead(data []byte) {
	if t == nil || len(data) == 0 {
		return
	}
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()

	t.totalReads++

	if t.awaitingFirstKey && !t.lastOutputAt.IsZero() {
		thinkMS := int(ts.Sub(t.lastOutputAt).Milliseconds())
		if thinkMS >= 0 && thinkMS <= maxThinkLatencyMS && len(t.thinkSamples) < maxThinkSamples {
			t.thinkSamples = append(t.thinkSamples, thinkMS)
		}
		t.awaitingFirstKey = false
	}

	if isSingleKeystroke(data) {
		t.recordSingleKeyLocked(data, ts)
		return
	}

	// Small chunks (2..4 bytes without newline) can happen when TCP coalesces
	// rapid adjacent keystrokes; inspect them for editing keys without counting
	// them as a large scripted burst.
	hasNewline := bytes.ContainsAny(data, "\r\n")
	if len(data) >= 5 || hasNewline {
		t.burstReads++
		if hasNewline && len(data) >= 6 {
			t.pastedLines++
		}
		t.lastKeyAt = time.Time{}
		t.fastRunLen = 0
		if hasNewline {
			t.resetLineLocked()
		}
		return
	}

	// Coalesced 2..4 byte interactive chunk: count editing bytes conservatively.
	for _, b := range data {
		switch b {
		case 0x7f, 0x08, 0x17, 0x15:
			t.backspaces++
			if t.sawCharOnLine {
				t.sawEraseOnLine = true
			}
		case '\t':
			t.tabKeys++
		case 0x01, 0x03, 0x04, 0x05, 0x0c, 0x12, 0x1a:
			t.controlKeys++
			if b == 0x03 || b == 0x04 {
				t.resetLineLocked()
			}
		default:
			if b >= 0x20 && b != 0x7f {
				if t.sawCharOnLine && t.sawEraseOnLine && !t.lineResumeCounted {
					t.editResumes++
					t.lineResumeCounted = true
				}
				t.sawCharOnLine = true
			}
		}
	}
	t.keystrokes += len(data)
	t.lastKeyAt = ts
}

func (t *Tracker) recordSingleKeyLocked(data []byte, ts time.Time) {
	t.singleCharReads++
	t.keystrokes++

	if !t.lastKeyAt.IsZero() {
		ikiMS := int(ts.Sub(t.lastKeyAt).Milliseconds())
		if ikiMS >= minIKIMS && ikiMS <= maxIKIMS {
			if len(t.ikiSamples) < maxIKISamples {
				t.ikiSamples = append(t.ikiSamples, ikiMS)
			}
			switch {
			case ikiMS <= fastDigraphMaxMS:
				t.fastRunLen++
			case ikiMS >= burstPauseMinMS && ikiMS <= burstPauseMaxMS:
				if t.fastRunLen >= 2 {
					t.burstPauses++
				}
				t.fastRunLen = 0
			default:
				t.fastRunLen = 0
			}
		} else if ikiMS > maxIKIMS {
			t.fastRunLen = 0
		}
	}
	t.lastKeyAt = ts

	if data[0] == 0x1b {
		if isNavEscape(data) {
			t.arrowKeys++
			if bytes.Equal(data, []byte("\x1b[3~")) && t.sawCharOnLine {
				t.sawEraseOnLine = true
			}
		}
		return
	}

	if data[0] == '\r' || data[0] == '\n' {
		t.resetLineLocked()
		return
	}

	if len(data) == 1 {
		switch data[0] {
		case 0x7f, 0x08, 0x17, 0x15:
			t.backspaces++
			if t.sawCharOnLine {
				t.sawEraseOnLine = true
				if !t.lastPrintableAt.IsZero() {
					hesMS := int(ts.Sub(t.lastPrintableAt).Milliseconds())
					if hesMS >= hesitationMinMS && hesMS <= hesitationMaxMS {
						t.backspaceHesitations++
					}
					t.lastPrintableAt = time.Time{}
				}
			}
			return
		case '\t':
			t.tabKeys++
			return
		case 0x01, 0x03, 0x04, 0x05, 0x0c, 0x12, 0x1a:
			t.controlKeys++
			if data[0] == 0x03 || data[0] == 0x04 {
				t.resetLineLocked()
			}
			return
		default:
			if data[0] < 0x20 {
				return
			}
		}
	}

	// Printable ASCII or single UTF-8 rune.
	if t.sawCharOnLine && t.sawEraseOnLine && !t.lineResumeCounted {
		t.editResumes++
		t.lineResumeCounted = true
	}
	t.sawCharOnLine = true
	t.lastPrintableAt = ts
}

func (t *Tracker) resetLineLocked() {
	t.sawCharOnLine = false
	t.sawEraseOnLine = false
	t.lineResumeCounted = false
	t.lastPrintableAt = time.Time{}
}

// Snapshot returns the aggregated KeystrokeStats for the session, or nil if no
// client reads were observed.
func (t *Tracker) Snapshot() *ingest.KeystrokeStats {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.totalReads == 0 {
		return nil
	}
	snap := &ingest.KeystrokeStats{
		TotalReads:           t.totalReads,
		SingleCharReads:      t.singleCharReads,
		BurstReads:           t.burstReads,
		Keystrokes:           t.keystrokes,
		Backspaces:           t.backspaces,
		EditResumes:          t.editResumes,
		BackspaceHesitations: t.backspaceHesitations,
		ArrowKeys:            t.arrowKeys,
		TabKeys:              t.tabKeys,
		ControlKeys:          t.controlKeys,
		IKISamples:           len(t.ikiSamples),
		BurstPauses:          t.burstPauses,
		ThinkSamples:         len(t.thinkSamples),
		PastedLines:          t.pastedLines,
	}
	if len(t.ikiSamples) > 0 {
		mean, stddev, median := summarizeSamples(t.ikiSamples)
		snap.MeanIKIMS = mean
		snap.StddevIKIMS = stddev
		snap.MedianIKIMS = median
		if mean > 0 {
			snap.CVMilli = (stddev * 1000) / mean
		}
	}
	if len(t.thinkSamples) > 0 {
		_, _, median := summarizeSamples(t.thinkSamples)
		snap.MedianThinkMS = median
	}
	return snap
}

func isSingleKeystroke(data []byte) bool {
	if len(data) == 1 {
		return true
	}
	if len(data) == 2 && data[0] == '\r' && data[1] == '\n' {
		return true
	}
	if data[0] == 0x1b && len(data) >= 2 && len(data) <= 6 {
		return isNavEscape(data) || len(data) == 2
	}
	return utf8.Valid(data) && utf8.RuneCount(data) == 1
}

func isNavEscape(data []byte) bool {
	if len(data) < 3 || data[0] != 0x1b {
		return false
	}
	if data[1] == '[' {
		last := data[len(data)-1]
		switch last {
		case 'A', 'B', 'C', 'D', 'H', 'F', '~':
			return true
		default:
			return false
		}
	}
	if data[1] == 'O' && len(data) == 3 {
		switch data[2] {
		case 'A', 'B', 'C', 'D', 'H', 'F':
			return true
		default:
			return false
		}
	}
	return false
}

func summarizeSamples(samples []int) (mean, stddev, median int) {
	if len(samples) == 0 {
		return 0, 0, 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		median = sorted[mid]
	} else {
		median = (sorted[mid-1] + sorted[mid]) / 2
	}
	var sum float64
	for _, val := range sorted {
		sum += float64(val)
	}
	meanF := sum / float64(len(sorted))
	var sqDiff float64
	for _, val := range sorted {
		diff := float64(val) - meanF
		sqDiff += diff * diff
	}
	stdF := math.Sqrt(sqDiff / float64(len(sorted)))
	return int(math.Round(meanF)), int(math.Round(stdF)), median
}
