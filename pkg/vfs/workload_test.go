package vfs

import (
	"context"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWorkloadLifecycle(t *testing.T) {
	start := time.Unix(12000, 0)
	for _, tc := range []struct {
		name    string
		restart time.Duration
	}{
		{"batch", 0},
		{"supervised", 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := NewWorkload(WorkloadSpec{User: "worker", Parents: []string{"/bin/sh queue.sh"}, Command: "/bin/render",
				Workers: 2, CPUs: 2, WorkerCPU: 80, Restart: tc.restart}, start)
			ps, base, busy := w.snapshotAt(start)
			if len(ps) != 3 || ps[1].PPID != ps[0].PID || ps[2].PPID != ps[0].PID || busy != .8 {
				t.Fatalf("initial workload = %+v, busy %v", ps, busy)
			}
			pid := ps[0].PID
			if found, failure := w.signalAt(start, pid, "KILL", "other", false); !found || failure != "Operation not permitted" {
				t.Fatalf("signal returned found=%v, failure=%q", found, failure)
			}
			if tc.restart == 0 {
				for _, child := range ps[1:] {
					w.signalAt(start, child.PID, "KILL", "worker", false)
				}
			} else if found, failure := w.signalAt(start, pid, "KILL", "worker", false); !found || failure != "" {
				t.Fatalf("signal returned found=%v, failure=%q", found, failure)
			}
			if after, load, busy := w.snapshotAt(start.Add(time.Second)); len(after) != 0 || busy != 0 || load[0] >= base[0] || load[0] <= 0 {
				t.Fatalf("after kill got %+v, load %v, busy %v", after, load, busy)
			}
			ps, _, busy = w.snapshotAt(start.Add(time.Minute))
			if tc.restart == 0 {
				if len(ps) != 0 || busy != 0 {
					t.Fatalf("batch job came back: %+v", ps)
				}
				return
			}
			if len(ps) != 3 || ps[0].PID == pid || ps[1].PPID != ps[0].PID || ps[1].Started != start.Add(tc.restart) || busy != .8 {
				t.Fatalf("restarted workload = %+v, busy %v", ps, busy)
			}
		})
	}
}

func TestWorkloadPauseAndCancellation(t *testing.T) {
	start := time.Now()
	w := NewWorkload(WorkloadSpec{User: "worker", Command: "render", WorkerCPU: 80}, start)
	ps, _, _ := w.snapshotAt(start)
	pid, cpu := ps[0].PID, ps[0].CPU
	w.signalAt(start, pid, "STOP", "worker", false)
	ps, _, busy := w.snapshotAt(start.Add(time.Second))
	if !ps[0].Stopped || ps[0].CPU != cpu || busy != 0 {
		t.Fatalf("stopped process = %+v, busy %v", ps[0], busy)
	}
	w.signalAt(start.Add(time.Second), pid, "CONT", "worker", false)
	ps, _, busy = w.snapshotAt(start.Add(2 * time.Second))
	if ps[0].Stopped || ps[0].CPU-cpu != 800*time.Millisecond || busy != .8 {
		t.Fatalf("resumed process = %+v, busy %v", ps[0], busy)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		w.WaitForCPU(ctx, time.Hour)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled command remained delayed")
	}
}

func TestWorkloadCPUSharingWhileOversubscribed(t *testing.T) {
	start := time.Unix(12000, 0)
	w := NewWorkload(WorkloadSpec{User: "worker", Command: "render", WorkerCPU: 80, CPUs: 1, Workers: 2}, start)
	ps, load, busy := w.snapshotAt(start)
	if len(ps) != 2 || load[0] != 2 || math.Abs(busy-.98) > 1e-9 || math.Abs(ps[0].CPUPct-49) > 1e-9 || math.Abs(ps[1].CPUPct-49) > 1e-9 {
		t.Fatalf("expected two runnable processes sharing one CPU, got %+v load=%v busy=%v", ps, load, busy)
	}
	w.signalAt(start.Add(time.Second), ps[1].PID, "KILL", "worker", false)
	after, load, busy := w.snapshotAt(start.Add(2 * time.Second))
	if len(after) != 1 || busy != .8 || after[0].CPUPct != 80 || load[0] >= 2 || math.Abs(float64(after[0].CPU-ps[0].CPU-1290*time.Millisecond)) > 2 {
		t.Fatalf("remaining worker did not gain time after peer death: %+v load=%v busy=%v", after, load, busy)
	}
}

func TestWorkloadOrphansAfterBatchLauncherDeath(t *testing.T) {
	start := time.Now()
	for _, keep := range []bool{false, true} {
		w := NewWorkload(WorkloadSpec{User: "worker", Parents: []string{"sh batch.sh"}, Command: "render",
			WorkerCPU: 80, KeepParentID: keep}, start)
		ps, _, _ := w.snapshotAt(start)
		w.signalAt(start, ps[0].PID, "KILL", "worker", false)
		after, _, _ := w.snapshotAt(start)
		ppid := 1
		if keep {
			ppid = ps[0].PID
		}
		if len(after) != 1 || after[0].PID != ps[1].PID || after[0].PPID != ppid {
			t.Fatalf("child lifecycle with retained parent ID %v: %+v", keep, after)
		}
	}
}

func TestWorkloadProcMaps(t *testing.T) {
	now := time.Now()
	base, err := NewBase(map[string]*Node{
		"/":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/proc":            {Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root", MTime: now},
		"/proc/self":       {Mode: fs.ModeDir | 0o555, Owner: "root", Group: "root", MTime: now},
		"/proc/self/exe":   {Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", MTime: now, Target: "/usr/bin/bash"},
		"/proc/self/maps": {Mode: 0o444, Owner: "root", Group: "root", MTime: now, Data: []byte("55a4b8200000-55a4b8312000 r-xp 00000000 08:01 131074 /usr/bin/bash\n7f8c2a400000-7f8c2a5b8000 r-xp 00000000 08:01 262148 /usr/lib/x86_64-linux-gnu/libc.so.6\n")},
		"/usr":            {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/usr/bin":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/usr/bin/render": {Mode: 0o755, Owner: "root", Group: "root", MTime: now},
	})
	if err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	w := NewWorkload(WorkloadSpec{User: "worker", Command: "/usr/bin/render", WorkerCPU: 50}, now)
	over := NewOverlay(nil)
	over.Workload = w
	fsys := &FS{Base: base, Over: over, User: "root", Group: "root"}

	ps, _, _ := w.Snapshot()
	if len(ps) != 1 {
		t.Fatalf("expected 1 workload proc, got %+v", ps)
	}
	pidDir := "/proc/" + strconv.Itoa(ps[0].PID)
	kids, err := fsys.ReadDir(pidDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", pidDir, err)
	}
	if !slices.Contains(kids, "maps") {
		t.Errorf("ReadDir(%s) = %v, want maps", pidDir, kids)
	}
	mapsData, err := fsys.ReadFile(pidDir + "/maps")
	if err != nil {
		t.Fatalf("ReadFile(%s/maps): %v", pidDir, err)
	}
	if !strings.Contains(string(mapsData), "/usr/bin/render") || !strings.Contains(string(mapsData), "libc.so.6") {
		t.Errorf("unexpected workload maps:\n%s", mapsData)
	}
	if strings.Contains(string(mapsData), "/usr/bin/bash") {
		t.Errorf("workload maps should not retain /usr/bin/bash:\n%s", mapsData)
	}
}
