package vfs

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WorkloadSpec describes a resident job. WorkerCPU is a percentage of one
// logical CPU demanded by each worker. Parents are ordered from outer
// launcher to immediate parent of the workers.
type WorkloadSpec struct {
	User, Command            string
	Parents                  []string
	ParentPID, Workers, CPUs int
	WorkerCPU                float64
	WorkerRSSKB              int
	Restart                  time.Duration
	KeepParentID             bool
}

type WorkloadProcess struct {
	PID, PPID       int
	Threads         int
	User, Cmd, Args string
	Started         time.Time
	CPU             time.Duration
	CPUPct          float64
	RSSKB           int
	Stopped         bool
}

type workloadProcess struct {
	WorkloadProcess
	demand  float64
	parent  int // slot index, or -1 for an existing system parent
	startAt time.Time
}

// Workload is simulated state shared by the sessions using one overlay.
// It advances on observation and needs no host processes or background timers.
type Workload struct {
	mu            sync.Mutex
	processes     []workloadProcess
	load          [3]float64
	last          time.Time
	restart       time.Duration
	cpus, nextPID int
	firstWorker   int
	keepParentID  bool
}

func NewWorkload(spec WorkloadSpec, now time.Time) *Workload {
	w := &Workload{last: now, restart: spec.Restart, cpus: max(spec.CPUs, 1), nextPID: 18470,
		firstWorker: len(spec.Parents), keepParentID: spec.KeepParentID}
	start := now.Add(-38 * time.Minute)
	parent, parentPID := -1, spec.ParentPID
	switch {
	case parentPID < 0:
		parentPID = 0
	case parentPID == 0:
		parentPID = 1
	}
	add := func(args string, demand float64, rss int) {
		name, _, _ := strings.Cut(args, " ")
		w.nextPID++
		w.processes = append(w.processes, workloadProcess{
			WorkloadProcess: WorkloadProcess{PID: w.nextPID, PPID: parentPID, User: spec.User, Cmd: path.Base(name), Args: args, Started: start, RSSKB: rss, Threads: max(1, int(math.Ceil(demand/100)))},
			demand:          demand, parent: parent,
		})
	}
	for _, launcher := range spec.Parents {
		add(launcher, 0, min(spec.WorkerRSSKB, 4096))
		parent, parentPID = len(w.processes)-1, w.nextPID
		start = start.Add(time.Second)
	}
	for i := range max(spec.Workers, 1) {
		add(strings.ReplaceAll(spec.Command, "{worker}", strconv.Itoa(i+1)), spec.WorkerCPU, spec.WorkerRSSKB)
	}
	_, ready, scale := w.pressure()
	for i := range w.processes {
		p := &w.processes[i]
		p.CPU = cpuDuration(now.Sub(p.Started), p.demand*scale)
	}
	for i := range w.load {
		w.load[i] = ready
	}
	return w
}

func cpuDuration(elapsed time.Duration, percent float64) time.Duration {
	return time.Duration(float64(elapsed) * percent / 100)
}

// pressure distinguishes requested CPU time from time that can be scheduled.
// Threads waiting for a turn still contribute to the load average.
func (w *Workload) pressure() (demand, ready, scale float64) {
	for _, p := range w.processes {
		if p.PID > 0 && !p.Stopped && p.demand > 0 {
			demand += p.demand / 100
			ready += float64(p.Threads)
		}
	}
	scale = 1
	if capacity := float64(w.cpus) * .98; demand > capacity {
		scale = capacity / demand
	}
	return demand, ready, scale
}

func (w *Workload) accountUntil(now time.Time) {
	elapsed := max(now.Sub(w.last), 0)
	_, ready, scale := w.pressure()
	for i := range w.processes {
		p := &w.processes[i]
		if p.PID > 0 && !p.Stopped {
			p.CPU += cpuDuration(elapsed, p.demand*scale)
		}
	}
	for i, seconds := range [3]float64{60, 300, 900} {
		w.load[i] = ready + (w.load[i]-ready)*math.Exp(-elapsed.Seconds()/seconds)
	}
	w.last = now
}

func (w *Workload) advance(now time.Time) {
	for {
		var next time.Time
		for _, p := range w.processes {
			if !p.startAt.IsZero() && !p.startAt.After(now) && (next.IsZero() || p.startAt.Before(next)) {
				next = p.startAt
			}
		}
		if next.IsZero() {
			break
		}
		w.accountUntil(next)
		for i := range w.processes {
			p := &w.processes[i]
			if p.startAt != next {
				continue
			}
			w.nextPID++
			p.PID, p.Started = w.nextPID, next
			p.CPU, p.Stopped, p.startAt = 0, false, time.Time{}
			if p.parent >= 0 {
				p.PPID = w.processes[p.parent].PID
			}
		}
	}
	w.accountUntil(now)
}

// Snapshot returns live jobs, the extra 1/5/15 minute load, and host CPU
// utilization due to those jobs as a fraction.
func (w *Workload) Snapshot() ([]WorkloadProcess, [3]float64, float64) {
	if w == nil {
		return nil, [3]float64{}, 0
	}
	return w.snapshotAt(time.Now())
}

func (w *Workload) snapshotAt(now time.Time) ([]WorkloadProcess, [3]float64, float64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Before(w.last) {
		now = w.last
	}
	w.advance(now)
	demand, _, scale := w.pressure()
	var out []WorkloadProcess
	for _, p := range w.processes {
		if p.PID == 0 {
			continue
		}
		row := p.WorkloadProcess
		if !p.Stopped {
			row.CPUPct = p.demand * scale
		}
		out = append(out, row)
	}
	return out, w.load, demand * scale / float64(w.cpus)
}

// Signal applies a signal to a workload PID. The return value is an empty
// error on success, with found indicating whether the PID belongs here.
func (w *Workload) Signal(pid int, signal, user string, privileged bool) (found bool, failure string) {
	if w == nil {
		return false, ""
	}
	return w.signalAt(time.Now(), pid, signal, user, privileged)
}

func (w *Workload) signalAt(now time.Time, pid int, signal, user string, privileged bool) (bool, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Before(w.last) {
		now = w.last
	}
	w.advance(now)
	for i := range w.processes {
		p := &w.processes[i]
		if pid <= 0 || p.PID != pid {
			continue
		}
		if !privileged && p.User != user {
			return true, "Operation not permitted"
		}
		switch signal {
		case "STOP", "TSTP":
			p.Stopped = true
		case "CONT":
			p.Stopped = false
		case "TERM", "KILL", "HUP", "INT", "QUIT", "ABRT", "ALRM", "SEGV", "PIPE", "BUS", "SYS", "USR1", "USR2":
			end := i + 1
			if i < w.firstWorker && w.restart > 0 {
				end = len(w.processes)
			}
			for j := i; j < end; j++ {
				target := &w.processes[j]
				if target.PID == 0 && target.startAt.IsZero() {
					continue
				}
				target.PID = 0
				if w.restart > 0 {
					target.startAt = now.Add(w.restart)
				}
			}
			if w.restart == 0 {
				for j := range w.processes {
					child := &w.processes[j]
					if child.PID > 0 && child.parent == i {
						child.parent = -1
						if !w.keepParentID {
							child.PPID = 1
						}
					}
				}
				// A waiting batch launcher exits once its last child does.
				for j := w.firstWorker - 1; j >= 0; j-- {
					alive := false
					for _, child := range w.processes[j+1:] {
						alive = alive || (child.PID > 0 && child.parent == j)
					}
					if !alive {
						w.processes[j].PID = 0
					}
				}
			}
		}
		return true, ""
	}
	return false, ""
}

// AddLoad adds the workload's moving averages to the base host load.
func (w *Workload) AddLoad(base [3]float64) [3]float64 {
	_, extra, _ := w.Snapshot()
	for i := range base {
		base[i] += extra[i]
	}
	return base
}

func (f *FS) Workload() *Workload {
	if f == nil || f.Over == nil {
		return nil
	}
	return f.Over.Workload
}

// WaitForCPU models scheduler contention with a cancellable wall-clock wait.
func (w *Workload) WaitForCPU(ctx context.Context, maxDelay time.Duration) {
	_, _, busy := w.Snapshot()
	if busy == 0 || ctx.Err() != nil {
		return
	}
	delay := time.Duration(busy*float64(maxDelay)) + rand.N(maxDelay/8+1)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (w *Workload) procLoadavg(data []byte) []byte {
	fields := strings.Fields(string(data))
	if len(fields) != 5 {
		return data
	}
	var base [3]float64
	for i := range base {
		var err error
		base[i], err = strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return data
		}
	}
	procs, extra, _ := w.Snapshot()
	var running, total int
	if _, err := fmt.Sscanf(fields[3], "%d/%d", &running, &total); err != nil {
		return data
	}
	for _, p := range procs {
		if p.CPUPct > 0 {
			running += p.Threads
		}
		total += p.Threads
	}
	return fmt.Appendf(nil, "%.2f %.2f %.2f %d/%d %s\n",
		base[0]+extra[0], base[1]+extra[1], base[2]+extra[2], running, total, fields[4])
}
