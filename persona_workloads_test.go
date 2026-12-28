package main

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

func TestEveryPersonaHasOverloadedProcessTree(t *testing.T) {
	now := time.Now()
	for _, name := range allPersonas {
		t.Run(name, func(t *testing.T) {
			w := env.ResidentWorkload(name, now)
			if w == nil {
				t.Fatal("persona lacks an explicit workload")
			}
			procs, load, busy := w.Snapshot()
			if busy < .95 || len(procs) < 2 {
				t.Fatalf("CPU busy %.2f, load %v, processes %d", busy, load, len(procs))
			}
			seen := make(map[int]bool)
			for i, p := range procs {
				if seen[p.PID] || p.PID == p.PPID || p.CPUPct > float64(p.Threads)*100 {
					t.Fatalf("invalid process row: %+v", p)
				}
				if i > 0 && !seen[p.PPID] {
					t.Fatalf("process %d has no modeled parent %d", p.PID, p.PPID)
				}
				seen[p.PID] = true
			}
		})
	}
}
