package clock

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// slept returns how long f takes.
func slept(f func()) time.Duration {
	start := time.Now()
	f()
	return time.Since(start)
}

func TestSleep(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if d := slept(func() { Sleep(t.Context(), 90*time.Minute) }); d != 90*time.Minute {
			t.Errorf("slept %v", d)
		}

		job, c := Detached(t.Context())
		if d := slept(func() { Sleep(job, time.Hour); Sleep(job, time.Minute) }); d != 0 || c.Skipped() != 61*time.Minute {
			t.Errorf("a detached command slept %v and skipped %v", d, c.Skipped())
		}
		Sleep(job, Forever)
		Sleep(job, time.Hour)
		if c.Skipped() != Forever {
			t.Errorf("skipped %v, want forever", c.Skipped())
		}
	})
}

func TestAttached(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, hangUp := context.WithCancel(t.Context())
		var held time.Duration
		ctx, cancel := Attached(context.WithValue(conn, HoldKey{}, func(d time.Duration) { held = d }))
		defer cancel()
		time.AfterFunc(20*time.Second, hangUp)
		if d := slept(func() { Sleep(ctx, 15*time.Second) }); d != 15*time.Second || held != d {
			t.Errorf("slept %v and held the connection for %v", d, held)
		}
		// The client leaves; the command goes on, for a while.
		if d := slept(func() { Sleep(ctx, time.Hour); Sleep(ctx, time.Hour) }); d != 5*time.Second || ctx.Err() != nil {
			t.Errorf("slept %v after the client left, err %v", d, ctx.Err())
		}
		time.Sleep(afterwards + time.Second)
		if ctx.Err() == nil {
			t.Error("the command goes on forever")
		}
	})
}

func TestLimits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := WithBudget(t.Context(), 30*time.Second)
		defer cancel()
		time.Sleep(20 * time.Second)
		Sleep(ctx, time.Hour)
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Error("sleeping used up the budget")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Error("the budget has no end")
		}

		short, stop := WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		if d := slept(func() { Sleep(short, time.Minute) }); d != 5*time.Second || short.Err() == nil {
			t.Errorf("timeout 5 sleep 60 took %v, err %v", d, short.Err())
		}

		job, c := Detached(t.Context())
		inner, stop2 := WithTimeout(job, 5*time.Second)
		defer stop2()
		Sleep(inner, 3*time.Second)
		if inner.Err() != nil {
			t.Error("timed out early")
		}
		Sleep(inner, 3*time.Second)
		if inner.Err() == nil || c.Skipped() != 5*time.Second || job.Err() != nil {
			t.Errorf("timed out %v after %v, outer %v", inner.Err(), c.Skipped(), job.Err())
		}
	})
}
