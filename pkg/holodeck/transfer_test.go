package holodeck

import (
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestTransferAuditReportsOmittedRecords(t *testing.T) {
	ctx := context.Background()
	h := New(Config{})
	sess := &store.Session{SID: "test-login"}
	collector := newTransferCollector(nil)
	transfer := vfs.Transfer{Tool: "test-transfer"}
	for range maxTransfersPerCommand + 2 {
		collector.Record(transfer)
	}
	h.flushTransfers(ctx, sess, collector.Drain())
	if len(sess.Events) != maxTransfersPerCommand {
		t.Fatalf("recorded %d transfers, want %d", len(sess.Events), maxTransfersPerCommand)
	}
	for i, event := range sess.Events {
		if strings.Contains(event.Output, " omitted=") != (i == maxTransfersPerCommand-1) {
			t.Fatalf("transfer %d has incorrect omission field: %q", i, event.Output)
		}
	}
	if !strings.HasSuffix(sess.Events[maxTransfersPerCommand-1].Output, " omitted=2") {
		t.Fatalf("last transfer has incorrect omitted count: %q", sess.Events[maxTransfersPerCommand-1].Output)
	}

	collector.Record(transfer)
	h.flushTransfers(ctx, sess, collector.Drain())
	if len(sess.Events) != maxTransfersPerCommand+1 || strings.Contains(sess.Events[maxTransfersPerCommand].Output, " omitted=") {
		t.Fatal("omitted count carried over to the next command")
	}
}
