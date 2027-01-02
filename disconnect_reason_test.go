package main

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestDisconnectReason(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	for _, tt := range []struct {
		name string
		errs []error
		want string
	}{
		{"no error", nil, "closed by server"},
		{"closed locally", []error{net.ErrClosed}, "closed by server"},
		{"client EOF", []error{io.EOF, net.ErrClosed}, "closed by client"},
		{"idle", []error{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, net.ErrClosed}, "timed out by server"},
		{"reset", []error{reset, io.EOF}, reset.Error()},
		{"other", []error{errors.New("boom")}, "boom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stats := &connStats{}
			for _, err := range tt.errs {
				stats.fail(err)
			}
			if got := stats.endReason(); got != tt.want {
				t.Errorf("endReason() = %q, want %q", got, tt.want)
			}
		})
	}
}
