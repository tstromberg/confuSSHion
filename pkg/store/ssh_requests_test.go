package store

import (
	"fmt"
	"strings"
	"testing"
)

func TestListSSHRequestEnds(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory test store

	for i := range 10 {
		for _, conn := range []string{"conn", "other"} {
			value := fmt.Sprintf("%d%s", i, strings.Repeat("é", 5))
			if err := st.RecordSSHRequest(ctx, conn, "exec", value, []byte{byte(i), 1, 2, 3}, true); err != nil {
				t.Fatalf("RecordSSHRequest() error = %v", err)
			}
		}
	}
	if got, err := st.SSHRequestBytes(ctx, "conn"); err != nil || got != 10*(11+8) {
		t.Errorf("SSHRequestBytes() = %d, %v; want %d", got, err, 10*(11+8))
	}
	if got, err := st.SSHRequestBytes(ctx, "none"); err != nil || got != 0 {
		t.Errorf("SSHRequestBytes(unknown) = %d, %v; want 0", got, err)
	}
	for _, tt := range []struct {
		n    int
		want string
	}{{2, "0189"}, {5, "0123456789"}, {7, "0123456789"}} {
		reqs, err := st.ListSSHRequestEnds(ctx, "conn", tt.n, 3, 2)
		if err != nil {
			t.Fatalf("ListSSHRequestEnds(%d) error = %v", tt.n, err)
		}
		var order string
		for _, req := range reqs {
			order += req.Value[:1]
			if want := req.Value[:1] + "éé"; req.Value != want {
				t.Errorf("value = %q, want %q", req.Value, want)
			}
			if want := "0" + req.Value[:1] + "01"; req.Payload != want {
				t.Errorf("payload = %q, want %q", req.Payload, want)
			}
		}
		if order != tt.want {
			t.Errorf("ListSSHRequestEnds(%d) = requests %s, want %s", tt.n, order, tt.want)
		}
	}
}
