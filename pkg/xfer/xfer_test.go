package xfer

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func testFS(t *testing.T, onWrite func(string, []byte, bool)) *vfs.FS {
	t.Helper()
	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512} }
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":         dir(),
		"/root":     dir(),
		"/tmp":      {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/etc":      dir(),
		"/etc/motd": {Mode: 0o644, Owner: "root", Group: "sys", Data: []byte("Solaris 11.2\n"), Size: 13},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &vfs.FS{Base: base, Over: vfs.NewOverlay(onWrite), User: "root", Group: "root"}
}

type pipeRW struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p pipeRW) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipeRW) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p pipeRW) Close() error {
	return errors.Join(p.w.Close(), p.r.Close())
}

func biPipe() (a, b pipeRW) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return pipeRW{r: r1, w: w2}, pipeRW{r: r2, w: w1}
}

func TestSCPRoundTrip(t *testing.T) {
	srcFS := testFS(t, nil)
	if err := srcFS.Mkdir("/tmp/bundle", 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("#!/bin/sh\necho dropped scp payload over thirty-two bytes\n")
	if err := srcFS.WriteFile("/tmp/bundle/drop.sh", payload, 0o755, false); err != nil {
		t.Fatal(err)
	}

	var captured []string
	dstFS := testFS(t, func(p string, data []byte, _ bool) {
		if len(data) > 32 {
			captured = append(captured, p)
		}
	})

	var srcXfers, dstXfers []vfs.Transfer
	srcFS.OnTransfer = func(tr vfs.Transfer) { srcXfers = append(srcXfers, tr) }
	dstFS.OnTransfer = func(tr vfs.Transfer) { dstXfers = append(dstXfers, tr) }

	a, b := biPipe()
	done := make(chan int, 1)
	go func() {
		defer a.Close() //nolint:errcheck // test pipe cleanup
		done <- ServeSCP(srcFS, "/", []string{"-r", "-p", "-f", "/tmp/bundle"}, a)
	}()
	sinkCode := ServeSCP(dstFS, "/", []string{"-r", "-p", "-t", "/tmp"}, b)
	if err := b.Close(); err != nil {
		t.Error(err)
	}
	srcCode := <-done

	if srcCode != 0 || sinkCode != 0 {
		t.Fatalf("ServeSCP src=%d sink=%d, want 0/0", srcCode, sinkCode)
	}
	if len(srcXfers) != 1 || srcXfers[0].Tool != "scp" || srcXfers[0].Sent != int64(len(payload)) || srcXfers[0].Received != 0 {
		t.Errorf("src transfers = %+v, want sent=%d", srcXfers, len(payload))
	}
	if len(dstXfers) != 1 || dstXfers[0].Tool != "scp" || dstXfers[0].Received != int64(len(payload)) || dstXfers[0].Sent != 0 {
		t.Errorf("dst transfers = %+v, want received=%d", dstXfers, len(payload))
	}
	got, err := dstFS.ReadFile("/tmp/bundle/drop.sh")
	if err != nil || !bytes.Equal(got, payload) {
		t.Errorf("dst /tmp/bundle/drop.sh = %q, %v", got, err)
	}
	if len(captured) != 1 || captured[0] != "/tmp/bundle/drop.sh" {
		t.Errorf("captured = %v, want [/tmp/bundle/drop.sh]", captured)
	}
}

func TestSFTPRoundTrip(t *testing.T) {
	var captured []string
	fsys := testFS(t, func(p string, data []byte, _ bool) {
		if len(data) > 32 {
			captured = append(captured, p)
		}
	})

	var sftpXfers []vfs.Transfer
	fsys.OnTransfer = func(tr vfs.Transfer) { sftpXfers = append(sftpXfers, tr) }

	srvPipe, cliPipe := biPipe()
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- ServeSFTP(fsys, "/root", srvPipe)
	}()

	cli, err := sftp.NewClientPipe(cliPipe.r, cliPipe.w)
	if err != nil {
		t.Fatalf("NewClientPipe() error = %v", err)
	}

	// Read existing base file.
	rf, err := cli.Open("/etc/motd")
	if err != nil {
		t.Fatalf("Open(/etc/motd) error = %v", err)
	}
	motd, err := io.ReadAll(rf)
	if closeErr := rf.Close(); closeErr != nil {
		t.Error(closeErr)
	}
	if err != nil || string(motd) != "Solaris 11.2\n" {
		t.Errorf("motd = %q, %v", motd, err)
	}

	// Upload a new file into /tmp, verify Fstat before Close and Lstat after, chmod, rename, and read back.
	payload := []byte("sftp dropped sample payload longer than thirty-two bytes\n")
	wf, err := cli.Create("/tmp/up.bin")
	if err != nil {
		t.Fatalf("Create(/tmp/up.bin) error = %v", err)
	}
	if _, err := wf.Stat(); err != nil {
		t.Fatalf("Fstat before write error = %v", err)
	}
	if _, err := wf.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := cli.Lstat("/tmp/up.bin"); err != nil || info.Size() != int64(len(payload)) {
		t.Fatalf("Lstat(/tmp/up.bin) = %v, %v", info, err)
	}
	if err := cli.Rename("/tmp/up.bin", "/tmp/moved.bin"); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	entries, err := cli.ReadDir("/tmp")
	if err != nil || len(entries) != 1 || entries[0].Name() != "moved.bin" {
		t.Errorf("ReadDir(/tmp) = %+v, %v", entries, err)
	}

	if err := cli.Close(); err != nil {
		t.Error(err)
	}
	if err := cliPipe.Close(); err != nil {
		t.Error(err)
	}
	if err := <-srvErr; err != nil {
		t.Errorf("ServeSFTP() error = %v", err)
	}
	if len(sftpXfers) != 1 || sftpXfers[0].Tool != "sftp" ||
		sftpXfers[0].Received != int64(len(payload)) || sftpXfers[0].Sent != int64(len("Solaris 11.2\n")) {
		t.Errorf("sftp transfers = %+v, want rx=%d tx=%d", sftpXfers, len(payload), len("Solaris 11.2\n"))
	}
	if len(captured) != 1 || captured[0] != "/tmp/up.bin" {
		t.Errorf("captured = %v, want [/tmp/up.bin]", captured)
	}
	if got, err := fsys.ReadFile("/tmp/moved.bin"); err != nil || !bytes.Equal(got, payload) {
		t.Errorf("vfs /tmp/moved.bin = %q, %v", got, err)
	}
}

func TestOutboundSCPBlocksPrivateAddresses(t *testing.T) {
	cli := NewClient(vfs.MaxBytes, 5*time.Second)
	fsys := testFS(t, nil)
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"} {
		err := cli.Fetch(t.Context(), OutboundOpts{User: "root", Host: host, RemotePath: "/etc/passwd"}, fsys, "/tmp/out")
		if !errors.Is(err, fetch.ErrForbidden) {
			t.Errorf("Fetch(%s) error = %v, want ErrForbidden", host, err)
		}
	}
}

func TestParseRemoteAndHeader(t *testing.T) {
	rem, ok := ParseRemote("alice@203.0.113.5:/tmp/a.bin")
	if !ok || rem.User != "alice" || rem.Host != "203.0.113.5" || rem.Path != "/tmp/a.bin" {
		t.Errorf("ParseRemote IPv4 = %+v %v", rem, ok)
	}
	rem, ok = ParseRemote("bob@[2001:db8::1]:/x")
	if !ok || rem.User != "bob" || rem.Host != "2001:db8::1" || rem.Path != "/x" {
		t.Errorf("ParseRemote IPv6 = %+v %v", rem, ok)
	}
	if _, ok := ParseRemote("/local/path:withcolon"); ok {
		t.Error("ParseRemote accepted local absolute path")
	}

	// Path traversal headers must be rejected.
	for _, bad := range []string{"C0644 5 ../etc/passwd", "C0644 5 a/b", "C0644 -1 x", "D0755 0 ..", "X0644 1 a"} {
		if _, err := ParseSCPHeader(bad); err == nil {
			t.Errorf("ParseSCPHeader(%q) succeeded, want error", bad)
		}
	}
}

func TestSecuritySFTPWriteOverflowAndSCPTruncatedClaim(t *testing.T) {
	fsys := testFS(t, nil)
	// Signed int64 overflow in WriteAt must return ErrNoSpace, never panic.
	w := &vfsWriterAt{fsys: fsys, path: "/tmp/x", mode: 0o644}
	if _, err := w.WriteAt([]byte("abcd"), (1<<63)-2); !errors.Is(err, vfs.ErrNoSpace) {
		t.Errorf("WriteAt(MaxInt64-1) error = %v, want ErrNoSpace", err)
	}
	// SCP client claiming 32 MiB and sending 0 bytes must fail cleanly without OOM.
	in := bytes.NewBufferString("C0644 33554432 huge.bin\n")
	var out bytes.Buffer
	if _, err := recvSCP(fsys, "/tmp", true, in, &out, vfs.MaxBytes); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("recvSCP(truncated 32MiB) error = %v, want ErrUnexpectedEOF", err)
	}
}
