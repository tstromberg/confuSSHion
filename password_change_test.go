package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

func TestOpenWrtChpasswdAndPasswdUpdateAcceptedSSHPassword(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "honeypot.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatalf("openwrt.New: %v", err)
	}
	if _, _, err := st.SyncPersonaState(ctx, "openwrt"); err != nil {
		t.Fatal(err)
	}

	startServer := func(deck *holodeck.Holodeck) *pipeListener {
		sshState := newSSHPersonaState(owEnv)
		srv, srvErr := buildSSHServerWithState(deck, sshState, filepath.Join(tmpDir, "ssh_host_rsa_key"))
		if srvErr != nil {
			t.Fatalf("buildSSHServerWithState: %v", srvErr)
		}
		ln := newPipeListener()
		go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
		t.Cleanup(func() { closeQuietly(srv) })
		return ln
	}

	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          owEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
	})
	ln := startServer(deck)

	dial := func(l *pipeListener, user, pass string) (*gossh.Client, error) {
		return l.dialSSH(&gossh.ClientConfig{
			User:            user,
			Auth:            []gossh.AuthMethod{gossh.Password(pass)},
			HostKeyCallback: gossh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
	}

	// 1. Initial login with oldpass123 succeeds and runs the real-world chpasswd heredoc.
	c1, err := dial(ln, "root", "oldpass123")
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	sess1, err := c1.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out1 bytes.Buffer
	sess1.Stdout = &out1
	botCmd := "HISTFILE=/dev/null HISTSIZE=0 HISTFILESIZE=0; set +o history 2>/dev/null; " +
		"unset HISTFILE HISTSIZE HISTFILESIZE 2>/dev/null; chpasswd 2>/dev/null <<'__GPW__'\n" +
		"root:KanRxCWedR8B\n" +
		"__GPW__\n" +
		"echo __RP_A__\n"
	if err := sess1.Run(botCmd); err != nil {
		t.Fatalf("chpasswd exec: %v", err)
	}
	closeQuietly(sess1)
	closeQuietly(c1)
	if !strings.Contains(out1.String(), "__RP_A__") {
		t.Fatalf("stdout = %q, want __RP_A__", out1.String())
	}

	// 2. Old password must now be rejected; new password KanRxCWedR8B must be accepted.
	if cOld, oldErr := dial(ln, "root", "oldpass123"); oldErr == nil {
		closeQuietly(cOld)
		t.Fatal("old password was still accepted after chpasswd")
	}
	c2, err := dial(ln, "root", "KanRxCWedR8B")
	if err != nil {
		t.Fatalf("new password KanRxCWedR8B rejected: %v", err)
	}

	// 3. Piped passwd updates the accepted password again.
	sess2, err := c2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess2.Run(`printf 'SecondPass99\nSecondPass99\n' | passwd`); err != nil {
		t.Fatalf("piped passwd exec: %v", err)
	}
	closeQuietly(sess2)
	closeQuietly(c2)

	if cPrev, prevErr := dial(ln, "root", "KanRxCWedR8B"); prevErr == nil {
		closeQuietly(cPrev)
		t.Fatal("previous password KanRxCWedR8B was still accepted after passwd")
	}
	c3, err := dial(ln, "root", "SecondPass99")
	if err != nil {
		t.Fatalf("updated password SecondPass99 rejected: %v", err)
	}
	closeQuietly(c3)

	// 4. Simulate server restart (fresh Holodeck over same SQLite DB): SecondPass99 persists.
	deck2 := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          owEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
	})
	ln2 := startServer(deck2)
	if cOld2, oldErr := dial(ln2, "root", "oldpass123"); oldErr == nil {
		closeQuietly(cOld2)
		t.Fatal("old password accepted after restart")
	}
	c4, err := dial(ln2, "root", "SecondPass99")
	if err != nil {
		t.Fatalf("updated password SecondPass99 rejected after restart: %v", err)
	}
	closeQuietly(c4)

	// 5. Persona rotation clears persisted password overrides.
	if _, _, err := st.SyncPersonaState(ctx, "plan9"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.LookupIPPassword(ctx, "198.51.100.42", "root"); err != nil || found {
		t.Errorf("LookupIPPassword after rotation = (%v, %v), want not found", found, err)
	}
}

func TestWindowsNetUserUpdatesAcceptedSSHPassword(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "win.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	winEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("windows11.New: %v", err)
	}
	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          winEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
	})
	sshState := newSSHPersonaState(winEnv)
	srv, err := buildSSHServerWithState(deck, sshState, filepath.Join(tmpDir, "ssh_host_rsa_key"))
	if err != nil {
		t.Fatalf("buildSSHServerWithState: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	dial := func(user, pass string) (*gossh.Client, error) {
		return ln.dialSSH(&gossh.ClientConfig{
			User:            user,
			Auth:            []gossh.AuthMethod{gossh.Password(pass)},
			HostKeyCallback: gossh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
	}

	c1, err := dial("Administrator", "InitialWin1")
	if err != nil {
		t.Fatalf("initial dial: %v", err)
	}
	sess, err := c1.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Run("net user Administrator NewWinPass99"); err != nil {
		t.Fatalf("net user exec: %v", err)
	}
	closeQuietly(sess)
	closeQuietly(c1)

	if cOld, oldErr := dial("Administrator", "InitialWin1"); oldErr == nil {
		closeQuietly(cOld)
		t.Fatal("old Windows password still accepted after net user")
	}
	c2, err := dial("Administrator", "NewWinPass99")
	if err != nil {
		t.Fatalf("new Windows password rejected after net user: %v", err)
	}
	closeQuietly(c2)
}

func newTestEd25519Signer(t *testing.T) (signer gossh.Signer, authorizedLine string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err = gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))
}

func TestPlantedAuthorizedKeysAllowSubsequentPubKeyLogin(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "keys.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	owEnv, err := openwrt.New(nil, openwrt.Config{})
	if err != nil {
		t.Fatalf("openwrt.New: %v", err)
	}
	if _, _, err := st.SyncPersonaState(ctx, "openwrt"); err != nil {
		t.Fatal(err)
	}

	startServer := func(deck *holodeck.Holodeck) *pipeListener {
		sshState := newSSHPersonaState(owEnv)
		srv, srvErr := buildSSHServerWithState(deck, sshState, filepath.Join(tmpDir, "ssh_host_rsa_key"))
		if srvErr != nil {
			t.Fatalf("buildSSHServerWithState: %v", srvErr)
		}
		ln := newPipeListener()
		go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
		t.Cleanup(func() { closeQuietly(srv) })
		return ln
	}

	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          owEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
	})
	ln := startServer(deck)

	signer1, pub1 := newTestEd25519Signer(t)
	signer2, pub2 := newTestEd25519Signer(t)
	signer3, _ := newTestEd25519Signer(t)

	dialKey := func(l *pipeListener, user string, s gossh.Signer) (*gossh.Client, error) {
		return l.dialSSH(&gossh.ClientConfig{
			User:            user,
			Auth:            []gossh.AuthMethod{gossh.PublicKeys(s)},
			HostKeyCallback: gossh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
	}

	// 1. Before planting any key, pubkey auth under AuthFirst must be rejected.
	if c, kErr := dialKey(ln, "root", signer1); kErr == nil {
		closeQuietly(c)
		t.Fatal("unplanted SSH key accepted before being added to authorized_keys")
	}

	// 2. Log in via password and run the exact real-world bot authorized_keys command.
	cPass, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("password dial: %v", err)
	}
	sess1, err := cPass.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	plantCmd := `cd ~; chattr -ia .ssh; lockr -ia .ssh; cd ~ && rm -rf .ssh && mkdir .ssh && echo "` +
		pub1 + ` mdrfckr">>.ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~`
	if err := sess1.Run(plantCmd); err != nil {
		t.Fatalf("plant authorized_keys command: %v", err)
	}
	closeQuietly(sess1)
	closeQuietly(cPass)

	// 3. Reconnect with planted key1 (no password!) -> accepted.
	cKey1, err := dialKey(ln, "root", signer1)
	if err != nil {
		t.Fatalf("planted key1 rejected: %v", err)
	}

	// Append a second key and verify both keys work while an unplanted key3 is rejected.
	sess2, err := cKey1.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess2.Run(`echo "` + pub2 + ` second-key" >> ~/.ssh/authorized_keys`); err != nil {
		t.Fatalf("append key2: %v", err)
	}
	closeQuietly(sess2)
	closeQuietly(cKey1)

	cKey2, err := dialKey(ln, "root", signer2)
	if err != nil {
		t.Fatalf("planted key2 rejected: %v", err)
	}
	closeQuietly(cKey2)

	if cBad, badErr := dialKey(ln, "root", signer3); badErr == nil {
		closeQuietly(cBad)
		t.Fatal("unplanted key3 accepted")
	}

	// 4. Simulate server restart (fresh Holodeck over same SQLite DB): planted keys persist.
	deck2 := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          owEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
	})
	ln2 := startServer(deck2)
	cRestart, err := dialKey(ln2, "root", signer1)
	if err != nil {
		t.Fatalf("planted key1 rejected after restart: %v", err)
	}
	closeQuietly(cRestart)

	// 5. Persona rotation clears planted keys so the new OS starts fresh.
	if _, _, err := st.SyncPersonaState(ctx, "plan9"); err != nil {
		t.Fatal(err)
	}
	deck2.SetEnv(owEnv)
	if cAfterRot, rotErr := dialKey(ln2, "root", signer1); rotErr == nil {
		closeQuietly(cAfterRot)
		t.Fatal("planted key1 still accepted after persona rotation")
	}
}

// TestAllUnixPersonasHavePasswd verifies that every UNIX/POSIX persona in
// allPersonas (plus hisilicon) ships a working passwd(1) in PATH that handles
// piped password changes and notifies the VFS overlay without returning 127.
// typedTTY is a terminal at which passwords are typed.
type typedTTY struct{ answers []string }

func (*typedTTY) ReadLine() (string, error) { return "", io.EOF }
func (*typedTTY) SetPrompt(string)          {}
func (t *typedTTY) ReadPassword(string) (string, error) {
	if len(t.answers) == 0 {
		return "", io.EOF
	}
	s := t.answers[0]
	t.answers = t.answers[1:]
	return s, nil
}

func TestAllUnixPersonasHavePasswd(t *testing.T) {
	// Their passwd reads only the terminal, so piped passwords never arrive.
	ttyOnly := map[string]bool{"solaris11": true, "irix": true, "unixware": true, "haiku": true, "unicos": true, "zos": true}
	// RACF asks every caller, even a superuser, for the current password.
	asksOld := map[string]bool{"zos": true}
	// Squashfs firmware personas mount / read-only, so passwd cannot rewrite /etc/passwd.
	readOnlyRoot := map[string]bool{"hisilicon-dvr": true, "hisilicon": true, "netlink-gpon": true}
	nonUnix := map[string]bool{
		"windows11":           true,
		"windows-xp":          true,
		"windows-server-2022": true,
		"windows-server-2025": true,
		"windows-311":         true,
		"windows-95":          true,
		"windows-nt-351":      true,
		"windows-nt-40":       true,
		"openvms":             true,
		"arcaos":              true,
		"plan9":               true,
		"inferno":             true,
		"multics":             true,
		"os400":               true, // PASE has no passwd: CL changes profiles (pkg/env/os400 tests it)
	}
	root := map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
	}
	solPersonas := testPersonas(t)

	check := func(t *testing.T, dist string, p env.Persona) {
		t.Helper()
		user := "root"
		if dist == "haiku" {
			user = "user"
		}
		usr, _ := p.LookupPersonaUser(user)
		var changedUser, changedPass string
		over := vfs.NewOverlay(nil)
		over.SetOnPasswordChange(func(u, pw string) { changedUser, changedPass = u, pw })
		fsys := &vfs.FS{Base: p.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
		initEnv := p.InitialEnv(usr.Name)
		sh := shell.New(fsys, 1200, usr.Home, initEnv)
		sh.Cmds = p.Commands()
		if bp, ok := p.(env.BashProvider); ok {
			sh.SetBash(bp.Bash(), initEnv["SHELL"])
		}
		var outBuf, errBuf bytes.Buffer
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &outBuf, &errBuf
		sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
			t.Errorf("%s: unexpected LLM fallback for %q", dist, proc.Path)
			return 127
		}

		// 1. Bare passwd with empty stdin must exist (never exit 127 / command not found).
		if rc := sh.RunCommand(t.Context(), "passwd"); rc == 127 {
			t.Fatalf("%s: passwd returned 127 (stdout=%q stderr=%q)", dist, outBuf.String(), errBuf.String())
		}

		// 2. Piped password change must succeed and notify the overlay.
		outBuf.Reset()
		errBuf.Reset()
		cmd := `printf 'NewPass99\nNewPass99\n' | passwd`
		switch {
		case dist == "redstar":
			cmd = `echo NewPass99 | passwd --stdin`
		case dist == "ultrix": // 4.3BSD has no printf
			cmd = `(echo NewPass99; echo NewPass99) | passwd`
		case user != "root":
			cmd = `printf 'OldPass1\nNewPass99\nNewPass99\n' | passwd`
		}
		if readOnlyRoot[dist] {
			if rc := sh.RunCommand(t.Context(), cmd); rc != 1 || !strings.Contains(errBuf.String(), "Read-only file system") {
				t.Fatalf("%s: %s => exit=%d stdout=%q stderr=%q, want exit 1 + Read-only file system", dist, cmd, rc, outBuf.String(), errBuf.String())
			}
			if changedUser != "" || changedPass != "" {
				t.Errorf("%s: read-only rootfs must not update password hook, got (%q, %q)", dist, changedUser, changedPass)
			}
			return
		}
		if ttyOnly[dist] {
			// These read passwords from /dev/tty alone, so they are typed.
			// Haiku's "user" is UID 0 and is not asked for the old one.
			answers := []string{"NewPass99", "NewPass99"}
			if asksOld[dist] {
				answers = append([]string{"OldPass1"}, answers...)
			}
			sh.TTY = &typedTTY{answers: answers}
			sh.Run(t.Context(), "passwd")
			if sh.Status != 0 {
				t.Fatalf("%s: passwd on a terminal => exit=%d stdout=%q stderr=%q", dist, sh.Status, outBuf.String(), errBuf.String())
			}
		} else if rc := sh.RunCommand(t.Context(), cmd); rc != 0 {
			t.Fatalf("%s: %s => exit=%d stdout=%q stderr=%q", dist, cmd, rc, outBuf.String(), errBuf.String())
		}
		// The hook names the account the shell runs as; holodeck maps logins to it.
		if changedUser != usr.Name || changedPass != "NewPass99" {
			t.Errorf("%s: password change hook = (%q, %q), want (%q, %q)", dist, changedUser, changedPass, usr.Name, "NewPass99")
		}
		if strings.Contains(errBuf.String(), "$1$") {
			t.Errorf("%s: passwd leaked hash prefix in stderr: %q", dist, errBuf.String())
		}
	}

	for _, dist := range allPersonas {
		if nonUnix[dist] {
			continue
		}
		t.Run(dist, func(t *testing.T) {
			var (
				p   env.Persona
				err error
			)
			if dist == "solaris11" {
				p = solPersonas["solaris11"]
			} else {
				p, err = loadSyntheticPersona(dist, nil)
				if p == nil && err == nil {
					p, err = buildTreePersona(dist, root, nil)
				}
			}
			if err != nil || p == nil {
				t.Fatalf("load persona %s: %v", dist, err)
			}
			check(t, dist, p)
		})
	}

	t.Run("hisilicon", func(t *testing.T) {
		p, err := hisilicon.New(nil, hisilicon.Config{})
		if err != nil {
			t.Fatalf("hisilicon.New: %v", err)
		}
		check(t, "hisilicon", p)
	})
}
