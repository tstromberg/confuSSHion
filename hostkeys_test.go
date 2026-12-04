package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestLoadOrCreateHostKeysPersistenceAndVerify(t *testing.T) {
	dir := t.TempDir()
	rsaPath := filepath.Join(dir, "ssh_host_rsa_key")

	keys1, err := loadOrCreateHostKeys(rsaPath, false)
	if err != nil {
		t.Fatalf("first loadOrCreateHostKeys(modern) error = %v", err)
	}
	wantAlgos := []string{
		gossh.KeyAlgoED25519,
		gossh.KeyAlgoECDSA256,
		gossh.KeyAlgoRSA,
		keyAlgoDSS,
	}
	if len(keys1) != len(wantAlgos) {
		t.Fatalf("modern key count = %d, want %d", len(keys1), len(wantAlgos))
	}

	msg := []byte("confusshion host key verification payload")
	for i, hk := range keys1 {
		if got := hk.Signer.PublicKey().Type(); got != wantAlgos[i] {
			t.Errorf("key[%d] type = %q, want %q", i, got, wantAlgos[i])
		}
		info, statErr := os.Stat(hk.Path)
		if statErr != nil {
			t.Fatalf("stat %s: %v", hk.Path, statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s perm = %o, want 0600", hk.Path, perm)
		}
		sig, signErr := hk.Signer.Sign(rand.Reader, msg)
		if signErr != nil {
			t.Fatalf("sign with %s: %v", hk.Signer.PublicKey().Type(), signErr)
		}
		if verifyErr := hk.Signer.PublicKey().Verify(msg, sig); verifyErr != nil {
			t.Errorf("verify with %s: %v", hk.Signer.PublicKey().Type(), verifyErr)
		}
	}

	keys2, err := loadOrCreateHostKeys(rsaPath, false)
	if err != nil {
		t.Fatalf("second loadOrCreateHostKeys(modern) error = %v", err)
	}
	for i := range keys1 {
		fp1 := gossh.FingerprintSHA256(keys1[i].Signer.PublicKey())
		fp2 := gossh.FingerprintSHA256(keys2[i].Signer.PublicKey())
		if fp1 != fp2 {
			t.Errorf("key[%d] fingerprint changed across reload: %s != %s", i, fp1, fp2)
		}
	}

	// Legacy Solaris Sun_SSH_2.2 uses RSA + DSA.
	solDir := t.TempDir()
	solKeys, err := loadOrCreateHostKeys(filepath.Join(solDir, "ssh_host_rsa_key"), true)
	if err != nil {
		t.Fatalf("loadOrCreateHostKeys(solaris) error = %v", err)
	}
	if len(solKeys) != 2 ||
		solKeys[0].Signer.PublicKey().Type() != gossh.KeyAlgoRSA ||
		solKeys[1].Signer.PublicKey().Type() != keyAlgoDSS {
		t.Fatalf("unexpected solaris key set: %+v", solKeys)
	}
}

func startHostKeyTestServer(serverCfg *gossh.ServerConfig) (clientConn net.Conn, serverErrCh <-chan error) {
	cAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 47074}
	sAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}
	cConn, sConn := newBufferedPipe(cAddr, sAddr)
	errCh := make(chan error, 1)
	go func() {
		conn, _, _, sErr := gossh.NewServerConn(sConn, serverCfg)
		if conn != nil {
			if closeErr := conn.Close(); closeErr != nil {
				sErr = closeErr
			}
		}
		errCh <- sErr
	}()
	return cConn, errCh
}

func TestHostKeysNegotiateModernAlgorithms(t *testing.T) {
	keys, err := loadOrCreateHostKeys(filepath.Join(t.TempDir(), "ssh_host_rsa_key"), false)
	if err != nil {
		t.Fatalf("loadOrCreateHostKeys: %v", err)
	}

	for _, algo := range []string{gossh.KeyAlgoED25519, gossh.KeyAlgoECDSA256, gossh.KeyAlgoRSASHA256} {
		t.Run(algo, func(t *testing.T) {
			serverCfg := &gossh.ServerConfig{NoClientAuth: true}
			for _, hk := range keys {
				serverCfg.AddHostKey(hk.Signer)
			}
			cConn, serverErrCh := startHostKeyTestServer(serverCfg)

			clientCfg := &gossh.ClientConfig{
				User:              "root",
				HostKeyAlgorithms: []string{algo},
				HostKeyCallback:   gossh.InsecureIgnoreHostKey(),
			}
			cc, _, _, cErr := gossh.NewClientConn(cConn, "test", clientCfg)
			if cErr != nil {
				t.Fatalf("client handshake with %s failed: %v", algo, cErr)
			}
			if closeErr := cc.Close(); closeErr != nil {
				t.Errorf("close client: %v", closeErr)
			}
			if sErr := <-serverErrCh; sErr != nil {
				t.Fatalf("server handshake with %s failed: %v", algo, sErr)
			}
		})
	}
}

// TestHostKeysNegotiateDSSOnlyClient reproduces a legacy scanner offering only
// ["ssh-dss", "ssh-dss-cert-v01@openssh.com"] and verifies the server's
// RFC 4253 Section 6.6 ssh-dss KEXDH_REPLY key and signature end-to-end.
func TestHostKeysNegotiateDSSOnlyClient(t *testing.T) {
	for _, tc := range []struct {
		name         string
		legacySunSSH bool
	}{
		{name: "modern-debian", legacySunSSH: false},
		{name: "legacy-solaris", legacySunSSH: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyDSSHandshake(t, tc.legacySunSSH)
		})
	}
}

func verifyDSSHandshake(t *testing.T, legacySunSSH bool) {
	t.Helper()
	keys, err := loadOrCreateHostKeys(filepath.Join(t.TempDir(), "ssh_host_rsa_key"), legacySunSSH)
	if err != nil {
		t.Fatalf("loadOrCreateHostKeys: %v", err)
	}
	var dssKey gossh.PublicKey
	serverCfg := &gossh.ServerConfig{NoClientAuth: true}
	serverCfg.KeyExchanges = []string{gossh.InsecureKeyExchangeDH14SHA1}
	for _, hk := range keys {
		serverCfg.AddHostKey(hk.Signer)
		if hk.Signer.PublicKey().Type() == keyAlgoDSS {
			dssKey = hk.Signer.PublicKey()
		}
	}
	if dssKey == nil {
		t.Fatal("missing ssh-dss host key")
	}

	cConn, serverErrCh := startHostKeyTestServer(serverCfg)
	defer func() {
		_ = cConn.Close() //nolint:errcheck // best-effort cleanup after early test teardown
	}()

	// 1. Exchange SSH version banners.
	clientVer := "SSH-2.0-DSSProbe_1.0"
	if _, err := io.WriteString(cConn, clientVer+"\r\n"); err != nil {
		t.Fatalf("write client version: %v", err)
	}
	br := bufio.NewReader(cConn)
	serverVerLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read server version: %v", err)
	}
	serverVer := strings.TrimRight(serverVerLine, "\r\n")

	// 2. Read server SSH_MSG_KEXINIT (20).
	serverKexInit, err := readUnencryptedSSHPacket(br)
	if err != nil {
		t.Fatalf("read server KEXINIT: %v", err)
	}
	if len(serverKexInit) == 0 || serverKexInit[0] != 20 {
		t.Fatalf("expected KEXINIT (20), got %v", serverKexInit[:min(4, len(serverKexInit))])
	}

	// 3. Send client SSH_MSG_KEXINIT offering ONLY ssh-dss.
	clientKexInit := buildDSSOnlyKexInit()
	if err := writeUnencryptedSSHPacket(cConn, clientKexInit); err != nil {
		t.Fatalf("write client KEXINIT: %v", err)
	}

	// 4. Send SSH_MSG_KEXDH_INIT (30) with e = 2^x mod p (RFC 3526 group 14).
	p14 := dhGroup14Prime()
	g := big.NewInt(2)
	x := big.NewInt(0x123456789)
	e := new(big.Int).Exp(g, x, p14)
	kexDHInit := append([]byte{30}, gossh.Marshal(struct{ E *big.Int }{E: e})...)
	if err := writeUnencryptedSSHPacket(cConn, kexDHInit); err != nil {
		t.Fatalf("write KEXDH_INIT: %v", err)
	}

	// 5. Read SSH_MSG_KEXDH_REPLY (31).
	reply, err := readUnencryptedSSHPacket(br)
	if err != nil {
		t.Fatalf("read KEXDH_REPLY (server err=%v): %v", <-serverErrCh, err)
	}
	if len(reply) == 0 || reply[0] != 31 {
		t.Fatalf("expected KEXDH_REPLY (31), got %d", reply[0])
	}
	var parsed struct {
		HostKey   []byte
		F         *big.Int
		Signature []byte
	}
	if err := gossh.Unmarshal(reply[1:], &parsed); err != nil {
		t.Fatalf("unmarshal KEXDH_REPLY: %v", err)
	}
	if !bytes.Equal(parsed.HostKey, dssKey.Marshal()) {
		t.Fatalf("returned host key blob mismatch")
	}

	// 6. Compute RFC 4253 exchange hash and verify the ssh-dss signature.
	kShared := new(big.Int).Exp(parsed.F, x, p14)
	hInput := gossh.Marshal(struct {
		VC string
		VS string
		IC []byte
		IS []byte
		KS []byte
		E  *big.Int
		F  *big.Int
		K  *big.Int
	}{
		VC: clientVer,
		VS: serverVer,
		IC: clientKexInit,
		IS: serverKexInit,
		KS: parsed.HostKey,
		E:  e,
		F:  parsed.F,
		K:  kShared,
	})
	exchangeHash := sha1.Sum(hInput)

	var sig gossh.Signature
	if err := gossh.Unmarshal(parsed.Signature, &sig); err != nil {
		t.Fatalf("unmarshal ssh-dss signature: %v", err)
	}
	if sig.Format != keyAlgoDSS {
		t.Fatalf("signature format = %q, want %q", sig.Format, keyAlgoDSS)
	}
	if err := dssKey.Verify(exchangeHash[:], &sig); err != nil {
		t.Fatalf("verify server ssh-dss KEX signature failed: %v", err)
	}

	// Close cleanly after verifying KEX succeeded; server exits with EOF.
	if err := cConn.Close(); err != nil {
		t.Errorf("close client conn: %v", err)
	}
	if sErr := <-serverErrCh; sErr == nil {
		t.Log("server completed cleanly")
	}
}

func buildDSSOnlyKexInit() []byte {
	type kexInitPayload struct {
		Cookie              [16]byte
		KexAlgos            []string
		ServerHostKeyAlgos  []string
		CiphersClientServer []string
		CiphersServerClient []string
		MACsClientServer    []string
		MACsServerClient    []string
		CompClientServer    []string
		CompServerClient    []string
		LangClientServer    []string
		LangServerClient    []string
		FirstKexFollows     bool
		Reserved            uint32
	}
	return append([]byte{20}, gossh.Marshal(kexInitPayload{
		KexAlgos:            []string{gossh.InsecureKeyExchangeDH14SHA1},
		ServerHostKeyAlgos:  []string{"ssh-dss", "ssh-dss-cert-v01@openssh.com"},
		CiphersClientServer: []string{gossh.CipherAES128CTR},
		CiphersServerClient: []string{gossh.CipherAES128CTR},
		MACsClientServer:    []string{gossh.HMACSHA256},
		MACsServerClient:    []string{gossh.HMACSHA256},
		CompClientServer:    []string{"none"},
		CompServerClient:    []string{"none"},
	})...)
}

func dhGroup14Prime() *big.Int {
	p14, _ := new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	return p14
}

func readUnencryptedSSHPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	padLen := int(hdr[4])
	body := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-padLen], nil
}

func writeUnencryptedSSHPacket(w io.Writer, payload []byte) error {
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	pkt := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(pkt[:4], pktLen)
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	_, err := w.Write(pkt)
	return err
}
