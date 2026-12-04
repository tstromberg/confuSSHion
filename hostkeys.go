package main

import (
	"crypto/dsa" //nolint:staticcheck // RFC 4253 Section 6.6 ssh-dss host key for legacy SSH scanners/Solaris 11.2
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RFC 4253 Section 6.6 mandates SHA-1 for ssh-dss signatures
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

const (
	keyAlgoDSS   = "ssh-dss"
	dssSigLen    = 40
	dssIntLen    = 20
	dsaPEMHeader = "DSA PRIVATE KEY"
)

type loadedHostKey struct {
	Signer ssh.Signer
	Path   string
}

// loadOrCreateHostKeys loads or creates a persistent set of SSH host keys
// stored alongside rsaKeyPath so restarts preserve host key fingerprints.
// Modern OpenSSH personas offer ed25519, ecdsa-p256, rsa, and a fallback
// ssh-dss key (for legacy scanners/bots that only negotiate ssh-dss).
// Legacy Solaris Sun_SSH_2.2 personas offer rsa and ssh-dss, matching
// Solaris 11.2 defaults.
func loadOrCreateHostKeys(rsaKeyPath string, legacySunSSH bool) ([]loadedHostKey, error) {
	dir := filepath.Dir(filepath.Clean(rsaKeyPath))
	type spec struct {
		load func(string) (gossh.Signer, error)
		path string
	}
	var specs []spec
	if !legacySunSSH {
		specs = []spec{
			{path: filepath.Join(dir, "ssh_host_ed25519_key"), load: loadOrCreateEd25519HostKey},
			{path: filepath.Join(dir, "ssh_host_ecdsa_key"), load: loadOrCreateECDSAHostKey},
			{path: rsaKeyPath, load: loadOrCreateHostKey},
			{path: filepath.Join(dir, "ssh_host_dsa_key"), load: loadOrCreateDSAHostKey},
		}
	} else {
		specs = []spec{
			{path: rsaKeyPath, load: loadOrCreateHostKey},
			{path: filepath.Join(dir, "ssh_host_dsa_key"), load: loadOrCreateDSAHostKey},
		}
	}

	keys := make([]loadedHostKey, 0, len(specs))
	for _, s := range specs {
		signer, err := s.load(s.path)
		if err != nil {
			return nil, fmt.Errorf("host key %q: %w", s.path, err)
		}
		keys = append(keys, loadedHostKey{Path: s.path, Signer: signer})
	}
	return keys, nil
}

// loadOrCreateHostKey loads an existing PEM SSH host key or generates and
// persists a 2048-bit RSA key (matching Solaris 11.2 Sun_SSH_2.2 defaults) so
// the host key fingerprint stays stable across restarts.
func loadOrCreateHostKey(keyPath string) (gossh.Signer, error) {
	cleaned := filepath.Clean(keyPath)
	raw, err := os.ReadFile(cleaned)
	if err == nil {
		return gossh.ParsePrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := writeHostKeyFile(cleaned, pemBytes); err != nil {
		return nil, err
	}
	return gossh.NewSignerFromKey(key)
}

func loadOrCreateEd25519HostKey(keyPath string) (gossh.Signer, error) {
	cleaned := filepath.Clean(keyPath)
	raw, err := os.ReadFile(cleaned)
	if err == nil {
		return gossh.ParsePrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ed25519 host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	if err := writeHostKeyFile(cleaned, pemBytes); err != nil {
		return nil, err
	}
	return gossh.NewSignerFromKey(priv)
}

func loadOrCreateECDSAHostKey(keyPath string) (gossh.Signer, error) {
	cleaned := filepath.Clean(keyPath)
	raw, err := os.ReadFile(cleaned)
	if err == nil {
		return gossh.ParsePrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ecdsa host key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ecdsa host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	})
	if err := writeHostKeyFile(cleaned, pemBytes); err != nil {
		return nil, err
	}
	return gossh.NewSignerFromKey(priv)
}

func writeHostKeyFile(cleaned string, pemBytes []byte) error {
	if err := os.MkdirAll(filepath.Dir(cleaned), 0o700); err != nil {
		return fmt.Errorf("create host key dir: %w", err)
	}
	if err := os.WriteFile(cleaned, pemBytes, 0o600); err != nil {
		return fmt.Errorf("write host key: %w", err)
	}
	return nil
}

// asn1DSAPrivateKey matches the OpenSSL / OpenSSH PEM "DSA PRIVATE KEY" layout.
type asn1DSAPrivateKey struct { //nolint:govet // field order is fixed by ASN.1 DER schema
	Version int
	P       *big.Int
	Q       *big.Int
	G       *big.Int
	Y       *big.Int
	X       *big.Int
}

// loadOrCreateDSAHostKey loads or generates a persistent 1024-bit ssh-dss host
// key (RFC 4253 Section 6.6, L=1024 N=160) so legacy SSH scanners/clients that
// only offer ssh-dss can complete key exchange against the honeypot.
func loadOrCreateDSAHostKey(keyPath string) (gossh.Signer, error) {
	cleaned := filepath.Clean(keyPath)
	raw, err := os.ReadFile(cleaned)
	if err == nil {
		return parseDSAPrivateKeyPEM(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	var priv dsa.PrivateKey
	if err := dsa.GenerateParameters(&priv.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		return nil, fmt.Errorf("generate dsa parameters: %w", err)
	}
	if err := dsa.GenerateKey(&priv, rand.Reader); err != nil {
		return nil, fmt.Errorf("generate dsa host key: %w", err)
	}

	der, err := asn1.Marshal(asn1DSAPrivateKey{
		Version: 0,
		P:       priv.P,
		Q:       priv.Q,
		G:       priv.G,
		Y:       priv.Y,
		X:       priv.X,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal dsa host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  dsaPEMHeader,
		Bytes: der,
	})
	if err := writeHostKeyFile(cleaned, pemBytes); err != nil {
		return nil, err
	}
	return &dsaSigner{priv: &priv}, nil
}

func parseDSAPrivateKeyPEM(raw []byte) (gossh.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != dsaPEMHeader {
		return nil, errors.New("invalid DSA PEM private key")
	}
	var k asn1DSAPrivateKey
	rest, err := asn1.Unmarshal(block.Bytes, &k)
	if err != nil {
		return nil, fmt.Errorf("parse dsa private key: %w", err)
	}
	if len(rest) != 0 || k.P == nil || k.Q == nil || k.G == nil || k.Y == nil || k.X == nil {
		return nil, errors.New("malformed dsa private key")
	}
	priv := &dsa.PrivateKey{X: k.X}
	priv.P = k.P
	priv.Q = k.Q
	priv.G = k.G
	priv.Y = k.Y
	return &dsaSigner{priv: priv}, nil
}

// dsaSigner implements gossh.Signer for RFC 4253 Section 6.6 ssh-dss host keys,
// which golang.org/x/crypto/ssh no longer builds in by default.
type dsaSigner struct {
	priv *dsa.PrivateKey
}

func (s *dsaSigner) PublicKey() gossh.PublicKey {
	return &dsaPublicKey{pub: &s.priv.PublicKey}
}

func (s *dsaSigner) Sign(rng io.Reader, data []byte) (*gossh.Signature, error) {
	if rng == nil {
		rng = rand.Reader
	}
	digest := sha1.Sum(data) //nolint:gosec // RFC 4253 Section 6.6 requires SHA-1 for ssh-dss
	r, sigS, err := dsa.Sign(rng, s.priv, digest[:])
	if err != nil {
		return nil, err
	}
	if r.Sign() < 0 || sigS.Sign() < 0 || r.BitLen() > dssIntLen*8 || sigS.BitLen() > dssIntLen*8 {
		return nil, errors.New("dsa signature component out of 160-bit range")
	}
	blob := make([]byte, dssSigLen)
	r.FillBytes(blob[:dssIntLen])
	sigS.FillBytes(blob[dssIntLen:])
	return &gossh.Signature{
		Format: keyAlgoDSS,
		Blob:   blob,
	}, nil
}

type dsaPublicKey struct {
	pub *dsa.PublicKey
}

func (*dsaPublicKey) Type() string {
	return keyAlgoDSS
}

type sshDSSWirePublicKey struct { //nolint:govet // field order is fixed by RFC 4253 Section 6.6
	Name string
	P    *big.Int
	Q    *big.Int
	G    *big.Int
	Y    *big.Int
}

func (k *dsaPublicKey) Marshal() []byte {
	return gossh.Marshal(sshDSSWirePublicKey{
		Name: keyAlgoDSS,
		P:    k.pub.P,
		Q:    k.pub.Q,
		G:    k.pub.G,
		Y:    k.pub.Y,
	})
}

func (k *dsaPublicKey) Verify(data []byte, sig *gossh.Signature) error {
	if sig == nil || sig.Format != keyAlgoDSS {
		return fmt.Errorf("ssh: unsupported dsa signature format %q", sig.Format)
	}
	if len(sig.Blob) != dssSigLen {
		return fmt.Errorf("ssh: invalid dsa signature length %d", len(sig.Blob))
	}
	r := new(big.Int).SetBytes(sig.Blob[:dssIntLen])
	s := new(big.Int).SetBytes(sig.Blob[dssIntLen:])
	digest := sha1.Sum(data) //nolint:gosec // RFC 4253 Section 6.6 requires SHA-1 for ssh-dss
	if !dsa.Verify(k.pub, digest[:], r, s) {
		return errors.New("ssh: dsa signature verification failed")
	}
	return nil
}
