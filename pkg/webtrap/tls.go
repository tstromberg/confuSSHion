package webtrap

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // keytool's subject key identifier is a SHA-1 of the key
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"time"
)

// KeytoolCertificate returns the certificate stored at path, creating it the
// first time. It is the self-signed certificate `keytool -genkeypair -keyalg
// RSA -keysize 2048 -validity 3650` makes when only the name is answered, as
// an admin setting up Jetty's TLS would: RSA, SHA256withRSA, every other
// name field "Unknown", a 64-bit serial, and only a subject key identifier.
// It is kept on disk so the decoy presents the same certificate across
// restarts, as a real server does.
func KeytoolCertificate(path, hostname string, notBefore time.Time) (*tls.Certificate, error) {
	if raw, err := os.ReadFile(path); err == nil {
		cert, err := tls.X509KeyPair(raw, raw)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		return &cert, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(pub, &spki); err != nil {
		return nil, err
	}
	skid := sha1.Sum(spki.PublicKey.Bytes) //nolint:gosec // identifier, not a signature
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	name := pkix.Name{
		CommonName:         hostname,
		OrganizationalUnit: []string{"Unknown"},
		Organization:       []string{"Unknown"},
		Locality:           []string{"Unknown"},
		Province:           []string{"Unknown"},
		Country:            []string{"Unknown"},
	}
	notBefore = notBefore.UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		Subject:            name,
		Issuer:             name,
		NotBefore:          notBefore,
		NotAfter:           notBefore.AddDate(0, 0, 3650),
		SubjectKeyId:       skid[:],
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(out, out)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}
