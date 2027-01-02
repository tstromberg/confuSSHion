package kubeapi

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Cluster addresses k3s uses unless told otherwise.
const (
	// ServiceIP is the API server's address among the cluster's services.
	ServiceIP = "10.43.0.1"
	issuer    = "https://kubernetes.default.svc.cluster.local"
)

// keyring holds the cluster's certificates and keys. They all derive from
// one secret, so a sensor that keeps the secret presents the same ones after
// a restart, as a server does, while knowing the source and the host name
// is not enough to forge them.
type keyring struct {
	signing   func() (*rsa.PrivateKey, error) // signs service account tokens
	serverCA  *identity
	clientCA  *identity
	headerCA  *identity
	apiserver *identity
	kubelet   *identity
	clients   map[string]*identity // by file name, such as client-admin
	secret    []byte
}

// identity is a certificate with its key.
type identity struct {
	cert *x509.Certificate
	key  crypto.Signer // ECDSA's or RSA's
}

func (id *identity) pem() string { return encodePEM("CERTIFICATE", id.cert.Raw) }

func (id *identity) keyPEM() string {
	switch key := id.key.(type) {
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return "" // not for a P-256 key
		}
		return encodePEM("EC PRIVATE KEY", der)
	case *rsa.PrivateKey:
		return encodePEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	default:
		return ""
	}
}

// clientNames are the client certificates a k3s server issues itself.
var clientNames = []struct{ file, cn, org string }{
	{"client-admin", "system:admin", "system:masters"},
	{"client-supervisor", "system:k3s-supervisor", "system:masters"},
	{"client-controller", "system:kube-controller-manager", ""},
	{"client-scheduler", "system:kube-scheduler", ""},
	{"client-kube-apiserver", "system:apiserver", "system:masters"},
	{"client-k3s-cloud-controller", "k3s-cloud-controller-manager", ""},
	{"client-kube-proxy", "system:kube-proxy", ""},
	{"client-k3s-controller", "system:k3s-controller", ""},
}

// newKeyring derives the cluster's keys from secret.
func (a *App) newKeyring(secret []byte) (*keyring, error) {
	k := &keyring{secret: secret, clients: map[string]*identity{}}
	k.signing = sync.OnceValues(func() (*rsa.PrivateKey, error) { return k.rsaKey("service") })
	if a.EKS != nil {
		return k, a.eksKeyring(k)
	}
	began := a.Installed.Add(-time.Hour).UTC().Truncate(time.Second)
	unix := strconv.FormatInt(a.Installed.Unix(), 10)
	var err error
	issue := func(label string, tmpl *x509.Certificate, ca *identity) *identity {
		if err != nil {
			return nil
		}
		var id *identity
		if id, err = k.issue(label, tmpl, ca); err != nil {
			err = fmt.Errorf("%s certificate: %w", label, err)
		}
		return id
	}
	authority := func(name string) *identity {
		return issue(name, &x509.Certificate{
			SerialNumber: new(big.Int), Subject: pkix.Name{CommonName: "k3s-" + name + "@" + unix},
			NotBefore: began, NotAfter: began.AddDate(0, 0, 3650), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		}, nil)
	}
	k.serverCA, k.clientCA, k.headerCA = authority("server-ca"), authority("client-ca"), authority("request-header-ca")
	leaf := func(name pkix.Name, use x509.ExtKeyUsage) *x509.Certificate {
		return &x509.Certificate{
			Subject: name, NotBefore: began, NotAfter: began.AddDate(1, 0, 0),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{use},
		}
	}
	serving := func(name pkix.Name, dns []string, ips ...string) *x509.Certificate {
		c := leaf(name, x509.ExtKeyUsageServerAuth)
		c.DNSNames = slices.Concat(dns, []string{a.Hostname, "localhost"})
		slices.Sort(c.DNSNames)
		for _, ip := range append(ips, "127.0.0.1", a.IP, "::1") {
			if addr, perr := netip.ParseAddr(ip); perr == nil {
				c.IPAddresses = append(c.IPAddresses, net.IP(addr.AsSlice()))
			}
		}
		return c
	}
	k.apiserver = issue("apiserver", serving(pkix.Name{CommonName: "k3s", Organization: []string{"k3s"}}, []string{
		"kubernetes", "kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local",
	}, ServiceIP), k.serverCA)
	k.kubelet = issue("kubelet", serving(pkix.Name{CommonName: a.Hostname}, nil), k.serverCA)
	client := func(file, cn, org string, ca *identity) {
		name := pkix.Name{CommonName: cn}
		if org != "" {
			name.Organization = []string{org}
		}
		k.clients[file] = issue(file, leaf(name, x509.ExtKeyUsageClientAuth), ca)
	}
	for _, c := range clientNames {
		client(c.file, c.cn, c.org, k.clientCA)
	}
	client("client-kubelet", "system:node:"+a.Hostname, "system:nodes", k.clientCA)
	client("client-auth-proxy", "system:auth-proxy", "", k.headerCA)
	if err != nil {
		return nil, err
	}
	return k, nil
}

// derive returns n bytes that depend on the secret and label.
func (k *keyring) derive(label string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, k.secret, nil, "k3s "+label, n)
}

// issue makes a certificate for a key derived from label, signed by ca, or
// by itself when ca is nil.
func (k *keyring) issue(label string, tmpl *x509.Certificate, ca *identity) (*identity, error) {
	key, err := k.ecKey(label)
	if err != nil {
		return nil, err
	}
	return k.certify(label, tmpl, ca, key)
}

// ecKey derives a P-256 key.
func (k *keyring) ecKey(label string) (*ecdsa.PrivateKey, error) {
	var key *ecdsa.PrivateKey
	for i := 0; key == nil; i++ {
		raw, err := k.derive("key "+label+" "+strconv.Itoa(i), 32)
		if err != nil {
			return nil, err
		}
		// About one value in 2^32 is not a valid P-256 key.
		if key, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), raw); err != nil && i > 8 {
			return nil, err
		}
	}
	return key, nil
}

// certify makes a certificate for key, as issue does.
func (k *keyring) certify(label string, tmpl *x509.Certificate, ca *identity, key crypto.Signer) (*identity, error) {
	signer := &identity{cert: tmpl, key: key}
	if ca != nil {
		raw, err := k.derive("serial "+label, 8)
		if err != nil {
			return nil, err
		}
		tmpl.SerialNumber = new(big.Int).SetUint64(binary.BigEndian.Uint64(raw) >> 1)
		signer = ca
	}
	// Without a source of randomness, ECDSA signatures are deterministic.
	der, err := x509.CreateCertificate(nil, tmpl, signer.cert, key.Public(), signer.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &identity{cert: cert, key: key}, nil
}

// rsaKey derives an RSA key. That of "service" signs service accounts' tokens.
func (k *keyring) rsaKey(name string) (*rsa.PrivateKey, error) {
	prime := func(label string) (*big.Int, error) {
		raw, err := k.derive(label, 128)
		if err != nil {
			return nil, err
		}
		raw[0] |= 0xc0 // so that the product has 2048 bits
		raw[127] |= 1
		p, two, e := new(big.Int).SetBytes(raw), big.NewInt(2), big.NewInt(65537)
		for !p.ProbablyPrime(20) || new(big.Int).Mod(new(big.Int).Sub(p, big.NewInt(1)), e).Sign() == 0 {
			p.Add(p, two)
		}
		return p, nil
	}
	p, err := prime(name + " p")
	if err != nil {
		return nil, err
	}
	q, err := prime(name + " q")
	if err != nil {
		return nil, err
	}
	one := big.NewInt(1)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	key := &rsa.PrivateKey{
		N: new(big.Int).Mul(p, q), E: 65537,
		D:      new(big.Int).ModInverse(big.NewInt(65537), phi),
		Primes: []*big.Int{p, q},
	}
	key.Precompute()
	return key, key.Validate()
}

// keyID names the signing key as the API server does.
func keyID(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// TLSConfig returns what the server on port presents, which differs between
// the API server and the kubelet.
func (a *App) TLSConfig(port int) *tls.Config {
	a.mu.Lock()
	keys := a.keys
	a.mu.Unlock()
	leaf, chain := keys.apiserver, [][]byte{keys.apiserver.cert.Raw, keys.serverCA.cert.Raw}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, ClientAuth: tls.RequestClientCert}
	if port == KubeletPort {
		leaf, chain = keys.kubelet, [][]byte{keys.kubelet.cert.Raw, keys.serverCA.cert.Raw}
		cfg.ClientCAs = x509.NewCertPool() // only here are the accepted authorities named
		cfg.ClientCAs.AddCert(keys.clientCA.cert)
	}
	if a.EKS != nil {
		chain = chain[:1] // neither sends its authority
	}
	cfg.Certificates = []tls.Certificate{{Certificate: chain, PrivateKey: leaf.key, Leaf: leaf.cert}}
	return cfg
}

// user is who a request comes from.
type user struct {
	name   string
	uid    string
	cred   string // the credential's ID, for SelfSubjectReview
	groups []string
}

var anonymous = &user{name: "system:anonymous", groups: []string{"system:unauthenticated"}}

// adminCert is the certificate in k3s's own kubeconfig.
func (a *App) adminCert() *x509.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys.clients["client-admin"].cert
}

func certUser(c *x509.Certificate) *user {
	sum := sha256.Sum256(c.Raw)
	return &user{
		name: c.Subject.CommonName, cred: "X509SHA256=" + hex.EncodeToString(sum[:]),
		groups: append(slices.Clone(c.Subject.Organization), "system:authenticated"),
	}
}

// checkCert returns the user a client certificate names, if the cluster
// issued it.
func (k *keyring) checkCert(chain []*x509.Certificate, now time.Time) (*user, bool) {
	pool := x509.NewCertPool()
	pool.AddCert(k.clientCA.cert)
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, false
	}
	return certUser(chain[0]), true
}

// claims are those of a service account token.
type claims struct {
	Audience   []string `json:"aud"`
	Expiry     int64    `json:"exp"`
	IssuedAt   int64    `json:"iat"`
	Issuer     string   `json:"iss"`
	ID         string   `json:"jti"`
	Kubernetes struct {
		Namespace string    `json:"namespace"`
		Node      *boundRef `json:"node,omitempty"`
		Pod       *boundRef `json:"pod,omitempty"`
		Account   boundRef  `json:"serviceaccount"`
		WarnAfter int64     `json:"warnafter,omitempty"`
	} `json:"kubernetes.io"`
	NotBefore int64  `json:"nbf"`
	Subject   string `json:"sub"`
}

type boundRef struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// token signs c as the API server does.
func (k *keyring) token(c *claims) (string, error) {
	key, err := k.signing()
	if err != nil {
		return "", err
	}
	kid, err := keyID(&key.PublicKey)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	text := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"`+kid+`"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// checkToken returns the claims of a service account token the cluster
// signed that is still valid.
func (k *keyring) checkToken(text string, now time.Time) (*claims, bool) {
	i := strings.LastIndexByte(text, '.')
	if i < 0 || strings.Count(text, ".") != 2 {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(text[i+1:])
	if err != nil {
		return nil, false
	}
	key, err := k.signing()
	if err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(text[:i]))
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return nil, false
	}
	_, payload, _ := strings.Cut(text[:i], ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	var c claims
	if json.NewDecoder(bytes.NewReader(raw)).Decode(&c) != nil || now.Unix() >= c.Expiry || now.Unix() < c.NotBefore {
		return nil, false
	}
	return &c, true
}

// clusterToken is the secret agents join with, as the token file has it.
func (k *keyring) clusterToken() string {
	sum := sha256.Sum256([]byte(k.serverCA.pem()))
	return "K10" + hex.EncodeToString(sum[:]) + "::server:" + k.password("server token")
}

// password returns 32 hex digits that depend on the secret and label.
func (k *keyring) password(label string) string {
	raw, err := k.derive(label, 16)
	if err != nil {
		return strings.Repeat("0", 32) // not for so short a key
	}
	return hex.EncodeToString(raw)
}

// kubeconfig is k3s.yaml, whose credentials are cluster-admin's.
func (k *keyring) kubeconfig() string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	c := k.clients["client-admin"]
	return "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + b64(k.serverCA.pem()) +
		"\n    server: https://127.0.0.1:6443\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\n" +
		"current-context: default\nkind: Config\nusers:\n- name: default\n  user:\n    client-certificate-data: " +
		b64(c.pem()+k.clientCA.pem()) + "\n    client-key-data: " + b64(c.keyPEM()) + "\n"
}
