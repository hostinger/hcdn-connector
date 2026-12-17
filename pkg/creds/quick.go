package creds

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultQuickLifetime is the validity window (NotAfter - NotBefore) of
	// a quick leaf unless the caller asks for another.
	DefaultQuickLifetime = 24 * time.Hour
	// MinQuickLifetime and MaxQuickLifetime bound the window a caller may ask
	// for. An edge may allow less: tunneld refuses a window longer than its
	// quick.max_lifetime_secs.
	MinQuickLifetime = time.Hour
	MaxQuickLifetime = 7 * 24 * time.Hour
	// QuickLifetime is DefaultQuickLifetime under its earlier name.
	//
	// Deprecated: use DefaultQuickLifetime.
	QuickLifetime = DefaultQuickLifetime
	quickBackdate = 5 * time.Minute
)

// KeyType is the key algorithm of a quick leaf.
type KeyType string

const (
	// KeyP256 is ECDSA P-256, which every edge accepts. The default.
	KeyP256 KeyType = "p256"
	// KeyMLDSA65 is ML-DSA-65 (FIPS 204), a post-quantum signature. An older
	// edge refuses it in the TLS handshake.
	KeyMLDSA65 KeyType = "ml-dsa-65"
)

// generate returns a new key and its PEM. P-256 keeps the SEC 1 form that
// earlier versions wrote; ML-DSA has only PKCS #8.
func (k KeyType) generate() (crypto.Signer, []byte, error) {
	switch k {
	case KeyP256, "":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case KeyMLDSA65:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
	return nil, nil, fmt.Errorf("quick key type %q: want %s or %s", string(k), KeyP256, KeyMLDSA65)
}

// QuickID derives the quick tunnel id: the first 16 bytes of
// SHA-256(SPKI DER ‖ uint64_be(NotBefore unix seconds)) with the UUIDv8
// version and variant bits. The edge (tunneld) shares this
// derivation (docs/protocol.md, "Quick class"); testdata/quick_id.json pins it.
func QuickID(spkiDER []byte, notBefore time.Time) string {
	h := sha256.New()
	h.Write(spkiDER)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(notBefore.Unix()))
	h.Write(ts[:])
	id := h.Sum(nil)[:16]
	id[6] = id[6]&0x0f | 0x80
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

// IsQuickID reports a canonical UUID with version 8 (the quick class).
// Named tunnels use version 4 ids.
func IsQuickID(id string) bool {
	id = strings.ToLower(id)
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	if _, err := hex.DecodeString(strings.ReplaceAll(id, "-", "")); err != nil {
		return false
	}
	return id[14] == '8' && strings.IndexByte("89ab", id[19]) >= 0
}

// QuickHostname is the hex form of a quick tunnel's hostname in zone:
// <id without dashes>.<zone>. The edge may serve a word label instead
// (docs/protocol.md section 8), so the hostname a tunnel actually has comes
// from whoami, never from this function.
func QuickHostname(id, zone string) string {
	return strings.ReplaceAll(strings.ToLower(id), "-", "") + "." + zone
}

// NewQuick creates anonymous quick tunnel credentials: a P-256 key and a
// self-signed client leaf whose id binds the key and NotBefore, valid for
// DefaultQuickLifetime. The key stays in memory. Quick credentials cannot be
// renewed: a new leaf is a new id.
func NewQuick(bootstrap []string, now time.Time) (*Credentials, error) {
	return NewQuickLifetime(bootstrap, now, DefaultQuickLifetime)
}

// NewQuickLifetime is NewQuick with a validity window (NotAfter - NotBefore)
// of lifetime, in whole seconds from MinQuickLifetime to MaxQuickLifetime.
// NotBefore is 5 minutes before now (clock skew), so the leaf is valid for
// lifetime minus 5 minutes from now.
func NewQuickLifetime(bootstrap []string, now time.Time, lifetime time.Duration) (*Credentials, error) {
	return NewQuickKey(bootstrap, now, lifetime, KeyP256)
}

// NewQuickKey is NewQuickLifetime with a key of type keyType; "" is KeyP256.
func NewQuickKey(bootstrap []string, now time.Time, lifetime time.Duration, keyType KeyType) (*Credentials, error) {
	lifetime = lifetime.Truncate(time.Second)
	if lifetime < MinQuickLifetime || lifetime > MaxQuickLifetime {
		return nil, fmt.Errorf("quick lifetime %s: want %s to %s", lifetime, MinQuickLifetime, MaxQuickLifetime)
	}
	key, keyPEM, err := keyType.generate()
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	nb := now.UTC().Truncate(time.Second).Add(-quickBackdate)
	id := QuickID(spki, nb)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             nb,
		NotAfter:              nb.Add(lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:                  []*url.URL{{Scheme: strings.TrimSuffix(SANScheme, ":"), Opaque: id}},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if QuickID(leaf.RawSubjectPublicKeyInfo, leaf.NotBefore) != id {
		return nil, errors.New("quick certificate: id does not match the encoded key and NotBefore")
	}
	return FromPEM(id,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM,
		bootstrap)
}
