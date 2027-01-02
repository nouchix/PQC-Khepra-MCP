package adinkra

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
)

// GenerateCSR creates a PEM X.509 certificate signing request signed with the
// bundle's ML-DSA-87 key. Certificate authorities that do not accept ML-DSA yet
// will reject it.
func GenerateCSR(keyPair *HybridKeyPair, commonName, org string) ([]byte, error) {
	if keyPair == nil || keyPair.AdinkhepraPQCPrivate == nil {
		return nil, errors.New("certificate request: no ML-DSA-87 key")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), keyPair.AdinkhepraPQCPrivate.Raw)
	if err != nil {
		return nil, fmt.Errorf("certificate request: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName, Organization: []string{org}},
		SignatureAlgorithm: x509.MLDSA87,
	}, key)
	if err != nil {
		return nil, fmt.Errorf("certificate request: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ExportSigningKeyPEM returns the ML-DSA-87 private key that belongs to a
// certificate request, as PKCS #8 PEM.
func ExportSigningKeyPEM(keyPair *HybridKeyPair) ([]byte, error) {
	if keyPair == nil || keyPair.AdinkhepraPQCPrivate == nil {
		return nil, errors.New("export key: no ML-DSA-87 key")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), keyPair.AdinkhepraPQCPrivate.Raw)
	if err != nil {
		return nil, fmt.Errorf("export key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("export key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
