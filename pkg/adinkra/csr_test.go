package adinkra

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestGenerateCSRUsesIdentityKey(t *testing.T) {
	kp, err := GenerateHybridKeyPair("csr", "Eban", 12)
	if err != nil {
		t.Fatal(err)
	}
	out, err := GenerateCSR(kp, "agent.example", "Example")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(out)
	if block == nil {
		t.Fatal("not PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || csr.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatalf("got %T signed with %v", csr.PublicKey, csr.SignatureAlgorithm)
	}
	if !bytes.Equal(pub.Bytes(), kp.AdinkhepraPQCPublic.Raw) {
		t.Error("the request does not carry the identity key")
	}
	if _, err := GenerateCSR(nil, "a", "b"); err == nil {
		t.Error("no key must be an error")
	}
	keyPEM, err := ExportSigningKeyPEM(kp)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := key.(*mldsa.PrivateKey); !ok || !k.PublicKey().Equal(pub) {
		t.Errorf("the exported %T does not belong to the request", key)
	}
}
