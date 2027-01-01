// Copyright 2026 SOUHIMBOU DOH KONE LLC, exclusively licensed to SecRed Knowledge Inc.

package mcpml

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nouchix/khepra-pqc/sign"
)

// Ruling is the outcome of the policy decision for a request.
type Ruling string

const (
	RulingAllow           Ruling = "allow"
	RulingRequireApproval Ruling = "require-approval"
	RulingDeny            Ruling = "deny"
)

// evidenceContext separates evidence signatures from every other purpose
// under FIPS 204 context strings.
func evidenceContext() sign.Context {
	c, err := sign.ContextAttest.WithLabel("mcpml-evidence")
	if err != nil {
		panic(err) // constant inputs; cannot fail
	}
	return c
}

// Record is one signed, hash-chained evidence record.
type Record struct {
	Seq       uint64 `json:"seq"`
	Time      string `json:"time"`
	Action    string `json:"action"`  // propose | apply | enforce | deny
	Subject   string `json:"subject"` // node or control the request resolved to
	Ruling    Ruling `json:"ruling"`
	Detail    string `json:"detail"`
	GraphHash string `json:"graphHash"`
	PrevHash  string `json:"prevHash"`
	Hash      string `json:"hash"`
	Signature string `json:"signature"` // hex ML-DSA-87
	SignerFP  string `json:"signerFingerprint"`
}

// EvidenceVersion tags the canonical encoding. It is hashed, so a change of
// encoding can never produce a hash that verifies under the old one.
const EvidenceVersion = "mcpml-evidence/v2"

// canonical is the byte string that is hashed and signed. Every field is
// length-prefixed ("<byte length>:<bytes>"), so no value, however it is
// built, can move a field boundary. v1 joined fields with "|", which was
// ambiguous when a field contained one.
func (r Record) canonical() []byte {
	var b strings.Builder
	b.WriteString(EvidenceVersion)
	for _, f := range []string{
		strconv.FormatUint(r.Seq, 10), r.Time, r.Action, r.Subject, string(r.Ruling),
		r.Detail, r.GraphHash, r.PrevHash,
	} {
		b.WriteString("|")
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteString(":")
		b.WriteString(f)
	}
	return []byte(b.String())
}

// Ledger is an append-only chain of signed records.
type Ledger struct {
	mu      sync.Mutex
	key     *sign.PrivateKey
	records []Record
	now     func() time.Time
	sink    func(Record) error // optional durable write, see SetSink
	closer  io.Closer          // the file behind sink, if any
}

// NewLedger creates a ledger that signs with key.
func NewLedger(key *sign.PrivateKey) *Ledger {
	return &Ledger{key: key, now: time.Now}
}

// Append signs and chains a record.
func (l *Ledger) Append(action, subject string, ruling Ruling, detail, graphHash string) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec := Record{
		Seq: uint64(len(l.records)) + 1, Time: l.now().UTC().Format(time.RFC3339Nano),
		Action: action, Subject: subject, Ruling: ruling, Detail: detail, GraphHash: graphHash,
		SignerFP: l.key.PublicKey().Fingerprint(),
	}
	if n := len(l.records); n > 0 {
		rec.PrevHash = l.records[n-1].Hash
	}
	rec.Hash = hashHex(rec.canonical())
	sig, err := l.key.Sign(evidenceContext(), []byte(rec.Hash))
	if err != nil {
		return Record{}, fmt.Errorf("mcpml: sign evidence: %w", err)
	}
	rec.Signature = hex.EncodeToString(sig)
	if l.sink != nil {
		if err := l.sink(rec); err != nil {
			return Record{}, fmt.Errorf("mcpml: evidence sink: %w", err)
		}
	}
	l.records = append(l.records, rec)
	return rec, nil
}

// Records returns a copy of the chain.
func (l *Ledger) Records() []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Record(nil), l.records...)
}

// VerifyHashChain checks sequence, linkage and content hashes of a record
// sequence. It does not check signatures, so it can be run by an implementation
// that cannot verify ML-DSA (see the conformance vectors).
func VerifyHashChain(records []Record) error {
	prev := ""
	for i, r := range records {
		if r.Seq != uint64(i)+1 {
			return fmt.Errorf("record %d: sequence %d out of order", i, r.Seq)
		}
		if r.PrevHash != prev {
			return fmt.Errorf("record %d: broken hash chain", i)
		}
		if hashHex(r.canonical()) != r.Hash {
			return fmt.Errorf("record %d: content does not match hash", i)
		}
		prev = r.Hash
	}
	return nil
}

// VerifyChain checks hashes, linkage and signatures of a record sequence.
func VerifyChain(records []Record, pub *sign.PublicKey) error {
	if err := VerifyHashChain(records); err != nil {
		return err
	}
	wantFP := pub.Fingerprint()
	for i, r := range records {
		if r.SignerFP != "" && r.SignerFP != wantFP {
			return fmt.Errorf("record %d: signer fingerprint %q does not match verifying key %q", i, r.SignerFP, wantFP)
		}
		sig, err := hex.DecodeString(r.Signature)
		if err != nil {
			return fmt.Errorf("record %d: bad signature encoding: %w", i, err)
		}
		if err := pub.Verify(evidenceContext(), []byte(r.Hash), sig); err != nil {
			return fmt.Errorf("record %d: %w", i, errors.Join(err))
		}
	}
	return nil
}
