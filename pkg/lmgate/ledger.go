package lmgate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/nouchix/PQC-Khepra-MCP/pkg/mcpml"
)

// Entry is one hash-chained record of a request through the gateway. It carries
// enough to replay a session (request/response bodies, capped and secret-redacted)
// and to explain a decision (rules + rationale).
type Entry struct {
	Seq        int               `json:"seq"`
	At         time.Time         `json:"at"`
	AgentID    string            `json:"agent_id"`
	Owner      string            `json:"owner,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Resources  []string          `json:"resources,omitempty"` // model:/tool:/mcp: touched
	Decision   string            `json:"decision"`
	Rules      []string          `json:"rules,omitempty"`
	Rationale  string            `json:"rationale,omitempty"`
	Posture    string            `json:"posture,omitempty"`
	Status     int               `json:"status"`
	Request    string            `json:"request,omitempty"`  // capped, redacted body
	Response   string            `json:"response,omitempty"` // capped, redacted body
	TokensIn   int64             `json:"tokens_in"`
	TokensOut  int64             `json:"tokens_out"`
	UsageKnown bool              `json:"usage_known"`     // false when the upstream reported no usage
	Event      string            `json:"event,omitempty"` // non-request events: register, revoke, contain, reinstate
	PrevHash   string            `json:"prev_hash"`
	Hash       string            `json:"hash"`
}

// Secret redaction patterns applied BEFORE hashing, storing, or sinking into
// an append-only ledger (so secrets are never immutably persisted â€” MCP01).
var (
	ledgerPEMKeyRe    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)
	ledgerJSONSecRe   = regexp.MustCompile(`(?i)("(password|secret|api[_-]?key|token|bearer|credential|priv[_-]?key|private[_-]?key|sams[_-]?token)"\s*:\s*")([^"]+)(")`)
	ledgerBearerRe    = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*`)
	ledgerBareTokenRe = regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9\-_]{12,}|sk-[A-Za-z0-9\-_]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}|kphr_[a-z]+_[A-Za-z0-9\-_]{16,}|eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,})\b`)
)

// RedactSecrets scrubs credentials, private keys, bearer headers, and API/JWT
// tokens from text before writing to the audit ledger.
func RedactSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = ledgerPEMKeyRe.ReplaceAllString(s, "[LMGATE_PEM_REDACTED]")
	s = ledgerJSONSecRe.ReplaceAllString(s, `$1[LMGATE_REDACTED]$4`)
	s = ledgerBearerRe.ReplaceAllString(s, `$1 [LMGATE_REDACTED]`)
	s = ledgerBareTokenRe.ReplaceAllString(s, "[LMGATE_TOKEN_REDACTED]")
	return s
}

// Ledger is an append-only, hash-chained log. By default it is in-memory and
// tamper-evident (Verify detects edits to retained entries). Attach a durable
// ML-DSA-87 signed sink with SetSink(NewMCPMLSink(mcpmlLedger)) to persist via
// mcpml.OpenFileLedger (fsync'd, fail-closed, VerifyChain on startup) instead of
// inventing a second file format.
type Ledger struct {
	mu      sync.RWMutex
	entries []Entry
	sink    func(Entry) error
}

func NewLedger() *Ledger { return &Ledger{} }

// SetSink attaches a durable evidence sink invoked synchronously on every Append.
func (l *Ledger) SetSink(sink func(Entry) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sink = sink
}

// NewMCPMLSink adapts an mcpml.Ledger (e.g., opened with mcpml.OpenFileLedger)
// so every lmgate Entry is persisted as an ML-DSA-87 signed, hash-chained,
// fsync'd mcpml.Record containing only redacted metadata and the Entry hash.
func NewMCPMLSink(ml *mcpml.Ledger) func(Entry) error {
	return func(e Entry) error {
		if ml == nil {
			return nil
		}
		ruling := mcpml.RulingAllow
		switch strings.ToLower(strings.TrimSpace(e.Decision)) {
		case "deny", "block", "blocked":
			ruling = mcpml.RulingDeny
		case "require-approval", "require_approval":
			ruling = mcpml.RulingRequireApproval
		}
		action := strings.TrimSpace(e.Event)
		if action == "" {
			if ruling == mcpml.RulingDeny {
				action = "deny"
			} else {
				action = "enforce"
			}
		}
		subject := strings.TrimSpace(e.AgentID)
		if e.Path != "" {
			subject = subject + ":" + e.Path
		}
		detail := fmt.Sprintf("seq=%d method=%s status=%d tokens_in=%d tokens_out=%d rules=%s rationale=%s",
			e.Seq, e.Method, e.Status, e.TokensIn, e.TokensOut,
			strings.Join(e.Rules, ","), RedactSecrets(e.Rationale))
		_, err := ml.Append(action, subject, ruling, detail, e.Hash)
		return err
	}
}

func entryHash(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Append redacts secrets from Request/Response/Rationale, chains e to the log,
// and synchronously forwards it to the configured sink (if any).
func (l *Ledger) Append(e Entry) Entry {
	stored, _ := l.AppendChecked(e)
	return stored
}

// AppendChecked redacts secrets, chains e, and writes to the durable sink if
// configured. If the sink fails, the entry is NOT retained in memory (fail closed).
func (l *Ledger) AppendChecked(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Request = RedactSecrets(e.Request)
	e.Response = RedactSecrets(e.Response)
	e.Rationale = RedactSecrets(e.Rationale)
	e.Seq = len(l.entries) + 1
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	if n := len(l.entries); n > 0 {
		e.PrevHash = l.entries[n-1].Hash
	}
	e.Hash = entryHash(e)
	if l.sink != nil {
		if err := l.sink(e); err != nil {
			return Entry{}, fmt.Errorf("lmgate: ledger sink failed: %w", err)
		}
	}
	l.entries = append(l.entries, e)
	return e, nil
}

// Entries returns a copy of the log, optionally filtered to one agent.
func (l *Ledger) Entries(agentID string) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []Entry
	for _, e := range l.entries {
		if agentID == "" || e.AgentID == agentID {
			out = append(out, e)
		}
	}
	return out
}

// Get returns the entry with the given sequence number.
func (l *Ledger) Get(seq int) (Entry, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if seq < 1 || seq > len(l.entries) {
		return Entry{}, false
	}
	return l.entries[seq-1], true
}

// Verify recomputes the chain. It returns the first broken sequence number, or 0.
func (l *Ledger) Verify() (brokenAt int) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	prev := ""
	for _, e := range l.entries {
		if e.PrevHash != prev || entryHash(e) != e.Hash {
			return e.Seq
		}
		prev = e.Hash
	}
	return 0
}

// ExportMermaid renders the hash-chained ledger as a Mermaid flowchart LR diagram
// so assessors and operators can visually inspect causal sequence and rulings.
func (l *Ledger) ExportMermaid() string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for i, e := range l.entries {
		short := e.Hash
		if len(short) > 8 {
			short = short[:8]
		}
		label := fmt.Sprintf("#%d %s %s (%s) [%s]", e.Seq, e.AgentID, e.Decision, e.Path, short)
		label = strings.ReplaceAll(label, `"`, `'`)
		fmt.Fprintf(&b, "    n%d[\"%s\"]\n", e.Seq, label)
		if i > 0 {
			fmt.Fprintf(&b, "    n%d --> n%d\n", l.entries[i-1].Seq, e.Seq)
		}
	}
	return b.String()
}
