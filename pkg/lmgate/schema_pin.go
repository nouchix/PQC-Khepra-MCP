package lmgate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

// ToolPin stores the pinned SHA-256 hash of a tool's canonical definition
// (name + description + inputSchema) to detect silent MCP04 rug-pull mutations.
type ToolPin struct {
	Server      string `json:"server"`
	Tool        string `json:"tool"`
	SchemaHash  string `json:"schema_hash"`
	Description string `json:"description,omitempty"`
}

// SchemaMismatchError reports a rug-pull drift between a pinned tool schema
// and a newly observed definition from the same MCP server.
type SchemaMismatchError struct {
	Server   string
	Tool     string
	Expected string
	Actual   string
}

func (e *SchemaMismatchError) Error() string {
	return fmt.Sprintf("lmgate: MCP04 tool-schema rug-pull detected on %s/%s (pinned=%s got=%s)",
		e.Server, e.Tool, e.Expected[:min(12, len(e.Expected))], e.Actual[:min(12, len(e.Actual))])
}

// SchemaPinner tracks canonical SHA-256 hashes of MCP tool definitions per server.
// Pinning runs trust-on-first-use unless pre-seeded via SetPin.
type SchemaPinner struct {
	mu   sync.RWMutex
	pins map[string]ToolPin // key: server + "\x00" + tool
}

func NewSchemaPinner() *SchemaPinner {
	return &SchemaPinner{pins: make(map[string]ToolPin)}
}

func pinKey(server, tool string) string { return server + "\x00" + tool }

// CanonicalToolSchemaHash computes the deterministic SHA-256 hex hash of a tool's
// name, description, and JSON-canonicalized inputSchema.
func CanonicalToolSchemaHash(name, description string, inputSchema any) (string, error) {
	payload := map[string]any{
		"name":        name,
		"description": description,
		"inputSchema": inputSchema,
	}
	// encoding/json sorts map keys deterministically.
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// SetPin explicitly pre-approves a tool schema hash (for registry-pinned builds).
func (p *SchemaPinner) SetPin(server, tool, schemaHash, description string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pins[pinKey(server, tool)] = ToolPin{
		Server:      server,
		Tool:        tool,
		SchemaHash:  schemaHash,
		Description: description,
	}
}

// ObserveTool records a tool definition on first sight, or returns
// *SchemaMismatchError if the definition changed from the pinned hash.
func (p *SchemaPinner) ObserveTool(server, name, description string, inputSchema any) (ToolPin, error) {
	h, err := CanonicalToolSchemaHash(name, description, inputSchema)
	if err != nil {
		return ToolPin{}, err
	}
	k := pinKey(server, name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if existing, ok := p.pins[k]; ok {
		if existing.SchemaHash != h {
			return existing, &SchemaMismatchError{
				Server:   server,
				Tool:     name,
				Expected: existing.SchemaHash,
				Actual:   h,
			}
		}
		return existing, nil
	}
	pin := ToolPin{
		Server:      server,
		Tool:        name,
		SchemaHash:  h,
		Description: description,
	}
	p.pins[k] = pin
	return pin, nil
}

// ObserveToolsListResponse parses a JSON-RPC tools/list response body and pins
// or verifies every returned tool definition. Returns all mismatch errors.
func (p *SchemaPinner) ObserveToolsListResponse(server string, body []byte) ([]ToolPin, []error) {
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				InputSchema any    `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil
	}
	var pins []ToolPin
	var errs []error
	for _, t := range resp.Result.Tools {
		if t.Name == "" {
			continue
		}
		pin, err := p.ObserveTool(server, t.Name, t.Description, t.InputSchema)
		pins = append(pins, pin)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return pins, errs
}

// Snapshot returns all pinned tools sorted by (server, tool).
func (p *SchemaPinner) Snapshot() []ToolPin {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ToolPin, 0, len(p.pins))
	for _, v := range p.pins {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Tool < out[j].Tool
	})
	return out
}
