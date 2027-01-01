package lmgate

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AIBOMInput describes the AI/agentic + cryptographic inventory emitted as a
// PQC-native CycloneDX 1.6 AI-BOM (combining ML/LLM models, MCP servers/tools
// with pinned schema SHA-256 hashes, agents, and NIST Dec 30, 2026 PQC posture).
type AIBOMInput struct {
	SystemName    string            `json:"system_name"`
	SystemVersion string            `json:"system_version"`
	ToolName      string            `json:"tool_name"`
	ToolVersion   string            `json:"tool_version"`
	Models        []AIBOMModel      `json:"models,omitempty"`
	MCPServers    []AIBOMMCPServer  `json:"mcp_servers,omitempty"`
	Agents        []AIBOMAgent      `json:"agents,omitempty"`
	ToolPins      []ToolPin         `json:"tool_pins,omitempty"`
	CryptoAssets  []AIBOMCryptoSpec `json:"crypto_assets,omitempty"`
	GeneratedAt   time.Time         `json:"generated_at"`
}

type AIBOMModel struct {
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
	Version  string `json:"version,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type AIBOMMCPServer struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Transport string `json:"transport,omitempty"` // "streamable-http" | "stdio"
}

type AIBOMAgent struct {
	ID        string   `json:"id"`
	Owner     string   `json:"owner"`
	Resources []string `json:"resources,omitempty"`
	Revoked   bool     `json:"revoked"`
}

type AIBOMCryptoSpec struct {
	Name        string `json:"name"`
	Primitive   string `json:"primitive,omitempty"` // "signature" | "kem" | "kex" | "symmetric" | "hash"
	ParamSet    string `json:"parameter_set,omitempty"`
	OID         string `json:"oid,omitempty"`
	Location    string `json:"location,omitempty"`
	NISTLevel   int    `json:"nist_quantum_security_level"`
}

// AIBOM is a CycloneDX 1.6 BOM carrying AI/MCP components and cryptographic assets.
type AIBOM struct {
	Schema      string           `json:"$schema"`
	BOMFormat   string           `json:"bomFormat"`
	SpecVersion string           `json:"specVersion"`
	Version     int              `json:"version"`
	Metadata    AIBOMMetadata    `json:"metadata"`
	Components  []AIBOMComponent `json:"components"`
}

type AIBOMMetadata struct {
	Timestamp string            `json:"timestamp"`
	Tools     []map[string]any  `json:"tools"`
	Component map[string]string `json:"component"`
	Props     []AIBOMProperty   `json:"properties,omitempty"`
}

type AIBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type AIBOMComponent struct {
	Type             string                 `json:"type"`
	BOMRef           string                 `json:"bom-ref"`
	Name             string                 `json:"name"`
	Version          string                 `json:"version,omitempty"`
	Description      string                 `json:"description,omitempty"`
	Hashes           []AIBOMHash            `json:"hashes,omitempty"`
	CryptoProperties *AIBOMCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []AIBOMProperty        `json:"properties,omitempty"`
}

type AIBOMHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type AIBOMCryptoProperties struct {
	AssetType           string         `json:"assetType"`
	AlgorithmProperties map[string]any `json:"algorithmProperties,omitempty"`
	OID                 string         `json:"oid,omitempty"`
}

// ClassifyPQCTransition maps a cryptographic algorithm name to its status under
// the December 30, 2026 NIST Cryptographic Algorithm Transitions schedule and
// CNSA 2.0 (NSS) profile.
func ClassifyPQCTransition(name string) (classification, deadline, nssAllowed string) {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "ML-KEM-1024") || strings.Contains(u, "MLKEM1024") ||
		strings.Contains(u, "ML-DSA-87") || strings.Contains(u, "MLDSA87") ||
		strings.Contains(u, "AES-256") || strings.Contains(u, "SHA-384") || strings.Contains(u, "SHA-512"):
		return "QUANTUM-SAFE", "none", "true"
	case strings.Contains(u, "ML-KEM-768") || strings.Contains(u, "MLKEM768") ||
		strings.Contains(u, "ML-DSA-65") || strings.Contains(u, "MLDSA65") ||
		strings.Contains(u, "SLH-DSA"):
		return "QUANTUM-SAFE", "none", "false"
	case strings.Contains(u, "SECP384R1MLKEM1024"):
		return "TRANSITIONAL", "none", "true"
	case strings.Contains(u, "X25519MLKEM768") || strings.Contains(u, "SECP256R1MLKEM768"):
		return "TRANSITIONAL", "none", "false"
	case strings.Contains(u, "DSA") && !strings.Contains(u, "ECDSA") && !strings.Contains(u, "ML-DSA") && !strings.Contains(u, "SLH-DSA"),
		strings.Contains(u, "MODP2048S256"), strings.Contains(u, "GROUP-22"), strings.Contains(u, "GROUP-23"), strings.Contains(u, "GROUP-24"),
		strings.Contains(u, "BLS12"), strings.Contains(u, "BN254"), strings.Contains(u, "SIKE"), strings.Contains(u, "RAINBOW"):
		return "VULNERABLE", "immediate", "false"
	case strings.Contains(u, "P-256") || strings.Contains(u, "P256") || strings.Contains(u, "SECP256") ||
		strings.Contains(u, "ED25519") || strings.Contains(u, "X25519") || strings.Contains(u, "CURVE25519") || strings.Contains(u, "P-224"):
		return "VULNERABLE", "2027-12-31", "false"
	case strings.Contains(u, "RSA") || strings.Contains(u, "P-384") || strings.Contains(u, "P384") || strings.Contains(u, "P-521") || strings.Contains(u, "P521"):
		return "VULNERABLE", "2028-12-31-deprecated-2032-12-31-disallowed", "false"
	default:
		return "UNKNOWN", "manual-review", "false"
	}
}

// GenerateAIBOM builds a PQC-native CycloneDX 1.6 AI-BOM JSON document.
func GenerateAIBOM(in AIBOMInput) *AIBOM {
	ts := in.GeneratedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	sysName := in.SystemName
	if sysName == "" {
		sysName = "nouchix-agentic-system"
	}
	sysVer := in.SystemVersion
	if sysVer == "" {
		sysVer = "1.0.0"
	}
	toolName := in.ToolName
	if toolName == "" {
		toolName = "nouchix-pqc-aibom"
	}
	toolVer := in.ToolVersion
	if toolVer == "" {
		toolVer = "1.0.0"
	}

	bom := &AIBOM{
		Schema:      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: AIBOMMetadata{
			Timestamp: ts.UTC().Format(time.RFC3339),
			Tools: []map[string]any{{
				"vendor":  "SecRed Knowledge Inc. (NouchiX)",
				"name":    toolName,
				"version": toolVer,
			}},
			Component: map[string]string{
				"type":    "application",
				"name":    sysName,
				"version": sysVer,
			},
			Props: []AIBOMProperty{
				{Name: "nouchix:aibom:profile", Value: "pqc-native-ai-bom/v1"},
				{Name: "nouchix:pqc:transition-source", Value: "NIST CSRC 2026-12-30 / CNSA 2.0"},
			},
		},
		Components: []AIBOMComponent{},
	}

	for _, m := range in.Models {
		props := []AIBOMProperty{
			{Name: "nouchix:ai:kind", Value: "model"},
		}
		if m.Provider != "" {
			props = append(props, AIBOMProperty{Name: "nouchix:ai:provider", Value: m.Provider})
		}
		if m.Endpoint != "" {
			props = append(props, AIBOMProperty{Name: "nouchix:ai:endpoint", Value: m.Endpoint})
		}
		bom.Components = append(bom.Components, AIBOMComponent{
			Type:       "machine-learning-model",
			BOMRef:     "model/" + m.Name,
			Name:       m.Name,
			Version:    m.Version,
			Properties: props,
		})
	}

	for _, s := range in.MCPServers {
		transport := s.Transport
		if transport == "" {
			transport = "streamable-http"
		}
		bom.Components = append(bom.Components, AIBOMComponent{
			Type:   "service",
			BOMRef: "mcp/" + s.Name,
			Name:   s.Name,
			Properties: []AIBOMProperty{
				{Name: "nouchix:mcp:url", Value: s.URL},
				{Name: "nouchix:mcp:transport", Value: transport},
			},
		})
	}

	for _, pin := range in.ToolPins {
		c := AIBOMComponent{
			Type:        "application",
			BOMRef:      fmt.Sprintf("tool/%s/%s", pin.Server, pin.Tool),
			Name:        pin.Tool,
			Description: pin.Description,
			Properties: []AIBOMProperty{
				{Name: "nouchix:mcp:server", Value: pin.Server},
				{Name: "nouchix:mcp:pinned-schema-sha256", Value: pin.SchemaHash},
			},
		}
		if len(pin.SchemaHash) == 64 {
			c.Hashes = []AIBOMHash{{Alg: "SHA-256", Content: pin.SchemaHash}}
		}
		bom.Components = append(bom.Components, c)
	}

	for _, a := range in.Agents {
		revoked := "false"
		if a.Revoked {
			revoked = "true"
		}
		bom.Components = append(bom.Components, AIBOMComponent{
			Type:   "application",
			BOMRef: "agent/" + a.ID,
			Name:   a.ID,
			Properties: []AIBOMProperty{
				{Name: "nouchix:agent:owner", Value: a.Owner},
				{Name: "nouchix:agent:revoked", Value: revoked},
				{Name: "nouchix:agent:grants", Value: strings.Join(a.Resources, ",")},
			},
		})
	}

	for _, ca := range in.CryptoAssets {
		class, deadline, nss := ClassifyPQCTransition(ca.Name)
		props := []AIBOMProperty{
			{Name: "nouchix:pqc:classification", Value: class},
			{Name: "nouchix:pqc:nist-deadline", Value: deadline},
			{Name: "nouchix:pqc:nss-cnsa2-allowed", Value: nss},
		}
		if ca.Location != "" {
			props = append(props, AIBOMProperty{Name: "nouchix:pqc:location", Value: ca.Location})
		}
		algProps := map[string]any{
			"nistQuantumSecurityLevel": ca.NISTLevel,
		}
		if ca.Primitive != "" {
			algProps["primitive"] = ca.Primitive
		}
		if ca.ParamSet != "" {
			algProps["parameterSetIdentifier"] = ca.ParamSet
		}
		bom.Components = append(bom.Components, AIBOMComponent{
			Type:   "cryptographic-asset",
			BOMRef: "crypto/" + strings.ToLower(strings.ReplaceAll(ca.Name, " ", "-")),
			Name:   ca.Name,
			CryptoProperties: &AIBOMCryptoProperties{
				AssetType:           "algorithm",
				AlgorithmProperties: algProps,
				OID:                 ca.OID,
			},
			Properties: props,
		})
	}

	return bom
}

// MarshalJSONIndent serializes the AI-BOM cleanly for audit/export artifacts.
func (b *AIBOM) MarshalJSONIndent() ([]byte, error) {
	return json.MarshalIndent(b, "", "  ")
}
