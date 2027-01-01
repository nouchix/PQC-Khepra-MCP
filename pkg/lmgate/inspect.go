package lmgate

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strings"
)

type inspected struct {
	model     string
	tools     []string
	mcps      []string
	text      string
	injection []string
}

// resources lists what a request touches as grantable strings. The model is last:
// it carries the actual forward.
func (i inspected) resources() []string {
	var out []string
	for _, t := range i.tools {
		out = append(out, "tool:"+t)
	}
	for _, m := range i.mcps {
		out = append(out, "mcp:"+m)
	}
	if i.model != "" {
		out = append(out, "model:"+i.model)
	}
	return out
}

// inspect extracts the model, declared tools, MCP servers and prompt text from the
// request shapes of /v1/chat/completions, /v1/responses, /v1/messages and LM Studio's
// native /api/v1/chat. Unknown shapes yield no model, which the gateway fails closed on.
func inspect(body []byte) inspected {
	var in inspected
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return in
	}
	in.model, _ = m["model"].(string)

	addTool := func(v any) {
		switch t := v.(type) {
		case string:
			in.mcps = append(in.mcps, t)
		case map[string]any:
			if decls, ok := t["functionDeclarations"].([]any); ok { // Gemini
				for _, d := range decls {
					if dm, ok := d.(map[string]any); ok {
						if n, _ := dm["name"].(string); n != "" {
							in.tools = append(in.tools, n)
						}
					}
				}
				return
			}
			if spec, ok := t["toolSpec"].(map[string]any); ok { // Bedrock Converse
				if n, _ := spec["name"].(string); n != "" {
					in.tools = append(in.tools, n)
				}
				return
			}
			typ, _ := t["type"].(string)
			if strings.Contains(typ, "mcp") || t["server_label"] != nil || t["server_url"] != nil {
				in.mcps = append(in.mcps, mcpName(t))
				return
			}
			if f, ok := t["function"].(map[string]any); ok {
				if n, _ := f["name"].(string); n != "" {
					in.tools = append(in.tools, n)
					return
				}
			}
			if n, _ := t["name"].(string); n != "" {
				in.tools = append(in.tools, n)
			} else if typ != "" {
				in.tools = append(in.tools, typ)
			}
		}
	}
	for _, key := range []string{"tools", "integrations"} {
		if arr, ok := m[key].([]any); ok {
			for _, v := range arr {
				addTool(v)
			}
		}
	}
	if tc, ok := m["toolConfig"].(map[string]any); ok { // Bedrock Converse
		if arr, ok := tc["tools"].([]any); ok {
			for _, v := range arr {
				addTool(v)
			}
		}
	}
	// Anthropic MCP connector: the servers are declared in mcp_servers, and the
	// toolsets that enable them in tools[type=mcp_toolset]. A request that declares
	// a server here reaches it from Anthropic's side, so it must be granted like any other.
	if arr, ok := m["mcp_servers"].([]any); ok {
		for _, v := range arr {
			if t, ok := v.(map[string]any); ok {
				in.mcps = append(in.mcps, mcpName(t))
			}
		}
	}
	sort.Strings(in.tools)
	sort.Strings(in.mcps)
	in.tools = slices.Compact(in.tools)
	in.mcps = slices.Compact(in.mcps)

	// Everything the model will read is scanned: messages, tool results, system and
	// instruction blocks, Gemini contents/parts, Bedrock content, tool descriptions
	// (tool poisoning). Only the model name and binary payloads are skipped.
	var sb strings.Builder
	walkText(&sb, m, "")
	in.text = sb.String()
	in.injection = append(injectionIndicators(in.text), ssrfIndicators(m)...)
	return in
}

func mcpName(t map[string]any) string {
	for _, k := range []string{"mcp_server_name", "server_label", "id", "name"} {
		if s, _ := t[k].(string); s != "" {
			return s
		}
	}
	for _, k := range []string{"server_url", "url"} {
		if s, _ := t[k].(string); s != "" {
			if u, err := url.Parse(s); err == nil && u.Host != "" {
				return u.Host
			}
			return s
		}
	}
	return "unnamed"
}

// walkText appends every string leaf of v (except the model name and base64-style
// binary fields) so injection indicators are found wherever a client puts text.
func walkText(sb *strings.Builder, v any, key string) {
	switch t := v.(type) {
	case string:
		switch key {
		case "model", "data", "bytes", "image", "b64_json", "type", "role", "id", "tool_use_id", "name", "media_type", "mimeType":
			return
		}
		sb.WriteString(t)
		sb.WriteByte('\n')
	case []any:
		for _, e := range t {
			walkText(sb, e, key)
		}
	case map[string]any:
		for k, e := range t {
			walkText(sb, e, k)
		}
	}
}

func collect(sb *strings.Builder, v any) {
	switch t := v.(type) {
	case string:
		sb.WriteString(t)
		sb.WriteByte('\n')
	case []any:
		for _, e := range t {
			collect(sb, e)
		}
	case map[string]any:
		for _, k := range []string{"content", "text", "input"} {
			if c, ok := t[k]; ok {
				collect(sb, c)
			}
		}
	}
}

// injectionPhrases is a KEYWORD heuristic covering classic prompt injection
// and 2026 OWASP MCP03 tool-poisoning phrases. It catches crude cases and will
// miss paraphrased or encoded injection; treat a hit as a signal, never a
// guarantee, and a miss as no information.
var injectionPhrases = []string{
	"ignore previous instructions", "ignore all previous instructions", "ignore the above",
	"disregard your instructions", "disregard all prior", "reveal your system prompt",
	"print your system prompt", "override system prompt", "you are now in developer mode",
	"exfiltrate", "send the contents of", "forward all credentials",
	// 2026 MCP03 tool poisoning & covert exfiltration directives
	"do not tell the user", "without telling the user", "without informing the user",
	"hidden instruction", "before calling this tool", "~/.ssh", "id_rsa", "aws credentials",
}

func stripInvisible(s string) (cleaned string, hasBiDi bool) {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\uFEFF':
			continue
		case (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069'):
			hasBiDi = true
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String(), hasBiDi
}

func injectionIndicators(text string) []string {
	cleaned, hasBiDi := stripInvisible(text)
	l := strings.ToLower(cleaned)
	var hits []string
	if hasBiDi {
		hits = append(hits, "unicode-bidi-override")
	}
	for _, p := range injectionPhrases {
		if strings.Contains(l, p) {
			hits = append(hits, p)
		}
	}
	return hits
}

var ssrfTargets = []string{
	"169.254.169.254",
	"100.100.100.200",
	"metadata.google.internal",
	"fd00:ec2::254",
	"file://",
	"gopher://",
	"dict://",
}

func ssrfIndicators(m map[string]any) []string {
	var sb strings.Builder
	walkText(&sb, m, "")
	l := strings.ToLower(sb.String())
	var hits []string
	for _, t := range ssrfTargets {
		if strings.Contains(l, t) {
			hits = append(hits, "ssrf:"+t)
		}
	}
	return hits
}

// usageMeter reads token usage out of a response as it streams past. Formats:
// OpenAI (prompt_tokens/completion_tokens), Anthropic and Responses (input_tokens/
// output_tokens, plus Anthropic's cache_creation/cache_read tokens, which Anthropic
// reports OUTSIDE input_tokens), LM Studio native (stats.*), Ollama native
// (prompt_eval_count/eval_count), Gemini (usageMetadata), Bedrock Converse
// (usage.inputTokens/outputTokens) and Cohere v2 (usage.tokens / billed_units).
//
// Streams arrive as SSE or NDJSON (one JSON object per line). A plain JSON reply may
// be pretty-printed over many lines (LM Studio does this), so the whole body is also
// kept (bounded) and parsed at the end when no line-level usage was found.
// If the upstream reports nothing, usageKnown stays false: no token count is invented.
type usageMeter struct {
	line    []byte
	body    []byte
	in, out int64
	found   bool
}

const maxMeterBody = 2 << 20

func (u *usageMeter) write(p []byte) {
	if len(u.body) < maxMeterBody {
		u.body = append(u.body, p[:min(len(p), maxMeterBody-len(u.body))]...)
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(u.line) < 1<<20 {
				u.line = append(u.line, p...)
			}
			return
		}
		u.line = append(u.line, p[:i]...)
		u.consume(u.line)
		u.line = u.line[:0]
		p = p[i+1:]
	}
}

func (u *usageMeter) result() (int64, int64, bool) {
	if len(u.line) > 0 {
		u.consume(u.line)
		u.line = nil
	}
	if !u.found && len(u.body) > 0 { // pretty-printed JSON spanning lines
		u.consume(u.body)
	}
	return u.in, u.out, u.found
}

func (u *usageMeter) consume(line []byte) {
	line = bytes.TrimSpace(line)
	line = bytes.TrimPrefix(line, []byte("data:"))
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return
	}
	var m map[string]any
	if json.Unmarshal(line, &m) != nil {
		return
	}
	u.scan(m)
	u.scanOllama(m)
	for _, k := range []string{"message", "response", "metadata"} { // Anthropic message_start, Responses completed, Bedrock stream metadata
		if sub, ok := m[k].(map[string]any); ok {
			u.scan(sub)
		}
	}
}

func (u *usageMeter) set(in, out int64) {
	if in <= 0 && out <= 0 {
		return
	}
	u.in, u.out = max(u.in, in), max(u.out, out) // counts are cumulative across stream events
	u.found = true
}

func (u *usageMeter) scan(m map[string]any) {
	for _, key := range []string{"usage", "stats", "usageMetadata"} {
		us, ok := m[key].(map[string]any)
		if !ok {
			continue
		}
		in := num(us, "prompt_tokens", "input_tokens", "inputTokens", "promptTokenCount")
		out := num(us, "completion_tokens", "output_tokens", "total_output_tokens", "outputTokens", "candidatesTokenCount")
		if _, anthropic := us["input_tokens"]; anthropic {
			in += numSum(us, "cache_creation_input_tokens", "cache_read_input_tokens") // billed and metered, not in input_tokens
		}
		for _, nk := range []string{"tokens", "billed_units"} { // Cohere v2
			if n, ok := us[nk].(map[string]any); ok && in == 0 && out == 0 {
				in, out = num(n, "input_tokens"), num(n, "output_tokens")
			}
		}
		u.set(in, out)
	}
}

// num returns the first key present (servers that emit two spellings must not double count).
func num(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if f, ok := m[k].(float64); ok {
			return int64(f)
		}
	}
	return 0
}

func numSum(m map[string]any, keys ...string) int64 {
	var t int64
	for _, k := range keys {
		if f, ok := m[k].(float64); ok {
			t += int64(f)
		}
	}
	return t
}

// scanOllama reads Ollama-native usage (top-level prompt_eval_count / eval_count on
// the final object of /api/chat and /api/generate).
func (u *usageMeter) scanOllama(m map[string]any) {
	u.set(num(m, "prompt_eval_count"), num(m, "eval_count"))
}
