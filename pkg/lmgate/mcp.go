package lmgate

import (
	"encoding/json"
	"strings"
)

// inspectMCP reads one MCP Streamable-HTTP request. The body is a JSON-RPC message
// or a batch of them. A tools/call is ruled on as the tool it names AND the server
// it goes to; everything else (initialize, tools/list, resources/*, ping, GET
// listen-streams, DELETE session) is ruled on as the server alone. Arguments are
// scanned for injection indicators like any other text the agent sends.
//
// Not covered: the legacy HTTP+SSE transport (a separate /sse endpoint that tells
// the client a different POST URL) and stdio servers, which are not HTTP.
func inspectMCP(server, method string, body []byte) inspected {
	in := inspected{mcps: []string{server}}
	if method != "POST" || len(strings.TrimSpace(string(body))) == 0 {
		return in
	}
	var msgs []map[string]any
	trim := strings.TrimSpace(string(body))
	if strings.HasPrefix(trim, "[") {
		_ = json.Unmarshal(body, &msgs)
	} else {
		var one map[string]any
		if json.Unmarshal(body, &one) == nil {
			msgs = append(msgs, one)
		}
	}
	var sb strings.Builder
	for _, m := range msgs {
		if mth, _ := m["method"].(string); mth == "tools/call" {
			if params, ok := m["params"].(map[string]any); ok {
				if n, _ := params["name"].(string); n != "" {
					in.tools = append(in.tools, n)
				} else {
					in.tools = append(in.tools, "<unnamed>") // fails the grant check
				}
			}
		}
		if params, ok := m["params"]; ok {
			walkText(&sb, params, "")
		}
	}
	in.text = sb.String()
	in.injection = injectionIndicators(in.text)
	return in
}
