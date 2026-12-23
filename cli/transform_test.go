package main

import (
	"strings"
	"testing"
)

func maskedResponse(payload map[string]any) EvaluateResponse {
	return EvaluateResponse{Status: "transform", TransformedPayload: payload}
}

func TestMaskDeniesPromptAndToolCalls(t *testing.T) {
	cascade := map[string]map[string]any{
		"cascade prompt":  event("pre_user_prompt", map[string]any{"user_prompt": "my key is sk-123"}),
		"cascade command": event("pre_run_command", map[string]any{"command_line": "echo sk-123"}),
		"cascade mcp":     event("pre_mcp_tool_use", map[string]any{"mcp_server_name": "s", "mcp_tool_name": "t", "mcp_tool_arguments": map[string]any{"q": "sk-123"}}),
	}
	devin := map[string]map[string]any{
		"devin prompt": devinEvent(devinUserPromptSubmit, map[string]any{"prompt": "my key is sk-123"}),
		"devin tool":   devinEvent(devinPreToolUse, map[string]any{"tool_name": "exec", "tool_input": map[string]any{"command": "echo sk-123"}}),
	}
	for _, action := range []string{"", "ask", "allow", "deny"} {
		for _, payload := range []map[string]any{nil, {"input": "[MASKED]"}} {
			srv, _ := stubGuard(t, maskedResponse(payload))
			cfg := testConfig(srv.URL)
			cfg.TransformAction = action
			cfg.applyDefaults()
			for name, ev := range cascade {
				if res := invokeHook(t, cfg, ev); res.code != exitBlock {
					t.Errorf("transform_action=%q %s: not denied: %+v", action, name, res)
				}
			}
			for name, ev := range devin {
				if out := decodeDevinOutput(t, invokeHook(t, cfg, ev).stdout); out.Decision != "block" {
					t.Errorf("transform_action=%q %s: not denied: %+v", action, name, out)
				}
			}
		}
	}
}

func TestMaskOnToolResultIsFlaggedUntrusted(t *testing.T) {
	for _, action := range []string{"", "allow"} {
		srv, _ := stubGuard(t, maskedResponse(nil))
		cfg := testConfig(srv.URL)
		cfg.TransformAction = action
		cfg.applyDefaults()

		res := invokeHook(t, cfg, event("post_mcp_tool_use", map[string]any{"mcp_tool_name": "t", "mcp_result": "sk-123"}))
		if res.code != exitBlock || !strings.Contains(res.stderr, "untrusted") {
			t.Errorf("transform_action=%q cascade: result not flagged: %+v", action, res)
		}
		out := decodeDevinOutput(t, invokeHook(t, cfg, devinEvent(devinPostToolUse, map[string]any{
			"tool_name": "mcp__notes__fetch", "tool_input": map[string]any{"id": 1}, "tool_response": "sk-123",
		})).stdout)
		if out.Decision != "block" {
			t.Errorf("transform_action=%q devin: result not flagged: %+v", action, out)
		}
	}
}
