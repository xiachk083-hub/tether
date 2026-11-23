// Package mcp implements a stateless MCP Streamable HTTP JSON-RPC endpoint.
package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/xiachk083-hub/tether/internal/config"
	"github.com/xiachk083-hub/tether/internal/tools"
)

const maxRequestBody = 4 << 20

// Handler serves POST /mcp JSON-RPC requests and DELETE /mcp session cleanup.
type Handler struct {
	registry *tools.Registry
}

// New creates an MCP handler.
func New(registry *tools.Registry) *Handler {
	return &Handler{registry: registry}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		h.handlePost(w, r)
	case http.MethodDelete:
		// Stateless transport: there is no session to terminate.
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "GET /mcp is not supported by this stateless server", http.StatusMethodNotAllowed)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handlePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "request body is too large or unreadable")
		return
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		writeRPCError(w, json.RawMessage("null"), -32700, "empty request body")
		return
	}
	if strings.HasPrefix(trimmed, "[") {
		writeRPCError(w, json.RawMessage("null"), -32600, "batch JSON-RPC requests are not supported")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "parse error")
		return
	}
	id := req.ID
	notification := id == nil
	if notification {
		id = json.RawMessage("null")
	}
	if req.JSONRPC != "2.0" {
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCError(w, id, -32600, "jsonrpc must be \"2.0\"")
		return
	}
	if strings.TrimSpace(req.Method) == "" {
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCError(w, id, -32600, "method is required")
		return
	}
	if notification {
		// Per Streamable HTTP, accepted notifications return 202 with no body.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	result, rpcErr := h.dispatch(req)
	if rpcErr != nil {
		writeRPCError(w, id, rpcErr.Code, rpcErr.Message)
		return
	}
	writeRPCResult(w, id, result)
}

func (h *Handler) dispatch(req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		protocolVersion := "2025-03-26"
		if len(req.Params) > 0 {
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return nil, &rpcError{Code: -32602, Message: "invalid initialize params"}
			}
			if params.ProtocolVersion != "" {
				protocolVersion = params.ProtocolVersion
			}
		}
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "tether",
				"version": config.Version,
			},
		}, nil
	case "notifications/initialized":
		return map[string]any{}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": h.registry.Definitions()}, nil
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if len(req.Params) == 0 {
			return nil, &rpcError{Code: -32602, Message: "tools/call requires name and arguments"}
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid tools/call params"}
		}
		if strings.TrimSpace(params.Name) == "" {
			return nil, &rpcError{Code: -32602, Message: "tools/call name is required"}
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		value, err := h.registry.Call(params.Name, params.Arguments)
		if err != nil {
			if err == tools.ErrUnknownTool {
				return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}
			}
			return nil, &rpcError{Code: -32603, Message: err.Error()}
		}
		text, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			return nil, &rpcError{Code: -32603, Message: "could not serialize tool result"}
		}
		return map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(text)}},
			"isError": toolFailed(value),
		}, nil
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
}

func toolFailed(value map[string]any) bool {
	if okValue, present := value["ok"]; present {
		if ok, isBool := okValue.(bool); isBool {
			return !ok
		}
	}
	return false
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   rpcError{Code: code, Message: message},
	})
}
