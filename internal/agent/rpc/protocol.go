package rpc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// ServicePath is the single unary gRPC method used by the agent transport.
	ServicePath = "/cg.AgentControl/Invoke"
	// MaxFrame bounds one gRPC message. A compiled policy is far smaller; the
	// bound exists so a compromised peer cannot ask the server to buffer forever.
	MaxFrame = 8 << 20
)

type request struct {
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type response struct {
	Payload json.RawMessage `json:"payload,omitempty"`
	Code    string          `json:"code,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// frame encodes one gRPC length-prefixed message. Compression is deliberately
// disabled (flag 0): policy payloads are small and a decompressor is another
// parser to defend.
func frame(payload []byte) ([]byte, error) {
	if len(payload) > MaxFrame {
		return nil, fmt.Errorf("rpc: message too large: %d", len(payload))
	}
	out := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out, nil
}

func unframe(raw []byte) ([]byte, error) {
	if len(raw) < 5 {
		return nil, errors.New("rpc: truncated gRPC frame")
	}
	if raw[0] != 0 {
		return nil, errors.New("rpc: compressed messages are not supported")
	}
	n := int(binary.BigEndian.Uint32(raw[1:5]))
	if n < 0 || n > MaxFrame || len(raw) != 5+n {
		return nil, fmt.Errorf("rpc: invalid gRPC frame length %d (body %d)", n, len(raw))
	}
	return raw[5:], nil
}

// RemoteError preserves the agent's stable refusal code so platform.StatusOf can
// still classify a refusal as a safety precondition after it crossed the wire.
type RemoteError struct {
	CodeValue string
	Message   string
}

func (e *RemoteError) Error() string {
	if e.CodeValue == "" {
		return "agent rpc: " + e.Message
	}
	return e.CodeValue + ": " + e.Message
}

// Code lets platform.StatusOf map a coded agent refusal to 423 instead of 500.
func (e *RemoteError) Code() string { return e.CodeValue }
