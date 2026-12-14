package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

type Client struct {
	url  string
	http *http.Client
}

func NewClient(rawURL string, tlsConfig *tls.Config) (*Client, error) {
	if _, err := url.Parse(rawURL); err != nil {
		return nil, fmt.Errorf("rpc: invalid URL: %w", err)
	}
	transport := &http.Transport{
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
	}
	return &Client{url: rawURL + ServicePath, http: &http.Client{Transport: transport}}, nil
}

func (c *Client) invoke(ctx context.Context, method string, in any, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("rpc: encode %s: %w", method, err)
	}
	body, err := json.Marshal(request{Method: method, Payload: payload})
	if err != nil {
		return fmt.Errorf("rpc: encode request: %w", err)
	}
	framed, err := frame(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(framed))
	if err != nil {
		return fmt.Errorf("rpc: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	req.Header.Set("Grpc-Encoding", "identity")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("rpc: %s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxFrame+5))
	if err != nil {
		return fmt.Errorf("rpc: read %s: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rpc: %s: HTTP %d", method, resp.StatusCode)
	}
	if status := resp.Trailer.Get("Grpc-Status"); status != "" && status != "0" {
		msg := resp.Trailer.Get("Grpc-Message")
		if decoded, derr := url.QueryUnescape(msg); derr == nil {
			msg = decoded
		}
		code := ""
		if i := bytes.IndexByte([]byte(msg), ':'); i > 0 {
			code = msg[:i]
			msg = msg[i+1:]
		}
		return &RemoteError{CodeValue: code, Message: msg}
	}
	if len(raw) == 0 {
		return nil
	}
	env, err := unframe(raw)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env, out); err != nil {
		return fmt.Errorf("rpc: decode %s: %w", method, err)
	}
	return nil
}
