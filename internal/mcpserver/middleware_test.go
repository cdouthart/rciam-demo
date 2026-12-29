package mcpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rciam/mcp-auth-workbench/internal/idp"
	"github.com/rciam/mcp-auth-workbench/internal/trace"
)

func TestMiddlewareScopeAndRevocationModes(t *testing.T) {
	var idpSrv *httptest.Server
	var mock *idp.MockIDP
	idpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mock.ServeHTTP(w, r)
	}))
	defer idpSrv.Close()

	var err error
	mock, err = idp.NewMockIDP(idpSrv.URL, "agent", "sec", "svc-indexer-bot", "bot-sec")
	if err != nil {
		t.Fatalf("NewMockIDP: %v", err)
	}

	disc := idp.NewDiscoveryClient(idpSrv.URL, idpSrv.Client())
	broker := trace.NewBroker(20)
	resource := "http://localhost:8888/mcp"
	srv := New(resource, idpSrv.URL, "http://localhost:8888", "agent", "sec", disc, broker)

	// Mint NHI token (mcp:index only)
	req, _ := http.NewRequest(http.MethodPost, idpSrv.URL+"/token", strings.NewReader(url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"mcp:index"},
		"resource":   {resource},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("svc-indexer-bot", "bot-sec")
	resp, err := idpSrv.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("mint NHI failed: %v", err)
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tokResp)
	resp.Body.Close()

	// 1. Missing token -> 401 with WWW-Authenticate
	rec := callMCP(srv.Handler(), "", "read_docs")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("expected 401 invalid_token, got %d hdr=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// 2. NHI token calling delete_docs -> 403 insufficient_scope
	rec = callMCP(srv.Handler(), tokResp.AccessToken, "delete_docs")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Fatalf("expected 403 insufficient_scope, got %d hdr=%q body=%s", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
	}

	// 3. NHI token calling reindex_corpus -> 200 OK
	rec = callMCP(srv.Handler(), tokResp.AccessToken, "reindex_corpus")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for reindex_corpus, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Revoke NHI token -> still 200 in Stateless JWKS mode
	revResp, _ := idpSrv.Client().PostForm(idpSrv.URL+"/revoke", url.Values{"token": {tokResp.AccessToken}})
	revResp.Body.Close()
	rec = callMCP(srv.Handler(), tokResp.AccessToken, "reindex_corpus")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK in JWKS mode even after revoke, got %d", rec.Code)
	}

	// 5. Switch to RFC 7662 Introspection -> immediately 401 invalid_token
	if err := srv.Middleware.SetMode(ModeIntrospect); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	rec = callMCP(srv.Handler(), tokResp.AccessToken, "reindex_corpus")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 in introspect mode after revoke, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func callMCP(h http.Handler, bearer, tool string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": map[string]any{}},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
