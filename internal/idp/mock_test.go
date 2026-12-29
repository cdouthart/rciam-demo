package idp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMockIDPFullLifecycle(t *testing.T) {
	var srv *httptest.Server
	var mock *MockIDP
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mock.ServeHTTP(w, r)
	}))
	defer srv.Close()

	var err error
	mock, err = NewMockIDP(srv.URL, "agent-client", "agent-sec", "svc-indexer-bot", "bot-sec")
	if err != nil {
		t.Fatalf("NewMockIDP: %v", err)
	}

	// 1. Authorize with PKCE S256
	verifier := "test-code-verifier-0123456789-abcdefghij"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	form := url.Values{
		"decision":              {"approve"},
		"client_id":             {"agent-client"},
		"redirect_uri":          {"http://localhost:8888/auth/callback"},
		"scope":                 {"openid profile mcp:read mcp:admin"},
		"resource":              {"http://localhost:8888/mcp"},
		"state":                 {"st1"},
		"nonce":                 {"nn1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	resp, err := client.PostForm(srv.URL+"/authorize", form)
	if err != nil {
		t.Fatalf("POST /authorize: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302, got %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code in redirect %s", loc)
	}

	// 2. Exchange authorization code
	tokResp := postToken(t, srv.URL+"/token", "agent-client", "agent-sec", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"http://localhost:8888/auth/callback"},
		"code_verifier": {verifier},
		"resource":      {"http://localhost:8888/mcp"},
	})
	userAT := tokResp["access_token"].(string)
	if userAT == "" {
		t.Fatal("missing user access_token")
	}

	// 3. RFC 8693 OBO Token Exchange (downscope to mcp:read)
	oboResp := postToken(t, srv.URL+"/token", "agent-client", "agent-sec", url.Values{
		"grant_type":         {grantTokenExchange},
		"subject_token":      {userAT},
		"subject_token_type": {tokenTypeAccess},
		"scope":              {"mcp:read"},
		"resource":           {"http://localhost:8888/mcp"},
	})
	oboAT := oboResp["access_token"].(string)
	dec, err := DecodeUnverified(oboAT)
	if err != nil {
		t.Fatalf("DecodeUnverified OBO: %v", err)
	}
	if dec.Payload["scope"] != "mcp:read" {
		t.Fatalf("expected downscoped mcp:read, got %v", dec.Payload["scope"])
	}
	act, ok := dec.Payload["act"].(map[string]any)
	if !ok || act["sub"] != "agent-client" {
		t.Fatalf("expected act.sub=agent-client, got %v", dec.Payload["act"])
	}

	// 4. NHI Client Credentials token
	nhiResp := postToken(t, srv.URL+"/token", "svc-indexer-bot", "bot-sec", url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"mcp:index"},
		"resource":   {"http://localhost:8888/mcp"},
	})
	nhiAT := nhiResp["access_token"].(string)

	// 5. Stateless JWKS verification works for OBO token
	disc := NewDiscoveryClient(srv.URL, srv.Client())
	if _, err := VerifyStateless(context.Background(), oboAT, srv.URL, "http://localhost:8888/mcp", disc); err != nil {
		t.Fatalf("VerifyStateless OBO failed: %v", err)
	}

	// 6. Revoke root user token -> cascades to OBO on introspect, NHI stays active
	revReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/revoke", strings.NewReader(url.Values{"token": {userAT}}.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revResp, err := srv.Client().Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: err=%v status=%v", err, revResp)
	}
	revResp.Body.Close()

	if introspect(t, srv.URL+"/introspect", oboAT)["active"] != false {
		t.Fatal("expected OBO token to be inactive after parent session revocation")
	}
	if introspect(t, srv.URL+"/introspect", nhiAT)["active"] != true {
		t.Fatal("expected NHI token to remain active after user session revocation")
	}
}

func postToken(t *testing.T, endpoint, id, sec string, form url.Values) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, sec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s returned %d", endpoint, resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return out
}

func introspect(t *testing.T, endpoint, tok string) map[string]any {
	t.Helper()
	resp, err := http.PostForm(endpoint, url.Values{"token": {tok}})
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode introspect response: %v", err)
	}
	return out
}
