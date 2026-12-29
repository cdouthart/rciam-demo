package idp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	mockKeyID          = "mock-rsa-1"
	grantAuthCode      = "authorization_code"
	grantClientCreds   = "client_credentials"
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	tokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
)

type mockAuthCode struct {
	Code                string
	ClientID            string
	RedirectURI         string
	Scope               string
	Resource            string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
}

type mockTokenRecord struct {
	JTI       string
	Raw       string
	Kind      string // access, refresh, obo, nhi
	SessionID string // empty for NHI workload tokens
	Subject   string
	ClientID  string
	Scope     string
	Audience  string
	Actor     map[string]any
	IssuedAt  int64
	ExpiresAt int64
	Revoked   bool
}

type mockSession struct {
	ID      string
	Subject string
	Revoked bool
}

// MockIDP is a self-contained OIDC + OAuth 2.1 + RFC 8693/7009/7662 mock Identity Provider.
type MockIDP struct {
	Issuer          string
	UserClientID    string
	UserClientSec   string
	NHIClientID     string
	NHIClientSec    string
	privateKey      *rsa.PrivateKey
	mu              sync.RWMutex
	codes           map[string]*mockAuthCode
	sessions        map[string]*mockSession
	tokensByRaw     map[string]*mockTokenRecord
	tokensByJTI     map[string]*mockTokenRecord
	revokedSessions map[string]bool
	mux             *http.ServeMux
}

// NewMockIDP creates a ready-to-serve MockIDP mounted at the issuer path prefix.
func NewMockIDP(issuer, userClientID, userClientSecret, nhiClientID, nhiClientSecret string) (*MockIDP, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate mock RSA key: %w", err)
	}
	m := &MockIDP{
		Issuer:          strings.TrimRight(issuer, "/"),
		UserClientID:    userClientID,
		UserClientSec:   userClientSecret,
		NHIClientID:     nhiClientID,
		NHIClientSec:    nhiClientSecret,
		privateKey:      priv,
		codes:           make(map[string]*mockAuthCode),
		sessions:        make(map[string]*mockSession),
		tokensByRaw:     make(map[string]*mockTokenRecord),
		tokensByJTI:     make(map[string]*mockTokenRecord),
		revokedSessions: make(map[string]bool),
		mux:             http.NewServeMux(),
	}
	m.registerRoutes()
	return m, nil
}

func (m *MockIDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mux.ServeHTTP(w, r)
}

// PublicKey exposes the mock RSA public key (used in tests).
func (m *MockIDP) PublicKey() *rsa.PublicKey {
	return &m.privateKey.PublicKey
}

func (m *MockIDP) registerRoutes() {
	m.mux.HandleFunc("GET /.well-known/openid-configuration", m.handleDiscovery)
	m.mux.HandleFunc("GET /.well-known/oauth-authorization-server", m.handleDiscovery)
	m.mux.HandleFunc("GET /jwks.json", m.handleJWKS)
	m.mux.HandleFunc("GET /authorize", m.handleAuthorizeGet)
	m.mux.HandleFunc("POST /authorize", m.handleAuthorizePost)
	m.mux.HandleFunc("POST /token", m.handleToken)
	m.mux.HandleFunc("POST /revoke", m.handleRevoke)
	m.mux.HandleFunc("POST /introspect", m.handleIntrospect)
	m.mux.HandleFunc("GET /end-session", m.handleEndSession)
}

func (m *MockIDP) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                m.Issuer,
		"authorization_endpoint":                m.Issuer + "/authorize",
		"token_endpoint":                        m.Issuer + "/token",
		"jwks_uri":                              m.Issuer + "/jwks.json",
		"revocation_endpoint":                   m.Issuer + "/revoke",
		"introspection_endpoint":                m.Issuer + "/introspect",
		"end_session_endpoint":                  m.Issuer + "/end-session",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{grantAuthCode, grantClientCreds, grantTokenExchange},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "mcp:read", "mcp:write", "mcp:admin", "mcp:index"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
	})
}

func (m *MockIDP) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := &m.privateKey.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": mockKeyID,
				"n":   n,
				"e":   e,
			},
		},
	})
}

func (m *MockIDP) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	respType := q.Get("response_type")
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	scope := q.Get("scope")
	state := q.Get("state")
	nonce := q.Get("nonce")
	resource := q.Get("resource")
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")

	if respType != "code" || clientID == "" || redirectURI == "" {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "missing response_type=code, client_id, or redirect_uri")
		return
	}
	if challenge != "" && method != "S256" {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "only code_challenge_method=S256 is supported")
		return
	}

	data := struct {
		Action        string
		ClientID      string
		RedirectURI   string
		Scope         string
		Scopes        []string
		State         string
		Nonce         string
		Resource      string
		CodeChallenge string
		CodeMethod    string
	}{
		Action:        m.Issuer + "/authorize",
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		Scope:         scope,
		Scopes:        strings.Fields(scope),
		State:         state,
		Nonce:         nonce,
		Resource:      resource,
		CodeChallenge: challenge,
		CodeMethod:    method,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = mockLoginTmpl.Execute(w, data)
}

func (m *MockIDP) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	redirectURI := r.FormValue("redirect_uri")
	state := r.FormValue("state")
	if r.FormValue("decision") == "deny" {
		redir, _ := url.Parse(redirectURI)
		q := redir.Query()
		q.Set("error", "access_denied")
		if state != "" {
			q.Set("state", state)
		}
		redir.RawQuery = q.Encode()
		http.Redirect(w, r, redir.String(), http.StatusFound)
		return
	}

	code := randomToken("code_")
	m.mu.Lock()
	m.codes[code] = &mockAuthCode{
		Code:                code,
		ClientID:            r.FormValue("client_id"),
		RedirectURI:         redirectURI,
		Scope:               r.FormValue("scope"),
		Resource:            r.FormValue("resource"),
		Nonce:               r.FormValue("nonce"),
		CodeChallenge:       r.FormValue("code_challenge"),
		CodeChallengeMethod: r.FormValue("code_challenge_method"),
		ExpiresAt:           time.Now().Add(2 * time.Minute),
	}
	m.mu.Unlock()

	redir, err := url.Parse(redirectURI)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid redirect_uri")
		return
	}
	q := redir.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	redir.RawQuery = q.Encode()
	http.Redirect(w, r, redir.String(), http.StatusFound)
}

func (m *MockIDP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	grant := r.FormValue("grant_type")
	switch grant {
	case grantAuthCode:
		m.handleAuthCodeGrant(w, r)
	case grantTokenExchange:
		m.handleTokenExchangeGrant(w, r)
	case grantClientCreds:
		m.handleClientCredentialsGrant(w, r)
	default:
		writeOAuthErr(w, http.StatusBadRequest, "unsupported_grant_type", fmt.Sprintf("unsupported grant_type '%s'", grant))
	}
}

func (m *MockIDP) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request) {
	clientID, _ := extractClientAuth(r)
	if clientID == "" {
		clientID = r.FormValue("client_id")
	}
	code := r.FormValue("code")
	verifier := r.FormValue("code_verifier")
	redirectURI := r.FormValue("redirect_uri")

	m.mu.Lock()
	ac, ok := m.codes[code]
	if ok {
		delete(m.codes, code)
	}
	m.mu.Unlock()

	if !ok || time.Now().After(ac.ExpiresAt) {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return
	}
	if ac.RedirectURI != redirectURI {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}
	if ac.CodeChallenge != "" {
		sum := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if computed != ac.CodeChallenge {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier verification failed")
			return
		}
	}

	resource := r.FormValue("resource")
	if resource == "" {
		resource = ac.Resource
	}
	if resource == "" {
		resource = m.Issuer
	}

	now := time.Now()
	exp := now.Add(15 * time.Minute)
	sid := randomToken("sid_")
	jti := randomToken("jti_")
	sub := "usr-alice-001"

	accessClaims := jwt.MapClaims{
		"iss":                m.Issuer,
		"sub":                sub,
		"aud":                resource,
		"scope":              ac.Scope,
		"sid":                sid,
		"jti":                jti,
		"client_id":          clientID,
		"preferred_username": "alice.engineer",
		"name":               "Alice Engineer",
		"email":              "alice@example.com",
		"iat":                now.Unix(),
		"exp":                exp.Unix(),
	}
	accessJWT, err := m.signJWT(accessClaims)
	if err != nil {
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	idClaims := jwt.MapClaims{
		"iss":                m.Issuer,
		"sub":                sub,
		"aud":                clientID,
		"sid":                sid,
		"name":               "Alice Engineer",
		"preferred_username": "alice.engineer",
		"email":              "alice@example.com",
		"iat":                now.Unix(),
		"exp":                exp.Unix(),
	}
	if ac.Nonce != "" {
		idClaims["nonce"] = ac.Nonce
	}
	idJWT, err := m.signJWT(idClaims)
	if err != nil {
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	refreshTok := randomToken("rt_")
	m.mu.Lock()
	m.sessions[sid] = &mockSession{ID: sid, Subject: sub}
	m.tokensByRaw[accessJWT] = &mockTokenRecord{
		JTI: jti, Raw: accessJWT, Kind: "access", SessionID: sid,
		Subject: sub, ClientID: clientID, Scope: ac.Scope, Audience: resource,
		IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	}
	m.tokensByJTI[jti] = m.tokensByRaw[accessJWT]
	m.tokensByRaw[refreshTok] = &mockTokenRecord{
		JTI: randomToken("rtj_"), Raw: refreshTok, Kind: "refresh", SessionID: sid,
		Subject: sub, ClientID: clientID, Scope: ac.Scope, Audience: resource,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix(),
	}
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessJWT,
		"token_type":    "Bearer",
		"expires_in":    int64(900),
		"scope":         ac.Scope,
		"id_token":      idJWT,
		"refresh_token": refreshTok,
	})
}

func (m *MockIDP) handleTokenExchangeGrant(w http.ResponseWriter, r *http.Request) {
	clientID, _ := extractClientAuth(r)
	if clientID == "" {
		clientID = m.UserClientID
	}

	subjToken := r.FormValue("subject_token")
	subjType := r.FormValue("subject_token_type")
	if subjToken == "" || (subjType != tokenTypeAccess && subjType != tokenTypeJWT) {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "subject_token and supported subject_token_type are required")
		return
	}

	claims, err := m.verifyLocalJWT(subjToken)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "subject_token verification failed: "+err.Error())
		return
	}

	sid, _ := claims["sid"].(string)
	if sid != "" {
		m.mu.RLock()
		revoked := m.revokedSessions[sid]
		m.mu.RUnlock()
		if revoked {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_grant", "subject_token session has been revoked")
			return
		}
	}

	subjScopeStr, _ := claims["scope"].(string)
	subjScopes := scopeSet(subjScopeStr)
	reqScopeStr := strings.TrimSpace(r.FormValue("scope"))
	if reqScopeStr == "" {
		reqScopeStr = subjScopeStr
	} else {
		for _, s := range strings.Fields(reqScopeStr) {
			if !subjScopes[s] {
				writeOAuthErr(w, http.StatusBadRequest, "invalid_scope", fmt.Sprintf("scope '%s' exceeds subject_token scopes (downscoping required)", s))
				return
			}
		}
	}

	resource := r.FormValue("resource")
	if resource == "" {
		if aud, ok := claims["aud"].(string); ok {
			resource = aud
		} else {
			resource = m.Issuer
		}
	}

	sub, _ := claims["sub"].(string)
	act := map[string]any{"sub": clientID}
	if prevAct, ok := claims["act"].(map[string]any); ok {
		act["act"] = prevAct
	}

	now := time.Now()
	exp := now.Add(5 * time.Minute)
	if subjExp, ok := claimInt64(claims["exp"]); ok && subjExp < exp.Unix() {
		exp = time.Unix(subjExp, 0)
	}
	jti := randomToken("obo_")

	oboClaims := jwt.MapClaims{
		"iss":       m.Issuer,
		"sub":       sub,
		"aud":       resource,
		"scope":     reqScopeStr,
		"sid":       sid,
		"jti":       jti,
		"client_id": clientID,
		"act":       act,
		"iat":       now.Unix(),
		"exp":       exp.Unix(),
	}
	oboJWT, err := m.signJWT(oboClaims)
	if err != nil {
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	rec := &mockTokenRecord{
		JTI: jti, Raw: oboJWT, Kind: "obo", SessionID: sid,
		Subject: sub, ClientID: clientID, Scope: reqScopeStr, Audience: resource,
		Actor: act, IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	}
	m.mu.Lock()
	m.tokensByRaw[oboJWT] = rec
	m.tokensByJTI[jti] = rec
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":      oboJWT,
		"token_type":        "Bearer",
		"issued_token_type": tokenTypeAccess,
		"expires_in":        int64(exp.Sub(now).Seconds()),
		"scope":             reqScopeStr,
	})
}

func (m *MockIDP) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret := extractClientAuth(r)
	if clientID != m.NHIClientID || clientSecret != m.NHIClientSec {
		writeOAuthErr(w, http.StatusUnauthorized, "invalid_client", "invalid NHI client credentials")
		return
	}

	reqScope := strings.TrimSpace(r.FormValue("scope"))
	if reqScope == "" {
		reqScope = "mcp:index"
	}
	resource := r.FormValue("resource")
	if resource == "" {
		resource = m.Issuer
	}

	now := time.Now()
	exp := now.Add(10 * time.Minute)
	jti := randomToken("nhi_")

	claims := jwt.MapClaims{
		"iss":       m.Issuer,
		"sub":       clientID,
		"aud":       resource,
		"scope":     reqScope,
		"jti":       jti,
		"client_id": clientID,
		"iat":       now.Unix(),
		"exp":       exp.Unix(),
	}
	tok, err := m.signJWT(claims)
	if err != nil {
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}

	rec := &mockTokenRecord{
		JTI: jti, Raw: tok, Kind: "nhi", SessionID: "",
		Subject: clientID, ClientID: clientID, Scope: reqScope, Audience: resource,
		IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	}
	m.mu.Lock()
	m.tokensByRaw[tok] = rec
	m.tokensByJTI[jti] = rec
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   int64(600),
		"scope":        reqScope,
	})
}

func (m *MockIDP) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	tok := r.FormValue("token")
	if tok != "" {
		m.mu.Lock()
		if rec, ok := m.tokensByRaw[tok]; ok {
			rec.Revoked = true
			// Revoking a root user token (or refresh token) cascades to the entire session (sid).
			if rec.SessionID != "" && (rec.Kind == "access" || rec.Kind == "refresh") {
				m.revokedSessions[rec.SessionID] = true
				if sess, ok := m.sessions[rec.SessionID]; ok {
					sess.Revoked = true
				}
			}
		}
		m.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
}

func (m *MockIDP) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	raw := r.FormValue("token")
	if raw == "" {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	m.mu.RLock()
	rec, known := m.tokensByRaw[raw]
	revokedSess := false
	if known && rec.SessionID != "" {
		revokedSess = m.revokedSessions[rec.SessionID]
	}
	m.mu.RUnlock()

	if !known || rec.Revoked || revokedSess || time.Now().Unix() >= rec.ExpiresAt {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	resp := map[string]any{
		"active":     true,
		"sub":        rec.Subject,
		"scope":      rec.Scope,
		"aud":        rec.Audience,
		"client_id":  rec.ClientID,
		"iss":        m.Issuer,
		"iat":        rec.IssuedAt,
		"exp":        rec.ExpiresAt,
		"token_type": "Bearer",
		"jti":        rec.JTI,
	}
	if rec.SessionID != "" {
		resp["sid"] = rec.SessionID
	}
	if rec.Actor != nil {
		resp["act"] = rec.Actor
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *MockIDP) handleEndSession(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("Mock session ended"))
}

func (m *MockIDP) signJWT(claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = mockKeyID
	return tok.SignedString(m.privateKey)
}

func (m *MockIDP) verifyLocalJWT(raw string) (jwt.MapClaims, error) {
	tok, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected alg: %v", t.Header["alg"])
		}
		return &m.privateKey.PublicKey, nil
	}, jwt.WithIssuer(m.Issuer))
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok || !tok.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}
	return claims, nil
}

func extractClientAuth(r *http.Request) (string, string) {
	if u, p, ok := r.BasicAuth(); ok {
		return u, p
	}
	return r.FormValue("client_id"), r.FormValue("client_secret")
}

func randomToken(prefix string) string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func scopeSet(s string) map[string]bool {
	out := make(map[string]bool)
	for _, f := range strings.Fields(s) {
		out[f] = true
	}
	return out
}

func claimInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthErr(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

var mockLoginTmpl = template.Must(template.New("mock-login").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Mock OIDC Provider — Sign In</title>
  <style>
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:#0b0f17; color:#e5e7eb; display:grid; place-items:center; min-height:100vh; }
    .card { width:100%; max-width:440px; background:#111827; border:1px solid #263244; border-radius:14px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,.45); }
    .badge { display:inline-block; font-size:11px; font-weight:700; letter-spacing:.06em; text-transform:uppercase; padding:3px 8px; border-radius:999px; background:#1e3a5f; color:#7dd3fc; margin-bottom:10px; }
    h1 { margin:0 0 6px; font-size:20px; }
    p { margin:0 0 18px; color:#94a3b8; font-size:13px; line-height:1.5; }
    .meta { background:#0b1220; border:1px solid #1f2937; border-radius:10px; padding:12px; margin-bottom:18px; font-size:12px; }
    .row { display:flex; justify-content:space-between; gap:10px; padding:4px 0; border-bottom:1px solid #172033; }
    .row:last-child { border-bottom:none; }
    .k { color:#94a3b8; }
    .v { color:#f8fafc; font-family:ui-monospace, monospace; text-align:right; word-break:break-all; }
    .scopes { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
    .pill { font-size:11px; font-family:ui-monospace, monospace; padding:3px 8px; border-radius:6px; background:#172554; color:#93c5fd; border:1px solid #1d4ed8; }
    .btn { width:100%; padding:11px 14px; border:none; border-radius:8px; font-weight:600; font-size:14px; cursor:pointer; }
    .btn-primary { background:#3b82f6; color:#fff; margin-bottom:10px; }
    .btn-primary:hover { background:#2563eb; }
    .btn-ghost { background:transparent; color:#94a3b8; border:1px solid #334155; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">Built-in Mock OIDC Provider</span>
    <h1>Sign in as Alice Engineer</h1>
    <p><strong>{{.ClientID}}</strong> is requesting an OAuth 2.1 authorization code with PKCE (S256) on your behalf.</p>
    <div class="meta">
      <div class="row"><span class="k">Subject</span><span class="v">usr-alice-001</span></div>
      <div class="row"><span class="k">Resource (RFC 8707)</span><span class="v">{{.Resource}}</span></div>
      <div class="row"><span class="k">PKCE Method</span><span class="v">{{.CodeMethod}}</span></div>
      <div class="k" style="margin-top:8px;">Requested Scopes</div>
      <div class="scopes">{{range .Scopes}}<span class="pill">{{.}}</span>{{end}}</div>
    </div>
    <form method="POST" action="{{.Action}}">
      <input type="hidden" name="client_id" value="{{.ClientID}}" />
      <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}" />
      <input type="hidden" name="scope" value="{{.Scope}}" />
      <input type="hidden" name="state" value="{{.State}}" />
      <input type="hidden" name="nonce" value="{{.Nonce}}" />
      <input type="hidden" name="resource" value="{{.Resource}}" />
      <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}" />
      <input type="hidden" name="code_challenge_method" value="{{.CodeMethod}}" />
      <button type="submit" name="decision" value="approve" class="btn btn-primary">Approve &amp; Sign in as Alice Engineer</button>
      <button type="submit" name="decision" value="deny" class="btn btn-ghost">Cancel</button>
    </form>
  </div>
</body>
</html>`))
