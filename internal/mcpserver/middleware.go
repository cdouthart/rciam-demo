package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rciam/mcp-auth-workbench/internal/idp"
	"github.com/rciam/mcp-auth-workbench/internal/trace"
)

const (
	ModeJWKS       = "jwks"
	ModeIntrospect = "introspect"
)

type authCtxKey struct{}

// AuthInfo carries validated caller claims into MCP tool handlers.
type AuthInfo struct {
	ValidationMode string
	Subject        string
	ClientID       string
	Scope          string
	Audience       any
	Actor          any
	SessionID      string
}

// AuthFromContext retrieves AuthInfo set by AuthMiddleware.
func AuthFromContext(ctx context.Context) (AuthInfo, bool) {
	v, ok := ctx.Value(authCtxKey{}).(AuthInfo)
	return v, ok
}

// AuthMiddleware enforces OAuth 2.1 Bearer token validation in either Stateless JWKS or RFC 7662 Introspection mode.
type AuthMiddleware struct {
	ResourceURI  string
	Issuer       string
	BaseURL      string
	ClientID     string
	ClientSecret string
	Discovery    *idp.DiscoveryClient
	Broker       *trace.Broker
	HTTPClient   *http.Client

	mu   sync.RWMutex
	mode string
}

// NewAuthMiddleware constructs a middleware defaulting to Stateless JWKS mode.
func NewAuthMiddleware(resourceURI, issuer, baseURL, clientID, clientSecret string, disc *idp.DiscoveryClient, broker *trace.Broker) *AuthMiddleware {
	return &AuthMiddleware{
		ResourceURI:  resourceURI,
		Issuer:       issuer,
		BaseURL:      strings.TrimRight(baseURL, "/"),
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Discovery:    disc,
		Broker:       broker,
		HTTPClient:   &http.Client{Timeout: 10 * time.Second},
		mode:         ModeJWKS,
	}
}

// Mode returns the current validation mode ("jwks" or "introspect").
func (m *AuthMiddleware) Mode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// SetMode updates the validation mode ("jwks" or "introspect").
func (m *AuthMiddleware) SetMode(mode string) error {
	if mode != ModeJWKS && mode != ModeIntrospect {
		return fmt.Errorf("invalid validation mode %q (must be 'jwks' or 'introspect')", mode)
	}
	m.mu.Lock()
	m.mode = mode
	m.mu.Unlock()
	return nil
}

// Wrap protects an http.Handler with Bearer authentication and per-tool scope enforcement.
func (m *AuthMiddleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			m.writeChallenge(w, http.StatusUnauthorized, "invalid_token", "", "Missing Bearer access token")
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		if rawToken == "" {
			m.writeChallenge(w, http.StatusUnauthorized, "invalid_token", "", "Empty Bearer access token")
			return
		}

		mode := m.Mode()
		var info AuthInfo
		var err error

		if mode == ModeIntrospect {
			info, err = m.validateIntrospect(r.Context(), rawToken)
		} else {
			info, err = m.validateStateless(r.Context(), rawToken)
		}
		if err != nil {
			m.writeChallenge(w, http.StatusUnauthorized, "invalid_token", "", err.Error())
			return
		}
		info.ValidationMode = mode

		// Inspect JSON-RPC body (without consuming it) to enforce tool-specific scopes.
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if err != nil {
			m.writeChallenge(w, http.StatusBadRequest, "invalid_request", "", "Failed to read request body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		var rpc struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if json.Unmarshal(bodyBytes, &rpc) == nil && rpc.Method == "tools/call" && rpc.Params.Name != "" {
			reqScope := RequiredScopeForTool(rpc.Params.Name)
			if !idp.HasScope(info.Scope, reqScope) {
				desc := fmt.Sprintf("Token scope %q lacks required scope %q for tool %q", info.Scope, reqScope, rpc.Params.Name)
				m.writeChallenge(w, http.StatusForbidden, "insufficient_scope", reqScope, desc)
				return
			}
		}

		ctx := context.WithValue(r.Context(), authCtxKey{}, info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *AuthMiddleware) validateStateless(ctx context.Context, rawToken string) (AuthInfo, error) {
	claims, err := idp.VerifyStateless(ctx, rawToken, m.Issuer, m.ResourceURI, m.Discovery)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("Stateless JWKS validation failed: %w", err)
	}
	sub, _ := claims["sub"].(string)
	clientID, _ := claims["client_id"].(string)
	scope, _ := claims["scope"].(string)
	sid, _ := claims["sid"].(string)
	return AuthInfo{
		Subject:   sub,
		ClientID:  clientID,
		Scope:     scope,
		Audience:  claims["aud"],
		Actor:     claims["act"],
		SessionID: sid,
	}, nil
}

func (m *AuthMiddleware) validateIntrospect(ctx context.Context, rawToken string) (AuthInfo, error) {
	meta, err := m.Discovery.Metadata(ctx)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("discovery failed for introspection: %w", err)
	}
	if meta.IntrospectionEndpoint == "" {
		return AuthInfo{}, fmt.Errorf("IdP discovery metadata missing introspection_endpoint")
	}

	form := url.Values{
		"token":           {rawToken},
		"token_type_hint": {"access_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.IntrospectionEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return AuthInfo{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(m.ClientID, m.ClientSecret)

	start := time.Now()
	resp, err := m.HTTPClient.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return AuthInfo{}, fmt.Errorf("introspection request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var result map[string]any
	_ = json.Unmarshal(respBytes, &result)

	active, _ := result["active"].(bool)
	summary := "Token is ACTIVE (RFC 7662)"
	if !active {
		summary = "Token is INACTIVE / REVOKED — cascading failure enforced (RFC 7662)"
	}

	if m.Broker != nil {
		m.Broker.Record(trace.Entry{
			Category:   "introspect",
			Title:      "POST /introspect (RFC 7662)",
			Method:     http.MethodPost,
			URL:        meta.IntrospectionEndpoint,
			StatusCode: resp.StatusCode,
			ReqHeaders: map[string]string{
				"Content-Type":  "application/x-www-form-urlencoded",
				"Authorization": "Basic " + m.ClientID + ":***",
			},
			ReqBody:    "token=<redacted-jwt>&token_type_hint=access_token",
			RespBody:   prettyJSON(respBytes),
			DurationMs: dur,
			Summary:    summary,
		})
	}

	if resp.StatusCode != http.StatusOK {
		return AuthInfo{}, fmt.Errorf("introspection returned HTTP %d", resp.StatusCode)
	}
	if !active {
		return AuthInfo{}, fmt.Errorf("Token is inactive or revoked (RFC 7662 introspection)")
	}

	// Preserve act/aud claims from decoded token if IdP introspection response omits them.
	decoded, _ := idp.DecodeUnverified(rawToken)
	aud := result["aud"]
	if aud == nil && decoded != nil {
		aud = decoded.Payload["aud"]
	}
	if m.ResourceURI != "" && aud != nil && !idp.AudienceMatches(aud, m.ResourceURI) {
		return AuthInfo{}, fmt.Errorf("token audience %v does not match required resource %q", aud, m.ResourceURI)
	}

	act := result["act"]
	if act == nil && decoded != nil {
		act = decoded.Payload["act"]
	}
	sub, _ := result["sub"].(string)
	clientID, _ := result["client_id"].(string)
	scope, _ := result["scope"].(string)
	sid, _ := result["sid"].(string)

	return AuthInfo{
		Subject:   sub,
		ClientID:  clientID,
		Scope:     scope,
		Audience:  aud,
		Actor:     act,
		SessionID: sid,
	}, nil
}

func (m *AuthMiddleware) writeChallenge(w http.ResponseWriter, status int, errCode, scope, desc string) {
	metaURL := m.BaseURL + "/.well-known/oauth-protected-resource"
	var parts []string
	parts = append(parts, fmt.Sprintf(`error="%s"`, errCode))
	if scope != "" {
		parts = append(parts, fmt.Sprintf(`scope="%s"`, scope))
	}
	parts = append(parts, fmt.Sprintf(`error_description="%s"`, strings.ReplaceAll(desc, `"`, `'`)))
	parts = append(parts, fmt.Sprintf(`resource_metadata="%s"`, metaURL))

	wwwAuth := "Bearer " + strings.Join(parts, ", ")
	w.Header().Set("WWW-Authenticate", wwwAuth)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

func prettyJSON(b []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		return buf.String()
	}
	return string(b)
}
