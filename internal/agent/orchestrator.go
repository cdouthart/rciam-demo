package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rciam/mcp-auth-workbench/internal/config"
	"github.com/rciam/mcp-auth-workbench/internal/idp"
	"github.com/rciam/mcp-auth-workbench/internal/mcpserver"
	"github.com/rciam/mcp-auth-workbench/internal/trace"
)

const (
	defaultUserScopes = "openid profile mcp:read mcp:write mcp:admin"
	grantExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess   = "urn:ietf:params:oauth:token-type:access_token"
)

// Callout is a plain-English explanation of the last action shown in the Center column.
type Callout struct {
	Tone    string `json:"tone"` // info, ok, warn, error
	Title   string `json:"title"`
	Message string `json:"message"`
}

// Orchestrator implements the agent backend API, SSE stream, and OAuth/MCP flows.
type Orchestrator struct {
	Config     *config.Config
	Discovery  *idp.DiscoveryClient
	MCPServer  *mcpserver.Server
	Broker     *trace.Broker
	Store      *Store
	HTTPClient *http.Client

	mu      sync.RWMutex
	callout *Callout
}

// NewOrchestrator constructs the Orchestrator.
func NewOrchestrator(cfg *config.Config, disc *idp.DiscoveryClient, mcpSrv *mcpserver.Server, broker *trace.Broker) *Orchestrator {
	return &Orchestrator{
		Config:     cfg,
		Discovery:  disc,
		MCPServer:  mcpSrv,
		Broker:     broker,
		Store:      NewStore(),
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
		callout: &Callout{
			Tone:    "info",
			Title:   "Ready to explore MCP OAuth 2.1",
			Message: "Start with Step 1 to sign in as a human user with broad scopes, then mint a least-privilege On-Behalf-Of (OBO) token for the AI agent.",
		},
	}
}

// RegisterRoutes mounts all /api/*, /events, and /auth/callback routes onto mux.
func (o *Orchestrator) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/state", o.handleState)
	mux.HandleFunc("GET /events", o.handleSSE)
	mux.HandleFunc("GET /api/events", o.handleSSE)
	mux.HandleFunc("POST /api/mode", o.handleSetMode)
	mux.HandleFunc("POST /api/auth/login", o.handleLoginStart)
	mux.HandleFunc("GET /auth/callback", o.handleAuthCallback)
	mux.HandleFunc("POST /api/obo/exchange", o.handleOBOExchange)
	mux.HandleFunc("POST /api/nhi/token", o.handleNHIToken)
	mux.HandleFunc("POST /api/mcp/call", o.handleMCPCall)
	mux.HandleFunc("POST /api/revoke", o.handleRevoke)
	mux.HandleFunc("POST /api/reset", o.handleReset)
}

func (o *Orchestrator) stateSnapshot() map[string]any {
	o.mu.RLock()
	co := o.callout
	o.mu.RUnlock()
	return map[string]any{
		"config":          o.Config.PublicView(),
		"validation_mode": o.MCPServer.Middleware.Mode(),
		"nodes":           o.Store.List(),
		"traces":          o.Broker.Entries(),
		"callout":         co,
	}
}

func (o *Orchestrator) setCallout(tone, title, msg string) {
	o.mu.Lock()
	o.callout = &Callout{Tone: tone, Title: title, Message: msg}
	o.mu.Unlock()
}

func (o *Orchestrator) broadcastState() {
	o.Broker.Broadcast("state", o.stateSnapshot())
}

func (o *Orchestrator) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, o.stateSnapshot())
}

func (o *Orchestrator) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := o.Broker.Subscribe()
	defer unsub()

	send := func(evtType string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evtType, b)
		flusher.Flush()
	}

	// Immediately send current state on connect.
	send("state", o.stateSnapshot())

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case evt, ok := <-ch:
			if !ok {
				return
			}
			send(evt.Type, evt.Payload)
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (o *Orchestrator) handleSetMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := o.MCPServer.Middleware.SetMode(body.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Mode == mcpserver.ModeIntrospect {
		o.setCallout("warn", "Switched to RFC 7662 Active Introspection", "Every /mcp call now checks the IdP's /introspect endpoint in real time. Revoking the user's root session will immediately block derived OBO tokens.")
	} else {
		o.setCallout("info", "Switched to Stateless JWKS Mode", "The MCP server validates JWT signatures locally using cached JWKS keys. Fast with zero IdP round-trips — but revoked tokens stay valid until they expire.")
	}
	o.broadcastState()
	writeJSON(w, http.StatusOK, map[string]string{"validation_mode": body.Mode})
}

func (o *Orchestrator) handleLoginStart(w http.ResponseWriter, r *http.Request) {
	meta, err := o.Discovery.Metadata(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "OIDC discovery failed: "+err.Error())
		return
	}

	verifier := randomB64(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomB64(16)
	nonce := randomB64(16)

	o.Store.SavePending(&pendingAuth{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  o.Config.RedirectURI,
		Resource:     o.Config.MCPResourceURI,
		Scope:        defaultUserScopes,
		CreatedAt:    time.Now(),
	})

	u, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "invalid authorization_endpoint")
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", o.Config.OIDCClientID)
	q.Set("redirect_uri", o.Config.RedirectURI)
	q.Set("scope", defaultUserScopes)
	q.Set("resource", o.Config.MCPResourceURI)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	o.Broker.Record(trace.Entry{
		Category:   "oauth",
		Title:      "GET /authorize (PKCE S256 + RFC 8707)",
		Method:     http.MethodGet,
		URL:        u.String(),
		StatusCode: http.StatusFound,
		Summary:    "Redirecting user to IdP with PKCE challenge and resource=" + o.Config.MCPResourceURI,
	})

	o.setCallout("info", "Waiting for User Login…", "Complete sign-in in the authorization window to receive a broad user access token (mcp:read mcp:write mcp:admin).")
	o.broadcastState()

	writeJSON(w, http.StatusOK, map[string]string{
		"auth_url": u.String(),
		"state":    state,
	})
}

func (o *Orchestrator) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	if errCode := r.URL.Query().Get("error"); errCode != "" {
		desc := r.URL.Query().Get("error_description")
		o.setCallout("error", "Login Cancelled or Failed", fmt.Sprintf("%s: %s", errCode, desc))
		o.broadcastState()
		renderCallbackPage(w, false, "Login failed: "+errCode)
		return
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	pending, ok := o.Store.PopPending(state)
	if !ok {
		renderCallbackPage(w, false, "Invalid or expired OAuth state parameter.")
		return
	}

	meta, err := o.Discovery.Metadata(r.Context())
	if err != nil {
		renderCallbackPage(w, false, "OIDC discovery failed: "+err.Error())
		return
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {pending.RedirectURI},
		"code_verifier": {pending.CodeVerifier},
		"resource":      {pending.Resource},
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		renderCallbackPage(w, false, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(o.Config.OIDCClientID, o.Config.OIDCClientSecret)

	start := time.Now()
	resp, err := o.HTTPClient.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		renderCallbackPage(w, false, "Token exchange failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	o.Broker.Record(trace.Entry{
		Category:   "oauth",
		Title:      "POST /token (authorization_code + PKCE)",
		Method:     http.MethodPost,
		URL:        meta.TokenEndpoint,
		StatusCode: resp.StatusCode,
		ReqHeaders: map[string]string{
			"Content-Type":  "application/x-www-form-urlencoded",
			"Authorization": "Basic " + o.Config.OIDCClientID + ":***",
		},
		ReqBody:    form.Encode(),
		RespBody:   prettyJSON(respBytes),
		DurationMs: dur,
		Summary:    "Exchanged authorization code + PKCE code_verifier for User Access Token, ID Token, and Refresh Token.",
	})

	if resp.StatusCode != http.StatusOK {
		o.setCallout("error", "Authorization Code Exchange Failed", fmt.Sprintf("IdP returned HTTP %d. Check the Wire Inspector for details.", resp.StatusCode))
		o.broadcastState()
		renderCallbackPage(w, false, fmt.Sprintf("Token endpoint returned HTTP %d", resp.StatusCode))
		return
	}

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.Unmarshal(respBytes, &tokResp); err != nil {
		renderCallbackPage(w, false, "Invalid JSON from token endpoint")
		return
	}

	label := "User Session (Broad Scopes)"
	if dec, err := idp.DecodeUnverified(tokResp.AccessToken); err == nil {
		if name, ok := dec.Payload["name"].(string); ok && name != "" {
			label = name + " (Root User)"
		} else if pref, ok := dec.Payload["preferred_username"].(string); ok && pref != "" {
			label = pref + " (Root User)"
		}
	}

	o.Store.AddNode("user_session", "", label, tokResp.AccessToken, tokResp.IDToken, tokResp.RefreshToken)
	o.setCallout("ok", "Step 1 Complete — User Logged In", "You now hold a broad user token (mcp:read mcp:write mcp:admin). Never hand this directly to an AI agent! Next, mint a downscoped OBO token in Step 2.")
	o.broadcastState()
	renderCallbackPage(w, true, "Signed in successfully! Returning to the Glass-Box Workbench…")
}

func (o *Orchestrator) handleOBOExchange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ParentID string `json:"parent_id"`
		Scope    string `json:"scope"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Scope == "" {
		body.Scope = "mcp:read"
	}

	var parent *TokenNode
	var ok bool
	if body.ParentID != "" {
		parent, ok = o.Store.Get(body.ParentID)
	} else {
		parent, ok = o.Store.LatestByKind("user_session")
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "no user session found — run Step 1 (Login User) first")
		return
	}

	meta, err := o.Discovery.Metadata(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "OIDC discovery failed: "+err.Error())
		return
	}

	form := url.Values{
		"grant_type":         {grantExchange},
		"subject_token":      {parent.AccessToken},
		"subject_token_type": {tokenTypeAccess},
		"scope":              {body.Scope},
		"resource":           {o.Config.MCPResourceURI},
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(o.Config.OIDCClientID, o.Config.OIDCClientSecret)

	start := time.Now()
	resp, err := o.HTTPClient.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	o.Broker.Record(trace.Entry{
		Category:   "oauth",
		Title:      "POST /token (RFC 8693 OBO Token Exchange)",
		Method:     http.MethodPost,
		URL:        meta.TokenEndpoint,
		StatusCode: resp.StatusCode,
		ReqHeaders: map[string]string{
			"Content-Type":  "application/x-www-form-urlencoded",
			"Authorization": "Basic " + o.Config.OIDCClientID + ":***",
		},
		ReqBody:    fmt.Sprintf("grant_type=%s&subject_token_type=%s&scope=%s&resource=%s&subject_token=<user-jwt>", grantExchange, tokenTypeAccess, body.Scope, o.Config.MCPResourceURI),
		RespBody:   prettyJSON(respBytes),
		DurationMs: dur,
		Summary:    "Downscoped user token to '" + body.Scope + "' with actor claim (act) for least-privilege MCP calls.",
	})

	if resp.StatusCode != http.StatusOK {
		o.setCallout("error", "OBO Token Exchange Failed", fmt.Sprintf("IdP rejected token exchange (HTTP %d). Check Wire Inspector.", resp.StatusCode))
		o.broadcastState()
		writeErr(w, resp.StatusCode, string(respBytes))
		return
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.Unmarshal(respBytes, &tokResp)

	node := o.Store.AddNode("obo_token", parent.ID, "OBO Agent Token ("+tokResp.Scope+")", tokResp.AccessToken, "", "")
	o.setCallout("ok", "Step 2 Complete — Downscoped OBO Token Minted", "Compare the Parent User Token and Child OBO Token side-by-side on the right: scope shrank to '"+tokResp.Scope+"', lifetime shortened, and an act claim records which agent is acting on behalf of the user.")
	o.broadcastState()
	writeJSON(w, http.StatusOK, node)
}

func (o *Orchestrator) handleNHIToken(w http.ResponseWriter, r *http.Request) {
	meta, err := o.Discovery.Metadata(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "OIDC discovery failed: "+err.Error())
		return
	}

	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"mcp:index"},
		"resource":   {o.Config.MCPResourceURI},
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(o.Config.NHIClientID, o.Config.NHIClientSecret)

	start := time.Now()
	resp, err := o.HTTPClient.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	o.Broker.Record(trace.Entry{
		Category:   "oauth",
		Title:      "POST /token (client_credentials NHI)",
		Method:     http.MethodPost,
		URL:        meta.TokenEndpoint,
		StatusCode: resp.StatusCode,
		ReqHeaders: map[string]string{
			"Content-Type":  "application/x-www-form-urlencoded",
			"Authorization": "Basic " + o.Config.NHIClientID + ":***",
		},
		ReqBody:    form.Encode(),
		RespBody:   prettyJSON(respBytes),
		DurationMs: dur,
		Summary:    "Authenticated autonomous background service '" + o.Config.NHIClientID + "' with no human user session.",
	})

	if resp.StatusCode != http.StatusOK {
		o.setCallout("error", "NHI Token Request Failed", fmt.Sprintf("IdP rejected client_credentials (HTTP %d). Check Wire Inspector.", resp.StatusCode))
		o.broadcastState()
		writeErr(w, resp.StatusCode, string(respBytes))
		return
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(respBytes, &tokResp)

	node := o.Store.AddNode("nhi_token", "", o.Config.NHIClientID+" (NHI Workload)", tokResp.AccessToken, "", "")
	o.setCallout("ok", "NHI Workload Token Acquired", "Registered as a separate root node in the lineage tree (sub: "+o.Config.NHIClientID+"). Revoking a human user session will NOT affect this autonomous workload.")
	o.broadcastState()
	writeJSON(w, http.StatusOK, node)
}

func (o *Orchestrator) handleMCPCall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tool    string `json:"tool"`
		TokenID string `json:"token_id"`
		Args    map[string]any `json:"args"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Tool == "" {
		writeErr(w, http.StatusBadRequest, "tool is required")
		return
	}

	var node *TokenNode
	var ok bool
	if body.TokenID != "" {
		node, ok = o.Store.Get(body.TokenID)
	} else {
		switch body.Tool {
		case "reindex_corpus":
			node, ok = o.Store.LatestByKind("nhi_token")
		default:
			node, ok = o.Store.LatestByKind("obo_token")
			if !ok {
				node, ok = o.Store.LatestByKind("user_session")
			}
		}
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "no suitable token available for "+body.Tool+" — acquire a token first")
		return
	}

	args := body.Args
	if args == nil {
		args = map[string]any{}
	}
	rpcPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      time.Now().UnixMilli(),
		"method":  "tools/call",
		"params": map[string]any{
			"name":      body.Tool,
			"arguments": args,
		},
	}
	rpcBytes, _ := json.Marshal(rpcPayload)

	targetURL := o.Config.BaseURL + "/mcp"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(rpcBytes))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+node.AccessToken)

	start := time.Now()
	resp, err := o.HTTPClient.Do(req)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		writeErr(w, http.StatusBadGateway, "MCP call failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	wwwAuth := resp.Header.Get("WWW-Authenticate")
	mode := o.MCPServer.Middleware.Mode()

	summary := fmt.Sprintf("MCP tool '%s' called with %s (%s mode) -> HTTP %d", body.Tool, node.ID, mode, resp.StatusCode)
	o.Broker.Record(trace.Entry{
		Category:   "mcp",
		Title:      fmt.Sprintf("POST /mcp → %s (%s)", body.Tool, node.ID),
		Method:     http.MethodPost,
		URL:        targetURL,
		StatusCode: resp.StatusCode,
		ReqHeaders: map[string]string{
			"Content-Type":  "application/json",
			"Accept":        "application/json, text/event-stream",
			"Authorization": "Bearer " + node.AccessToken,
		},
		ReqBody:         prettyJSON(rpcBytes),
		RespBody:        prettyJSON(respBytes),
		WWWAuthenticate: wwwAuth,
		DurationMs:      dur,
		Summary:         summary,
	})

	switch {
	case resp.StatusCode == http.StatusOK && body.Tool == "read_docs" && node.ParentRevoked && mode == mcpserver.ModeJWKS:
		o.setCallout("warn", "Still Allowed in Stateless JWKS Mode (200 OK)", "The parent user session was REVOKED, yet this OBO token still worked because Stateless JWKS only checks signature and expiration locally. Switch to 'RFC 7662 Introspection' at the top and retry!")
	case resp.StatusCode == http.StatusUnauthorized && node.ParentRevoked && mode == mcpserver.ModeIntrospect:
		o.setCallout("ok", "Cascading Revocation Worked! (401 invalid_token)", "In RFC 7662 Introspection mode, revoking the user's root session immediately invalidated this derived OBO token. Try Step 5's NHI job to confirm background services stay online.")
	case resp.StatusCode == http.StatusForbidden && body.Tool == "delete_docs":
		o.setCallout("ok", "Least Privilege Enforced! (403 insufficient_scope)", "The downscoped OBO token only carries 'mcp:read', so the MCP server rejected 'delete_docs' (requires 'mcp:admin') with an RFC 9728 WWW-Authenticate header.")
	case resp.StatusCode == http.StatusOK && body.Tool == "delete_docs":
		o.setCallout("warn", "Destructive Tool Executed with Broad User Token", "Because the user's broad root token carries 'mcp:admin', delete_docs succeeded. This demonstrates why agents should use downscoped OBO tokens instead of raw user tokens!")
	case resp.StatusCode == http.StatusOK && body.Tool == "reindex_corpus":
		o.setCallout("ok", "NHI Workload Succeeded (200 OK)", "Autonomous service '"+node.Subject+"' executed 'reindex_corpus' using its own client_credentials token ('mcp:index'), completely independent of human user sessions.")
	case resp.StatusCode == http.StatusOK:
		o.setCallout("ok", fmt.Sprintf("MCP Call '%s' Allowed (200 OK)", body.Tool), fmt.Sprintf("Executed with token %s (%s mode).", node.ID, mode))
	default:
		o.setCallout("error", fmt.Sprintf("MCP Call '%s' Denied (HTTP %d)", body.Tool, resp.StatusCode), "Inspect the WWW-Authenticate challenge header and payload in the Wire Inspector.")
	}

	o.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status_code":      resp.StatusCode,
		"www_authenticate": wwwAuth,
		"token_id":         node.ID,
		"validation_mode":  mode,
		"body":             string(respBytes),
	})
}

func (o *Orchestrator) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TokenID string `json:"token_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	var node *TokenNode
	var ok bool
	if body.TokenID != "" {
		node, ok = o.Store.Get(body.TokenID)
	} else {
		node, ok = o.Store.LatestByKind("user_session")
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "no token found to revoke")
		return
	}

	meta, err := o.Discovery.Metadata(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "OIDC discovery failed: "+err.Error())
		return
	}
	if meta.RevocationEndpoint == "" {
		writeErr(w, http.StatusBadGateway, "IdP discovery metadata missing revocation_endpoint")
		return
	}

	clientID, clientSec := o.Config.OIDCClientID, o.Config.OIDCClientSecret
	if node.Kind == "nhi_token" {
		clientID, clientSec = o.Config.NHIClientID, o.Config.NHIClientSecret
	}

	// Revoke refresh token first if present, then access token (RFC 7009).
	tokensToRevoke := []struct{ Hint, Value string }{
		{"access_token", node.AccessToken},
	}
	if node.RefreshToken != "" {
		tokensToRevoke = append([]struct{ Hint, Value string }{{"refresh_token", node.RefreshToken}}, tokensToRevoke...)
	}

	lastStatus := http.StatusOK
	for _, t := range tokensToRevoke {
		form := url.Values{
			"token":           {t.Value},
			"token_type_hint": {t.Hint},
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, meta.RevocationEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, clientSec)

		start := time.Now()
		resp, err := o.HTTPClient.Do(req)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			writeErr(w, http.StatusBadGateway, "revoke request failed: "+err.Error())
			return
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		lastStatus = resp.StatusCode

		o.Broker.Record(trace.Entry{
			Category:   "revoke",
			Title:      fmt.Sprintf("POST /revoke (%s, %s)", node.ID, t.Hint),
			Method:     http.MethodPost,
			URL:        meta.RevocationEndpoint,
			StatusCode: resp.StatusCode,
			ReqHeaders: map[string]string{
				"Content-Type":  "application/x-www-form-urlencoded",
				"Authorization": "Basic " + clientID + ":***",
			},
			ReqBody:    fmt.Sprintf("token=<redacted>&token_type_hint=%s", t.Hint),
			RespBody:   string(respBytes),
			DurationMs: dur,
			Summary:    fmt.Sprintf("Revoked %s for %s via RFC 7009.", t.Hint, node.ID),
		})
	}

	o.Store.MarkRevoked(node.ID)
	o.setCallout("warn", fmt.Sprintf("Revoked %s (RFC 7009)", node.ID), "Now retry 'read_docs' with the derived OBO token! Watch the difference between Stateless JWKS mode (still 200) and RFC 7662 Introspection mode (401 invalid_token).")
	o.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{"revoked": node.ID, "status_code": lastStatus})
}

func (o *Orchestrator) handleReset(w http.ResponseWriter, _ *http.Request) {
	o.Store.Reset()
	o.Broker.Clear()
	o.setCallout("info", "Workbench Reset", "In-memory lineage graph and wire traces cleared. Start again at Step 1.")
	o.broadcastState()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func renderCallbackPage(w http.ResponseWriter, ok bool, message string) {
	color := "#22c55e"
	if !ok {
		color = "#ef4444"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html><head><meta charset="utf-8"><title>OAuth Callback</title>
<style>body{margin:0;background:#0b0f17;color:#e5e7eb;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}
.box{background:#111827;border:1px solid %s;border-radius:12px;padding:24px 28px;text-align:center;max-width:420px}
a{color:#60a5fa}</style></head>
<body><div class="box"><h2 style="margin-top:0;color:%s">%s</h2><p>%s</p><p><a href="/">Return to Workbench</a></p></div>
<script>
if (window.opener) {
  window.opener.postMessage({ type: "mcp_auth_done", ok: %t }, window.location.origin);
  setTimeout(() => window.close(), 400);
} else if (%t) {
  setTimeout(() => window.location.href = "/", 600);
}
</script></body></html>`, color, color, map[bool]string{true: "Authenticated", false: "Auth Error"}[ok], message, ok, ok)
}

func randomB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func prettyJSON(b []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		return buf.String()
	}
	return string(b)
}
