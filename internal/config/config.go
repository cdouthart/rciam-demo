package config

import (
	"flag"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// Config holds all runtime settings for the Glass-Box MCP Auth Workbench.
type Config struct {
	ListenAddr       string `json:"listen_addr"`
	BaseURL          string `json:"base_url"`
	MockIDP          bool   `json:"mock_idp"`
	OIDCIssuer       string `json:"oidc_issuer"`
	OIDCClientID     string `json:"oidc_client_id"`
	OIDCClientSecret string `json:"-"`
	NHIClientID      string `json:"nhi_client_id"`
	NHIClientSecret  string `json:"-"`
	MCPResourceURI   string `json:"mcp_resource_uri"`
	RedirectURI      string `json:"redirect_uri"`
}

// Load parses .env (if present), environment variables, and CLI flags.
func Load() *Config {
	_ = godotenv.Load()

	cfg := &Config{
		ListenAddr:       envOrDefault("LISTEN_ADDR", ":8888"),
		BaseURL:          strings.TrimRight(envOrDefault("BASE_URL", "http://localhost:8888"), "/"),
		MockIDP:          envBool("MOCK_IDP", false),
		OIDCIssuer:       strings.TrimRight(os.Getenv("OIDC_ISSUER"), "/"),
		OIDCClientID:     envOrDefault("OIDC_CLIENT_ID", "mcp-workbench-agent"),
		OIDCClientSecret: envOrDefault("OIDC_CLIENT_SECRET", "workbench-demo-secret"),
		NHIClientID:      envOrDefault("NHI_CLIENT_ID", "svc-indexer-bot"),
		NHIClientSecret:  envOrDefault("NHI_CLIENT_SECRET", "indexer-bot-secret"),
		MCPResourceURI:   envOrDefault("MCP_RESOURCE_URI", "http://localhost:8888/mcp"),
	}

	mockFlag := flag.Bool("mock-idp", cfg.MockIDP, "Use the built-in Mock OIDC Provider instead of an external IdP")
	addrFlag := flag.String("addr", cfg.ListenAddr, "HTTP listen address (e.g. :8888)")
	flag.Parse()

	cfg.MockIDP = *mockFlag
	cfg.ListenAddr = *addrFlag

	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:8888"
	}
	if cfg.MockIDP {
		cfg.OIDCIssuer = cfg.BaseURL + "/mock-idp"
	} else if cfg.OIDCIssuer == "" {
		cfg.OIDCIssuer = "http://localhost:8080/t/mcp-demo"
	}
	cfg.RedirectURI = cfg.BaseURL + "/auth/callback"
	return cfg
}

// PublicView returns a safe copy of config without secrets for the Web UI.
func (c *Config) PublicView() Config {
	out := *c
	out.OIDCClientSecret = ""
	out.NHIClientSecret = ""
	return out
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
