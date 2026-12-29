package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/rciam/mcp-auth-workbench/internal/agent"
	"github.com/rciam/mcp-auth-workbench/internal/config"
	"github.com/rciam/mcp-auth-workbench/internal/idp"
	"github.com/rciam/mcp-auth-workbench/internal/mcpserver"
	"github.com/rciam/mcp-auth-workbench/internal/trace"
	"github.com/rciam/mcp-auth-workbench/web"
)

func main() {
	cfg := config.Load()
	broker := trace.NewBroker(120)
	mux := http.NewServeMux()

	if cfg.MockIDP {
		mock, err := idp.NewMockIDP(
			cfg.OIDCIssuer,
			cfg.OIDCClientID,
			cfg.OIDCClientSecret,
			cfg.NHIClientID,
			cfg.NHIClientSecret,
		)
		if err != nil {
			log.Fatalf("failed to initialize Mock OIDC Provider: %v", err)
		}
		mux.Handle("/mock-idp/", http.StripPrefix("/mock-idp", mock))
		log.Printf("[mock-idp] Built-in Mock OIDC Provider mounted at %s", cfg.OIDCIssuer)
	}

	disc := idp.NewDiscoveryClient(cfg.OIDCIssuer, &http.Client{Timeout: 10 * time.Second})
	mcpSrv := mcpserver.New(
		cfg.MCPResourceURI,
		cfg.OIDCIssuer,
		cfg.BaseURL,
		cfg.OIDCClientID,
		cfg.OIDCClientSecret,
		disc,
		broker,
	)

	// RFC 9728 Protected Resource Metadata + Streamable HTTP MCP Server
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", mcpSrv.ProtectedResourceMetadataHandler)
	mux.Handle("/mcp", mcpSrv.Handler())

	// Orchestrator Agent API + SSE + OAuth callback
	orch := agent.NewOrchestrator(cfg, disc, mcpSrv, broker)
	orch.RegisterRoutes(mux)

	// Embedded Glass-Box Web UI
	mux.Handle("/", web.StaticHandler())

	modeLabel := "LIVE OIDC (" + cfg.OIDCIssuer + ")"
	if cfg.MockIDP {
		modeLabel = "MOCK OIDC (offline built-in)"
	}

	fmt.Println("==========================================================")
	fmt.Printf("  Glass-Box MCP Auth Workbench\n")
	fmt.Printf("  Dashboard:    %s\n", cfg.BaseURL)
	fmt.Printf("  MCP Server:   %s/mcp\n", cfg.BaseURL)
	fmt.Printf("  RFC 9728:     %s/.well-known/oauth-protected-resource\n", cfg.BaseURL)
	fmt.Printf("  IdP Mode:     %s\n", modeLabel)
	fmt.Printf("  Resource URI: %s\n", cfg.MCPResourceURI)
	fmt.Println("==========================================================")

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
