package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rciam/mcp-auth-workbench/internal/idp"
	"github.com/rciam/mcp-auth-workbench/internal/trace"
)

// Server wraps the embedded Streamable HTTP MCP server, auth middleware, and RFC 9728 metadata.
type Server struct {
	ResourceURI string
	Issuer      string
	BaseURL     string
	Middleware  *AuthMiddleware
	mcpHandler  http.Handler
}

type readDocsInput struct {
	Query string `json:"query,omitempty" jsonschema:"Optional search query over internal docs"`
}

type deleteDocsInput struct {
	DocumentID string `json:"document_id,omitempty" jsonschema:"Document ID to delete"`
}

type reindexInput struct {
	Corpus string `json:"corpus,omitempty" jsonschema:"Corpus name to reindex"`
}

// New builds the embedded MCP server with read_docs, delete_docs, and reindex_corpus tools.
func New(resourceURI, issuer, baseURL, clientID, clientSecret string, disc *idp.DiscoveryClient, broker *trace.Broker) *Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "glass-box-mcp-server",
		Version: "1.0.0",
	}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "read_docs",
		Description: "Read internal knowledge-base documents (requires scope: mcp:read)",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in readDocsInput) (*mcp.CallToolResult, map[string]any, error) {
		auth, _ := AuthFromContext(ctx)
		query := in.Query
		if query == "" {
			query = "oauth-2.1"
		}
		out := map[string]any{
			"tool":            "read_docs",
			"query":           query,
			"validation_mode": auth.ValidationMode,
			"caller": map[string]any{
				"sub":       auth.Subject,
				"client_id": auth.ClientID,
				"scope":     auth.Scope,
				"act":       auth.Actor,
			},
			"documents": []map[string]string{
				{"id": "doc-101", "title": "OAuth 2.1 for MCP Servers", "snippet": "Protected resource metadata (RFC 9728) enables dynamic authorization discovery."},
				{"id": "doc-102", "title": "On-Behalf-Of Delegation (RFC 8693)", "snippet": "Agents should exchange broad user tokens for short-lived, downscoped tokens carrying an act claim."},
			},
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		text, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
		}, out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "delete_docs",
		Description: "Delete internal knowledge-base documents (requires scope: mcp:admin)",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in deleteDocsInput) (*mcp.CallToolResult, map[string]any, error) {
		auth, _ := AuthFromContext(ctx)
		docID := in.DocumentID
		if docID == "" {
			docID = "doc-101"
		}
		out := map[string]any{
			"tool":            "delete_docs",
			"deleted_id":      docID,
			"warning":         "Executed privileged destructive action using broad mcp:admin scope!",
			"validation_mode": auth.ValidationMode,
			"caller": map[string]any{
				"sub":       auth.Subject,
				"client_id": auth.ClientID,
				"scope":     auth.Scope,
				"act":       auth.Actor,
			},
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		text, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
		}, out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "reindex_corpus",
		Description: "Reindex the search corpus as an autonomous NHI background job (requires scope: mcp:index)",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reindexInput) (*mcp.CallToolResult, map[string]any, error) {
		auth, _ := AuthFromContext(ctx)
		corpus := in.Corpus
		if corpus == "" {
			corpus = "enterprise-docs"
		}
		out := map[string]any{
			"tool":              "reindex_corpus",
			"corpus":            corpus,
			"documents_indexed": 1248,
			"status":            "completed",
			"validation_mode":   auth.ValidationMode,
			"caller": map[string]any{
				"sub":       auth.Subject,
				"client_id": auth.ClientID,
				"scope":     auth.Scope,
			},
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		}
		text, _ := json.MarshalIndent(out, "", "  ")
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
		}, out, nil
	})

	streamHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return s
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})

	mw := NewAuthMiddleware(resourceURI, issuer, baseURL, clientID, clientSecret, disc, broker)

	return &Server{
		ResourceURI: resourceURI,
		Issuer:      issuer,
		BaseURL:     baseURL,
		Middleware:  mw,
		mcpHandler:  mw.Wrap(streamHandler),
	}
}

// ProtectedResourceMetadataHandler serves /.well-known/oauth-protected-resource (RFC 9728).
func (s *Server) ProtectedResourceMetadataHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 s.ResourceURI,
		"authorization_servers":    []string{s.Issuer},
		"scopes_supported":         []string{"mcp:read", "mcp:write", "mcp:admin", "mcp:index"},
		"bearer_methods_supported": []string{"header"},
	})
}

// Handler returns the auth-protected Streamable HTTP MCP handler.
func (s *Server) Handler() http.Handler {
	return s.mcpHandler
}

// RequiredScopeForTool returns the OAuth scope required to invoke an MCP tool.
func RequiredScopeForTool(name string) string {
	switch name {
	case "read_docs":
		return "mcp:read"
	case "delete_docs":
		return "mcp:admin"
	case "reindex_corpus":
		return "mcp:index"
	default:
		return fmt.Sprintf("mcp:%s", name)
	}
}
