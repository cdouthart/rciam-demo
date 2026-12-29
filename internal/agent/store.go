package agent

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rciam/mcp-auth-workbench/internal/idp"
)

// TokenNode represents a single token or session in the in-memory lineage graph.
type TokenNode struct {
	ID            string          `json:"id"`
	Kind          string          `json:"kind"` // user_session, obo_token, nhi_token
	ParentID      string          `json:"parent_id,omitempty"`
	Label         string          `json:"label"`
	AccessToken   string          `json:"access_token,omitempty"`
	IDToken       string          `json:"id_token,omitempty"`
	RefreshToken  string          `json:"refresh_token,omitempty"`
	Decoded       *idp.DecodedJWT `json:"decoded,omitempty"`
	Subject       string          `json:"subject"`
	ClientID      string          `json:"client_id"`
	Actor         any             `json:"act,omitempty"`
	Scope         string          `json:"scope"`
	Scopes        []string        `json:"scopes"`
	Audience      any             `json:"audience"`
	SessionID     string          `json:"session_id,omitempty"`
	IssuedAt      int64           `json:"iat"`
	ExpiresAt     int64           `json:"exp"`
	Status        string          `json:"status"` // ACTIVE, REVOKED, EXPIRED
	ParentRevoked bool            `json:"parent_revoked,omitempty"`
	CreatedAt     string          `json:"created_at"`
}

// Store holds the in-memory lineage graph and pending PKCE states.
type Store struct {
	mu      sync.RWMutex
	nodes   []*TokenNode
	byID    map[string]*TokenNode
	pending map[string]*pendingAuth
	seqUser int
	seqOBO  int
	seqNHI  int
}

type pendingAuth struct {
	State        string
	Nonce        string
	CodeVerifier string
	RedirectURI  string
	Resource     string
	Scope        string
	CreatedAt    time.Time
}

// NewStore creates an empty in-memory Store.
func NewStore() *Store {
	return &Store{
		byID:    make(map[string]*TokenNode),
		pending: make(map[string]*pendingAuth),
	}
}

// SavePending stores a PKCE state/verifier pair before redirecting to the IdP.
func (s *Store) SavePending(p *pendingAuth) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[p.State] = p
}

// PopPending retrieves and deletes a pending PKCE flow by state.
func (s *Store) PopPending(state string) (*pendingAuth, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	if ok {
		delete(s.pending, state)
	}
	return p, ok
}

// AddNode inserts a new token node into the lineage graph and assigns a readable ID.
func (s *Store) AddNode(kind, parentID, label, accessTok, idTok, refreshTok string) *TokenNode {
	decoded, _ := idp.DecodeUnverified(accessTok)

	node := &TokenNode{
		Kind:         kind,
		ParentID:     parentID,
		Label:        label,
		AccessToken:  accessTok,
		IDToken:      idTok,
		RefreshToken: refreshTok,
		Decoded:      decoded,
		Status:       "ACTIVE",
		CreatedAt:    time.Now().Format("15:04:05"),
	}
	if decoded != nil {
		p := decoded.Payload
		node.Subject, _ = p["sub"].(string)
		node.ClientID, _ = p["client_id"].(string)
		node.Scope, _ = p["scope"].(string)
		node.Scopes = strings.Fields(node.Scope)
		node.Audience = p["aud"]
		node.Actor = p["act"]
		node.SessionID, _ = p["sid"].(string)
		node.IssuedAt = asInt64(p["iat"])
		node.ExpiresAt = asInt64(p["exp"])
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case "user_session":
		s.seqUser++
		node.ID = fmt.Sprintf("user-%d", s.seqUser)
	case "obo_token":
		s.seqOBO++
		node.ID = fmt.Sprintf("obo-%d", s.seqOBO)
	case "nhi_token":
		s.seqNHI++
		node.ID = fmt.Sprintf("nhi-%d", s.seqNHI)
	default:
		node.ID = fmt.Sprintf("tok-%d", len(s.nodes)+1)
	}
	s.nodes = append(s.nodes, node)
	s.byID[node.ID] = node
	return cloneNode(node)
}

// Get returns a snapshot of a single node by ID.
func (s *Store) Get(id string) (*TokenNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	return cloneNode(n), true
}

// LatestByKind returns the most recently created node of the given kind.
func (s *Store) LatestByKind(kind string) (*TokenNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.nodes) - 1; i >= 0; i-- {
		if s.nodes[i].Kind == kind {
			return cloneNode(s.nodes[i]), true
		}
	}
	return nil, false
}

// List returns snapshots of all nodes with dynamically refreshed EXPIRED status.
func (s *Store) List() []TokenNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]TokenNode, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, *cloneNode(n))
	}
	return out
}

// MarkRevoked marks a node REVOKED and marks any child OBO nodes as ParentRevoked.
func (s *Store) MarkRevoked(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	target, ok := s.byID[id]
	if !ok {
		return
	}
	target.Status = "REVOKED"
	if target.Kind == "user_session" {
		for _, n := range s.nodes {
			if n.ParentID == id || (target.SessionID != "" && n.SessionID == target.SessionID && n.ID != id) {
				n.ParentRevoked = true
			}
		}
	}
}

// Reset clears all tokens and pending PKCE flows.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes = nil
	s.byID = make(map[string]*TokenNode)
	s.pending = make(map[string]*pendingAuth)
	s.seqUser = 0
	s.seqOBO = 0
	s.seqNHI = 0
}

func cloneNode(n *TokenNode) *TokenNode {
	cp := *n
	if cp.Status == "ACTIVE" && cp.ExpiresAt > 0 && time.Now().Unix() >= cp.ExpiresAt {
		cp.Status = "EXPIRED"
	}
	if n.Scopes != nil {
		cp.Scopes = append([]string(nil), n.Scopes...)
	}
	return &cp
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	default:
		return 0
	}
}
