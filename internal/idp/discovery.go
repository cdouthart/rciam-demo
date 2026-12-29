package idp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Metadata holds OIDC Discovery / RFC 8414 endpoints.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

// DiscoveryClient fetches and caches OIDC metadata and JWKS public keys (RSA, EC, Ed25519).
type DiscoveryClient struct {
	issuer     string
	httpClient *http.Client

	mu       sync.RWMutex
	meta     *Metadata
	keys     map[string]crypto.PublicKey
	anyKeys  []crypto.PublicKey
	jwksTime time.Time
}

// NewDiscoveryClient constructs a DiscoveryClient for the given OIDC issuer URL.
func NewDiscoveryClient(issuer string, httpClient *http.Client) *DiscoveryClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &DiscoveryClient{
		issuer:     strings.TrimRight(issuer, "/"),
		httpClient: httpClient,
		keys:       make(map[string]crypto.PublicKey),
	}
}

// Issuer returns the configured issuer URL.
func (c *DiscoveryClient) Issuer() string {
	return c.issuer
}

// Metadata returns cached OIDC discovery metadata, fetching it if needed.
func (c *DiscoveryClient) Metadata(ctx context.Context) (*Metadata, error) {
	c.mu.RLock()
	if c.meta != nil {
		m := c.meta
		c.mu.RUnlock()
		return m, nil
	}
	c.mu.RUnlock()

	wellKnown := c.issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch discovery %s: %w", wellKnown, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery %s returned HTTP %d: %s", wellKnown, resp.StatusCode, string(body))
	}

	var meta Metadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("decode discovery JSON: %w", err)
	}
	if meta.Issuer == "" {
		meta.Issuer = c.issuer
	}

	c.mu.Lock()
	c.meta = &meta
	c.mu.Unlock()
	return &meta, nil
}

// GetKey resolves a JWK public key by kid (refreshing JWKS on cache miss or staleness).
func (c *DiscoveryClient) GetKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.RLock()
	stale := time.Since(c.jwksTime) > 5*time.Minute
	if !stale && kid != "" {
		if k, ok := c.keys[kid]; ok {
			c.mu.RUnlock()
			return k, nil
		}
	}
	if !stale && kid == "" && len(c.anyKeys) > 0 {
		k := c.anyKeys[0]
		c.mu.RUnlock()
		return k, nil
	}
	c.mu.RUnlock()

	if err := c.RefreshJWKS(ctx); err != nil {
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if kid != "" {
		if k, ok := c.keys[kid]; ok {
			return k, nil
		}
		return nil, fmt.Errorf("unknown JWK kid %q", kid)
	}
	if len(c.anyKeys) > 0 {
		return c.anyKeys[0], nil
	}
	return nil, fmt.Errorf("no usable signing keys found in JWKS")
}

// RefreshJWKS fetches the latest JWKS document and parses RSA, EC (P-256/P-384), and OKP (Ed25519) keys.
func (c *DiscoveryClient) RefreshJWKS(ctx context.Context) error {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return err
	}
	if meta.JWKSURI == "" {
		return fmt.Errorf("discovery metadata missing jwks_uri")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.JWKSURI, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS %s: %w", meta.JWKSURI, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS %s returned HTTP %d: %s", meta.JWKSURI, resp.StatusCode, string(body))
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode JWKS JSON: %w", err)
	}

	keyMap := make(map[string]crypto.PublicKey)
	var all []crypto.PublicKey
	for _, entry := range doc.Keys {
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		pub, err := parseJWK(entry)
		if err != nil {
			continue // Skip post-quantum or unsupported key types gracefully
		}
		if entry.Kid != "" {
			keyMap[entry.Kid] = pub
		}
		all = append(all, pub)
	}

	c.mu.Lock()
	c.keys = keyMap
	c.anyKeys = all
	c.jwksTime = time.Now()
	c.mu.Unlock()
	return nil
}

func parseJWK(j jwkEntry) (crypto.PublicKey, error) {
	switch j.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(j.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(j.E)
		if err != nil {
			return nil, err
		}
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e <= 0 {
			return nil, fmt.Errorf("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil

	case "EC":
		var curve elliptic.Curve
		switch j.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported EC curve %s", j.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(j.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}, nil

	case "OKP":
		if j.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %s", j.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil {
			return nil, err
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 key size %d", len(xb))
		}
		return ed25519.PublicKey(xb), nil

	default:
		return nil, fmt.Errorf("unsupported kty %s", j.Kty)
	}
}
