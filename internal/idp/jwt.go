package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// DecodedJWT holds unverified decoded JWT sections for Glass-Box UI inspection.
type DecodedJWT struct {
	Header  map[string]any `json:"header"`
	Payload map[string]any `json:"payload"`
}

// DecodeUnverified splits and decodes a compact JWT header and payload without verifying the signature.
func DecodeUnverified(raw string) (*DecodedJWT, error) {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("token is not a compact JWT")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}

	var header, payload map[string]any
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, fmt.Errorf("parse JWT header JSON: %w", err)
	}
	if err := json.Unmarshal(pb, &payload); err != nil {
		return nil, fmt.Errorf("parse JWT payload JSON: %w", err)
	}
	return &DecodedJWT{Header: header, Payload: payload}, nil
}

// VerifyStateless validates a JWT signature via JWKS (supporting RS256, ES256, ES384, EdDSA)
// and verifies iss, aud, and exp claims locally without calling the IdP.
func VerifyStateless(ctx context.Context, raw, expectedIssuer, expectedAud string, disc *DiscoveryClient) (jwt.MapClaims, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "ES256", "ES384", "EdDSA"}),
		jwt.WithExpirationRequired(),
	}
	if expectedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(expectedIssuer))
	}

	tok, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return disc.GetKey(ctx, kid)
	}, opts...)
	if err != nil {
		return nil, err
	}

	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok || !tok.Valid {
		return nil, fmt.Errorf("invalid JWT claims")
	}

	if expectedAud != "" && !AudienceMatches(claims["aud"], expectedAud) {
		return nil, fmt.Errorf("token audience %v does not match required resource %q", claims["aud"], expectedAud)
	}
	return claims, nil
}

// AudienceMatches checks whether a JWT aud claim (string or []any) contains expected.
func AudienceMatches(aud any, expected string) bool {
	if expected == "" {
		return true
	}
	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if s == expected {
				return true
			}
		}
	}
	return false
}

// HasScope returns true if the space-delimited scope string contains required.
func HasScope(scopeClaim, required string) bool {
	if required == "" {
		return true
	}
	for _, s := range strings.Fields(scopeClaim) {
		if s == required {
			return true
		}
	}
	return false
}
