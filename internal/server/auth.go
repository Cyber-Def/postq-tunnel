package server

import (
	"crypto/subtle"
	"strings"
)

// TokenAuthenticator validates agent handshake tokens using constant-time comparison.
type TokenAuthenticator struct {
	tokens               [][]byte
	allowUnauthenticated bool
}

// NewTokenAuthenticator creates an authenticator from a comma-separated list of tokens.
// When no tokens are configured, authentication succeeds only if allowUnauthenticated is true.
func NewTokenAuthenticator(rawTokens string, allowUnauthenticated bool) *TokenAuthenticator {
	var parsed [][]byte
	for _, tok := range strings.Split(rawTokens, ",") {
		trimmed := strings.TrimSpace(tok)
		if trimmed != "" {
			parsed = append(parsed, []byte(trimmed))
		}
	}
	return &TokenAuthenticator{
		tokens:               parsed,
		allowUnauthenticated: allowUnauthenticated,
	}
}

// Enabled reports whether at least one authentication token is configured.
func (a *TokenAuthenticator) Enabled() bool {
	return len(a.tokens) > 0
}

// Authenticate returns true if the provided token matches any configured token.
func (a *TokenAuthenticator) Authenticate(token string) (bool, error) {
	if len(a.tokens) == 0 {
		return a.allowUnauthenticated, nil
	}

	candidate := []byte(token)
	matched := 0
	for _, valid := range a.tokens {
		matched |= subtle.ConstantTimeCompare(candidate, valid)
	}
	return matched == 1, nil
}
