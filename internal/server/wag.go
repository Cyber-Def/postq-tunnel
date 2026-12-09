package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	wag "github.com/Cyber-Def/go-wag"
	"github.com/Cyber-Def/go-wag/waghttp"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/core"
	"github.com/Cyber-Def/postq-tunnel/v2/internal/middleware"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/metrics"
	"github.com/Cyber-Def/postq-tunnel/v2/pkg/ratelimit"
)

const (
	// MaxWAGConfigBytes caps the operator-supplied WAG JSON configuration file at 1MB.
	MaxWAGConfigBytes = 1024 * 1024

	// DefaultWAGAccessTokenTTL is the default lifetime for RFC 9068 at+jwt tokens minted by qtunnel.
	DefaultWAGAccessTokenTTL = 5 * time.Minute

	// MaxWAGAccessTokenTTL caps minted access token lifetime on the edge gateway.
	MaxWAGAccessTokenTTL = 1 * time.Hour

	wagModeAS                          = "as"
	wagModeDirect                      = "direct"
	wagRegistrationClaim               = "qtun_tunnel_registration"
	wagTokenReadTimeout                = 10 * time.Second
	defaultWAGTokenMaxConcurrency      = 64
	defaultWAGTokenMaxConcurrencyPerIP = 16

	wellKnownProtectedResourcePrefix = "/.well-known/oauth-protected-resource"
	wellKnownASMetadataPath          = "/.well-known/oauth-authorization-server"
	wellKnownJWKSPath                = "/.well-known/jwks.json"
	wagTokenEndpointPath             = "/oauth/token"
)

// WAGConfig is the operator-defined server-side configuration for Workload Authorization Grant
// edge authentication (`-wag-config` / `QTUN_WAG_CONFIG`).
// Defining trusted WIdPs exclusively on qtunnel prevents connecting agents from causing SSRF
// or registering untrusted identity providers during tunnel handshake.
type WAGConfig struct {
	// SigningAlgorithm selects the algorithm used by qtunnel's built-in AS to mint RFC 9068 at+jwt tokens.
	// Defaults to "ML-DSA-65" (post-quantum FIPS 204 / RFC 9964).
	SigningAlgorithm string `json:"signing_algorithm,omitempty"`

	// AccessTokenTTL sets the lifetime of minted RFC 9068 at+jwt tokens (default "5m", max "1h").
	AccessTokenTTL string `json:"access_token_ttl,omitempty"`

	// AllowInsecureLocalhost permits http://localhost / 127.0.0.1 for WIdP discovery/JWKS in local dev/tests.
	// MUST remain false in production.
	AllowInsecureLocalhost bool `json:"allow_insecure_localhost,omitempty"`

	// Profiles maps named WAG profiles (referenced by agents via -wag-profile) to their WIdP trust policies.
	Profiles map[string]WAGProfileConfig `json:"profiles"`
}

// WAGProfileConfig defines one server-trusted WAG authentication profile.
type WAGProfileConfig struct {
	// Mode selects "as" (default: built-in OAuth/WAG Authorization Server + RFC 9068 at+jwt verification)
	// or "direct" (direct-bearer WAG gateway verification, e.g. Anthropic Claude Tag).
	Mode string `json:"mode,omitempty"`

	// Profile selects "wag" (default strict oauth-wag+jwt) or "claude_tag".
	Profile string `json:"profile,omitempty"`

	// PQCOnly restricts incoming WAG assertions to post-quantum ML-DSA algorithms only.
	PQCOnly bool `json:"pqc_only,omitempty"`

	// AllowedAlgorithms optionally restricts permitted incoming JWS algorithms.
	AllowedAlgorithms []string `json:"allowed_algorithms,omitempty"`

	// Providers lists one or more trusted Workload Identity Provider registrations.
	Providers []WAGProviderConfig `json:"providers"`

	// AllowedScopes restricts scopes that may be granted by this profile.
	AllowedScopes []string `json:"allowed_scopes,omitempty"`

	// DefaultScopes applies when neither the agent nor the assertion specifies scopes.
	DefaultScopes []string `json:"default_scopes,omitempty"`

	// ForwardIdentityHeaders injects sanitized X-QTUN-Agent-* headers upstream after stripping Authorization.
	ForwardIdentityHeaders bool `json:"forward_identity_headers,omitempty"`

	// DisableReplayStore disables single-use JTI replay checks (only for direct gateways whose upstream caches tokens).
	DisableReplayStore bool `json:"disable_replay_store,omitempty"`
}

// WAGProviderConfig represents a single trusted Workload Identity Provider inside a WAG profile.
type WAGProviderConfig struct {
	ID                        string    `json:"id,omitempty"`
	Issuer                    string    `json:"issuer"`
	JWKSURI                   string    `json:"jwks_uri,omitempty"`
	JWKS                      *wag.JWKS `json:"jwks,omitempty"`
	TenantClaimName           string    `json:"tenant_claim_name,omitempty"`
	TenantClaimValue          string    `json:"tenant_claim_value,omitempty"`
	SubjectPrefix             string    `json:"subject_prefix,omitempty"`
	ExpectedAudTenant         string    `json:"expected_aud_tenant,omitempty"`
	AllowUnscopedSharedIssuer bool      `json:"allow_unscoped_shared_issuer,omitempty"`
	Profile                   string    `json:"profile,omitempty"`
	AllowedAlgorithms         []string  `json:"allowed_algorithms,omitempty"`
}

type compiledWAGProfile struct {
	name                   string
	mode                   string
	profile                wag.Profile
	pqcOnly                bool
	allowedAlgorithms      []wag.Algorithm
	providers              []wag.ProviderRegistration
	allowedScopes          []string
	defaultScopes          []string
	forwardIdentityHeaders bool
	disableReplayStore     bool
}

type scopedReplayStore struct {
	scope string
	base  wag.ReplayStore
}

func (s scopedReplayStore) Consume(ctx context.Context, registrationID, jti string, expiresAt time.Time) (bool, error) {
	return s.base.Consume(ctx, s.scope+"\x00"+registrationID, jti, expiresAt)
}

// WAGManager holds validated server-side WAG profiles, the edge AS signing keypair,
// a shared single-flight JWKS cache, a bounded JTI replay store, and a default token concurrency limiter.
type WAGManager struct {
	signingKey             *wag.KeyPair
	publicJWKS             wag.JWKS
	accessTokenTTL         time.Duration
	allowInsecureLocalhost bool
	jwksCache              *wag.JWKSCache
	replayStore            wag.ReplayStore
	tokenConcLimiter       *ratelimit.ConcurrencyLimiter
	profiles               map[string]*compiledWAGProfile
}

// LoadWAGConfigFile reads and strictly parses a WAG JSON configuration file.
func LoadWAGConfigFile(filePath string) (WAGConfig, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return WAGConfig{}, fmt.Errorf("open wag config %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, MaxWAGConfigBytes+1))
	if err != nil {
		return WAGConfig{}, fmt.Errorf("read wag config %q: %w", filePath, err)
	}
	if len(data) > MaxWAGConfigBytes {
		return WAGConfig{}, fmt.Errorf("wag config %q exceeds %d byte limit", filePath, MaxWAGConfigBytes)
	}

	return ParseWAGConfig(data)
}

// ParseWAGConfig strictly decodes WAG JSON configuration (rejecting unknown fields).
func ParseWAGConfig(data []byte) (WAGConfig, error) {
	var cfg WAGConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return WAGConfig{}, fmt.Errorf("decode wag config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return WAGConfig{}, errors.New("wag config contains trailing JSON data")
	}
	return cfg, nil
}

// NewWAGManager validates cfg, generates the edge Authorization Server key pair
// (defaulting to post-quantum ML-DSA-65), and initializes shared JWKS/replay state.
func NewWAGManager(cfg WAGConfig) (*WAGManager, error) {
	if len(cfg.Profiles) == 0 {
		return nil, errors.New("wag config must define at least one profile")
	}

	alg := wag.AlgMLDSA65
	if strings.TrimSpace(cfg.SigningAlgorithm) != "" {
		alg = wag.Algorithm(strings.TrimSpace(cfg.SigningAlgorithm))
	}
	if !alg.IsSupported() {
		return nil, fmt.Errorf("unsupported wag signing_algorithm %q", alg)
	}

	ttl := DefaultWAGAccessTokenTTL
	if strings.TrimSpace(cfg.AccessTokenTTL) != "" {
		parsedTTL, err := time.ParseDuration(strings.TrimSpace(cfg.AccessTokenTTL))
		if err != nil || parsedTTL <= 0 {
			return nil, fmt.Errorf("invalid wag access_token_ttl %q", cfg.AccessTokenTTL)
		}
		if parsedTTL > MaxWAGAccessTokenTTL {
			return nil, fmt.Errorf("wag access_token_ttl (%s) exceeds maximum (%s)", parsedTTL, MaxWAGAccessTokenTTL)
		}
		ttl = parsedTTL
	}

	kp, err := wag.GenerateKeyPair(alg)
	if err != nil {
		return nil, fmt.Errorf("generate edge WAG signing key (%s): %w", alg, err)
	}

	safeOpts := wag.SafeURLOptions{AllowInsecureLocalhost: cfg.AllowInsecureLocalhost}
	jwksCache := wag.NewJWKSCache(wag.JWKSCacheOptions{SafeURLOptions: safeOpts})
	replayStore := wag.NewMemoryReplayStore(wag.DefaultMaxReplayEntries)

	compiled := make(map[string]*compiledWAGProfile, len(cfg.Profiles))
	for rawName, pCfg := range cfg.Profiles {
		name, err := core.ValidateWAGProfile(rawName)
		if err != nil || name == "" {
			return nil, fmt.Errorf("invalid wag profile name %q: %w", rawName, err)
		}
		if _, dup := compiled[name]; dup {
			return nil, fmt.Errorf("duplicate normalized wag profile name %q", name)
		}

		mode := strings.ToLower(strings.TrimSpace(pCfg.Mode))
		if mode == "" {
			mode = wagModeAS
		}
		if mode != wagModeAS && mode != wagModeDirect {
			return nil, fmt.Errorf("wag profile %q: invalid mode %q (expected %q or %q)", name, pCfg.Mode, wagModeAS, wagModeDirect)
		}
		if mode == wagModeAS && pCfg.DisableReplayStore {
			return nil, fmt.Errorf("wag profile %q: disable_replay_store requires direct mode", name)
		}

		wagProf := wag.Profile(strings.ToLower(strings.TrimSpace(pCfg.Profile)))
		if wagProf == "" {
			wagProf = wag.ProfileWAG
		}
		if wagProf != wag.ProfileWAG && wagProf != wag.ProfileClaudeTag {
			return nil, fmt.Errorf("wag profile %q: invalid profile %q (expected %q or %q)", name, pCfg.Profile, wag.ProfileWAG, wag.ProfileClaudeTag)
		}

		algs, err := parseAlgorithmList(pCfg.AllowedAlgorithms)
		if err != nil {
			return nil, fmt.Errorf("wag profile %q: %w", name, err)
		}
		allowedScopes, err := core.ParseWAGScopes(pCfg.AllowedScopes)
		if err != nil {
			return nil, fmt.Errorf("wag profile %q invalid allowed_scopes: %w", name, err)
		}
		defaultScopes, err := core.ParseWAGScopes(pCfg.DefaultScopes)
		if err != nil {
			return nil, fmt.Errorf("wag profile %q invalid default_scopes: %w", name, err)
		}
		if len(allowedScopes) > 0 {
			for _, ds := range defaultScopes {
				if !slices.Contains(allowedScopes, ds) {
					return nil, fmt.Errorf("wag profile %q default_scope %q is not in allowed_scopes", name, ds)
				}
			}
		}

		if len(pCfg.Providers) == 0 {
			return nil, fmt.Errorf("wag profile %q must configure at least one provider", name)
		}

		providers := make([]wag.ProviderRegistration, 0, len(pCfg.Providers))
		for i, prov := range pCfg.Providers {
			provAlgs, err := parseAlgorithmList(prov.AllowedAlgorithms)
			if err != nil {
				return nil, fmt.Errorf("wag profile %q provider[%d]: %w", name, i, err)
			}
			provProfile := wag.Profile(strings.ToLower(strings.TrimSpace(prov.Profile)))
			if provProfile != "" && provProfile != wag.ProfileWAG && provProfile != wag.ProfileClaudeTag {
				return nil, fmt.Errorf("wag profile %q provider[%d]: invalid profile %q", name, i, prov.Profile)
			}
			providers = append(providers, wag.ProviderRegistration{
				ID:                        strings.TrimSpace(prov.ID),
				Issuer:                    strings.TrimSpace(prov.Issuer),
				JWKSURI:                   strings.TrimSpace(prov.JWKSURI),
				JWKS:                      prov.JWKS,
				TenantClaimName:           strings.TrimSpace(prov.TenantClaimName),
				TenantClaimValue:          strings.TrimSpace(prov.TenantClaimValue),
				SubjectPrefix:             strings.TrimSpace(prov.SubjectPrefix),
				ExpectedAudTenant:         strings.TrimSpace(prov.ExpectedAudTenant),
				AllowUnscopedSharedIssuer: prov.AllowUnscopedSharedIssuer,
				Profile:                   provProfile,
				AllowedAlgorithms:         provAlgs,
			})
		}

		// Eagerly validate provider registrations (shared-issuer tenant isolation, SSRF, JWKS safety).
		_, err = wag.NewTokenEndpoint(wag.TokenEndpointConfig{
			VerifyWAGOptions: wag.VerifyWAGOptions{
				SafeURLOptions:    safeOpts,
				ExpectedAudience:  []string{"https://validation.invalid"},
				Providers:         providers,
				Profile:           wagProf,
				PQCOnly:           pCfg.PQCOnly,
				AllowedAlgorithms: algs,
				JWKSCache:         jwksCache,
				ReplayStore:       replayStore,
			},
			AccessTokenSigner: &wag.AccessTokenSignerConfig{
				Issuer:    "https://validation.invalid",
				Signer:    kp.PrivateKey,
				Algorithm: kp.Algorithm,
				KID:       kp.KID,
				TTL:       ttl,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("wag profile %q provider validation failed: %w", name, err)
		}

		compiled[name] = &compiledWAGProfile{
			name:                   name,
			mode:                   mode,
			profile:                wagProf,
			pqcOnly:                pCfg.PQCOnly,
			allowedAlgorithms:      algs,
			providers:              providers,
			allowedScopes:          allowedScopes,
			defaultScopes:          defaultScopes,
			forwardIdentityHeaders: pCfg.ForwardIdentityHeaders,
			disableReplayStore:     pCfg.DisableReplayStore,
		}
	}

	return &WAGManager{
		signingKey:             kp,
		publicJWKS:             wag.JWKS{Keys: []wag.JWK{kp.PublicJWK}},
		accessTokenTTL:         ttl,
		allowInsecureLocalhost: cfg.AllowInsecureLocalhost,
		jwksCache:              jwksCache,
		replayStore:            replayStore,
		tokenConcLimiter:       ratelimit.NewConcurrencyLimiter(defaultWAGTokenMaxConcurrency, defaultWAGTokenMaxConcurrencyPerIP),
		profiles:               compiled,
	}, nil
}

// SigningAlgorithm returns the algorithm used to sign edge-minted RFC 9068 access tokens.
func (m *WAGManager) SigningAlgorithm() wag.Algorithm {
	if m == nil || m.signingKey == nil {
		return ""
	}
	return m.signingKey.Algorithm
}

// ProfileNames returns a sorted list of configured WAG profile names.
func (m *WAGManager) ProfileNames() []string {
	if m == nil {
		return nil
	}
	names := make([]string, 0, len(m.profiles))
	for name := range m.profiles {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ValidateTunnelPolicy checks that profileName exists on the server and that all requested
// scopes are allowed by that profile.
func (m *WAGManager) ValidateTunnelPolicy(profileName string, scopes []string) error {
	if m == nil {
		return errors.New("WAG authentication is not enabled on this server (configure -wag-config)")
	}
	prof, ok := m.profiles[profileName]
	if !ok {
		return fmt.Errorf("unknown wag_profile %q", profileName)
	}
	if len(prof.allowedScopes) > 0 {
		for _, sc := range scopes {
			if !slices.Contains(prof.allowedScopes, sc) {
				return fmt.Errorf("wag_scope %q is not permitted by wag_profile %q", sc, profileName)
			}
		}
	}
	return nil
}

// HandleTunnelRequest enforces WAG edge authentication and serves RFC 9728 / RFC 8414 / RFC 7523
// edge endpoints for tunnels configured with policy.WAGProfile.
// It returns true if the request was fully handled (either an OAuth/well-known edge endpoint
// or an auth/lockout error response), or false with a sanitized request if next should continue.
func (m *WAGManager) HandleTunnelRequest(
	w http.ResponseWriter,
	r *http.Request,
	subdomain string,
	policy core.TunnelPolicy,
	baseDomain string,
	authLimiter *ratelimit.AuthFailLimiter,
	concLimiter *ratelimit.ConcurrencyLimiter,
	trustedProxies []*net.IPNet,
) (*http.Request, bool) {
	if policy.WAGProfile == "" {
		return r, false
	}
	if m == nil {
		http.Error(w, "Service Unavailable: WAG authentication is not configured", http.StatusServiceUnavailable)
		return nil, true
	}
	prof, ok := m.profiles[policy.WAGProfile]
	if !ok {
		http.Error(w, "Unauthorized: unknown WAG profile", http.StatusUnauthorized)
		return nil, true
	}
	if prof.mode == wagModeAS && policy.WAGRegistrationID == "" {
		http.Error(w, "Service Unavailable: missing WAG tunnel registration", http.StatusServiceUnavailable)
		return nil, true
	}

	origin := tunnelOriginURL(r, subdomain, baseDomain)
	clientIP := clientIPForLog(r, trustedProxies)

	// 1. Handle edge-local OAuth / RFC 9728 / RFC 8414 discovery & token endpoints
	// BEFORE enforcing tunnel auth or path allowlists (never proxied upstream).
	if handled := m.handleEdgeOAuthEndpoints(w, r, origin, subdomain, clientIP, policy, prof, authLimiter, concLimiter, trustedProxies); handled {
		return nil, true
	}

	// 2. Enforce shared sliding-window brute-force lockout before cryptographic work.
	if authLimiter != nil && authLimiter.IsBlocked(clientIP) {
		metrics.AddAuthLockout()
		slog.Warn("WAG Auth: IP blocked due to too many failures",
			"event", "auth_locked_out",
			"subdomain", subdomain,
			"ip", clientIP,
			"auth_mode", "wag",
			"wag_profile", prof.name,
		)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too Many Requests: temporarily locked out", http.StatusTooManyRequests)
		return nil, true
	}

	resourceMetaURL := origin + wellKnownProtectedResourcePrefix
	token, hasBearer := waghttp.ExtractBearerToken(r)
	if !hasBearer {
		wag.NewError(wag.ErrInvalidToken, "missing or malformed Authorization Bearer token").
			WriteBearerError(w, resourceMetaURL)
		return nil, true
	}

	requiredScopes := policy.WAGScopes
	if len(requiredScopes) == 0 && len(prof.defaultScopes) > 0 && prof.mode == wagModeDirect {
		requiredScopes = prof.defaultScopes
	}

	switch prof.mode {
	case wagModeAS:
		return m.verifyAccessTokenMode(w, r, origin, subdomain, clientIP, token, resourceMetaURL, requiredScopes, policy, prof, authLimiter)
	case wagModeDirect:
		return m.verifyDirectMode(w, r, origin, subdomain, clientIP, token, resourceMetaURL, requiredScopes, policy, prof, authLimiter)
	default:
		http.Error(w, "Internal Server Error: invalid WAG mode", http.StatusInternalServerError)
		return nil, true
	}
}

func (m *WAGManager) handleEdgeOAuthEndpoints(
	w http.ResponseWriter,
	r *http.Request,
	origin, subdomain, clientIP string,
	policy core.TunnelPolicy,
	prof *compiledWAGProfile,
	authLimiter *ratelimit.AuthFailLimiter,
	concLimiter *ratelimit.ConcurrencyLimiter,
	trustedProxies []*net.IPNet,
) bool {
	p := r.URL.Path

	// RFC 9728 Protected Resource Metadata: /.well-known/oauth-protected-resource[/{resource-path}]
	if p == wellKnownProtectedResourcePrefix || strings.HasPrefix(p, wellKnownProtectedResourcePrefix+"/") {
		if !middleware.IsPathAllowed(r.URL, nil) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return true
		}
		suffix := strings.TrimPrefix(p, wellKnownProtectedResourcePrefix)
		resourceURL := origin
		if suffix != "" && suffix != "/" {
			if !middleware.IsPathAllowed(&url.URL{Path: suffix}, policy.AllowPaths) {
				http.Error(w, "Not Found", http.StatusNotFound)
				return true
			}
			resourceURL = tunnelResourceURL(origin, suffix)
		} else if len(policy.AllowPaths) == 1 && policy.AllowPaths[0] != "/" {
			resourceURL = tunnelResourceURL(origin, policy.AllowPaths[0])
		}

		var authServers []string
		if prof.mode == wagModeAS {
			authServers = []string{origin}
		} else {
			for _, prov := range prof.providers {
				if !slices.Contains(authServers, prov.Issuer) {
					authServers = append(authServers, prov.Issuer)
				}
			}
		}
		scopes := effectiveAdvertisedScopes(policy.WAGScopes, prof.allowedScopes, prof.defaultScopes)
		meta := wag.BuildProtectedResourceMetadata(resourceURL, authServers, scopes)
		waghttp.ProtectedResourceHandler(meta).ServeHTTP(w, r)
		return true
	}

	if prof.mode != wagModeAS {
		return false
	}

	switch p {
	case wellKnownASMetadataPath:
		scopes := effectiveAdvertisedScopes(policy.WAGScopes, prof.allowedScopes, prof.defaultScopes)
		algs := prof.allowedAlgorithms
		if len(algs) == 0 {
			if prof.pqcOnly {
				algs = wag.PQCAlgorithms()
			} else {
				algs = wag.SupportedAlgorithms()
			}
		}
		meta := wag.BuildASMetadata(origin, origin+wagTokenEndpointPath, origin+wellKnownJWKSPath, scopes, algs)
		waghttp.ASMetadataHandler(meta).ServeHTTP(w, r)
		return true

	case wellKnownJWKSPath:
		h, err := waghttp.JWKSHandler(m.publicJWKS)
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return true
		}
		h.ServeHTTP(w, r)
		return true

	case wagTokenEndpointPath:
		// Keep the read deadline through net/http's request-body cleanup on early responses.
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(wagTokenReadTimeout)); err != nil {
			http.Error(w, "Service Unavailable: cannot set token request read deadline", http.StatusServiceUnavailable)
			return true
		}
		maxBodyBytes := wag.DefaultMaxTokenRequestBytes
		if policy.MaxBodyBytes > 0 {
			maxBodyBytes = min(maxBodyBytes, policy.MaxBodyBytes)
		}
		exchange := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m.handleTokenExchange(w, r, origin, subdomain, clientIP, policy, prof, authLimiter)
		})
		handler := middleware.BodySizeMiddleware(maxBodyBytes, trustedProxies, exchange)
		handler = middleware.ConcurrencyMiddleware(m.tokenConcLimiter, trustedProxies, handler)
		handler = middleware.ConcurrencyMiddleware(concLimiter, trustedProxies, handler)
		handler.ServeHTTP(w, r)
		return true
	}

	return false
}

func (m *WAGManager) handleTokenExchange(
	w http.ResponseWriter,
	r *http.Request,
	origin, subdomain, clientIP string,
	policy core.TunnelPolicy,
	prof *compiledWAGProfile,
	authLimiter *ratelimit.AuthFailLimiter,
) {
	if authLimiter != nil && authLimiter.IsBlocked(clientIP) {
		metrics.AddAuthLockout()
		slog.Warn("WAG Token Exchange: IP blocked due to too many failures",
			"event", "auth_locked_out",
			"subdomain", subdomain,
			"ip", clientIP,
			"auth_mode", "wag",
			"wag_profile", prof.name,
		)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Too Many Requests: temporarily locked out", http.StatusTooManyRequests)
		return
	}

	var verifiedAssertion *wag.VerifiedAssertion

	ep, err := wag.NewTokenEndpoint(wag.TokenEndpointConfig{
		VerifyWAGOptions: wag.VerifyWAGOptions{
			SafeURLOptions:    wag.SafeURLOptions{AllowInsecureLocalhost: m.allowInsecureLocalhost},
			ExpectedAudience:  []string{origin, origin + wagTokenEndpointPath},
			Providers:         prof.providers,
			Profile:           prof.profile,
			PQCOnly:           prof.pqcOnly,
			AllowedAlgorithms: prof.allowedAlgorithms,
			JWKSCache:         m.jwksCache,
			ReplayStore:       scopedReplayStore{scope: prof.name, base: m.replayStore},
		},
		AllowedScopes: prof.allowedScopes,
		DefaultScopes: prof.defaultScopes,
		Authorize: func(_ context.Context, ic *wag.TokenIssuanceContext) (*wag.AuthorizationDecision, error) {
			verifiedAssertion = ic.Assertion

			// Bind RFC 8707 resource strictly to this tunnel origin and its allowed paths.
			target, err := canonicalTunnelResource(ic.TargetResource, origin, policy.AllowPaths)
			if err != nil {
				return nil, err
			}
			// If the tunnel requires specific WAG scopes, ensure the granted scopes cover them.
			if len(policy.WAGScopes) > 0 && !wag.HasAllScopes(ic.GrantedScopes, policy.WAGScopes) {
				return nil, wag.NewError(wag.ErrInvalidScope, "agent does not hold required tunnel scopes")
			}
			return &wag.AuthorizationDecision{
				Audience:    []string{target},
				ExtraClaims: map[string]any{wagRegistrationClaim: policy.WAGRegistrationID},
			}, nil
		},
		AccessTokenSigner: &wag.AccessTokenSignerConfig{
			Issuer:    origin,
			Signer:    m.signingKey.PrivateKey,
			Algorithm: m.signingKey.Algorithm,
			KID:       m.signingKey.KID,
			TTL:       m.accessTokenTTL,
		},
	})
	if err != nil {
		wag.WrapError(wag.ErrServerError, "failed to initialize edge WAG token endpoint", err).WriteTokenEndpointError(w)
		return
	}

	issued, err := ep.Exchange(r.Context(), r)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			slog.Warn("Request body exceeded limit during WAG token exchange",
				"event", "body_too_large",
				"subdomain", subdomain,
				"ip", clientIP,
				"max_bytes", maxBytesErr.Limit,
			)
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			http.Error(w, "Request Timeout", http.StatusRequestTimeout)
			return
		}
		ve, ok := wag.AsVerificationError(err)
		if !ok {
			ve = wag.WrapError(wag.ErrServerError, "WAG token exchange failed", err)
		}
		if ve.Status < 500 {
			metrics.AddAuthFailure()
			if authLimiter != nil {
				authLimiter.RecordFailure(clientIP)
			}
			slog.Warn("WAG token exchange rejected",
				"event", "auth_failed",
				"subdomain", subdomain,
				"ip", clientIP,
				"auth_mode", "wag",
				"wag_profile", prof.name,
				"wag_error_code", string(ve.Code),
			)
		}
		ve.WriteTokenEndpointError(w)
		return
	}

	if authLimiter != nil {
		authLimiter.RecordSuccess(clientIP)
	}
	metrics.AddWAGTokenIssued()

	principal := ""
	assertionAlg := ""
	assertionPQC := false
	if verifiedAssertion != nil {
		principal = verifiedAssertion.PrincipalKey
		assertionAlg = string(verifiedAssertion.Algorithm)
		assertionPQC = verifiedAssertion.IsPQC
	}

	slog.Info("WAG access token issued",
		"event", "wag_token_issued",
		"subdomain", subdomain,
		"ip", clientIP,
		"wag_profile", prof.name,
		"wag_principal", principal,
		"assertion_alg", assertionAlg,
		"assertion_pqc", assertionPQC,
		"token_alg", string(m.signingKey.Algorithm),
		"token_pqc", m.signingKey.Algorithm.IsPQC(),
	)

	if issued.TokenType == "" {
		issued.TokenType = "Bearer"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(issued)
}

func (m *WAGManager) verifyAccessTokenMode(
	w http.ResponseWriter,
	r *http.Request,
	origin, subdomain, clientIP, token, resourceMetaURL string,
	requiredScopes []string,
	policy core.TunnelPolicy,
	prof *compiledWAGProfile,
	authLimiter *ratelimit.AuthFailLimiter,
) (*http.Request, bool) {
	expectedAuds := allowedAudiencesForRequest(origin, r.URL, policy.AllowPaths)

	at, err := wag.VerifyAccessToken(r.Context(), token, wag.VerifyAccessTokenOptions{
		SafeURLOptions:    wag.SafeURLOptions{AllowInsecureLocalhost: m.allowInsecureLocalhost},
		ExpectedIssuers:   []string{origin},
		ExpectedAudience:  expectedAuds,
		JWKS:              &m.publicJWKS,
		AllowedAlgorithms: []wag.Algorithm{m.signingKey.Algorithm},
		RequiredScopes:    requiredScopes,
	})
	if err == nil {
		registrationID, _ := at.Claims[wagRegistrationClaim].(string)
		if registrationID != policy.WAGRegistrationID {
			err = wag.NewError(wag.ErrInvalidToken, "access token does not match the active tunnel registration")
		}
	}
	if err != nil {
		ve, ok := wag.AsVerificationError(err)
		if !ok {
			ve = wag.WrapError(wag.ErrInvalidToken, "access token verification failed", err)
		}
		metrics.AddAuthFailure()
		if authLimiter != nil && ve.Status == http.StatusUnauthorized {
			authLimiter.RecordFailure(clientIP)
		}
		slog.Warn("WAG access token auth failed",
			"event", "auth_failed",
			"subdomain", subdomain,
			"ip", clientIP,
			"auth_mode", "wag",
			"wag_profile", prof.name,
			"wag_error_code", string(ve.Code),
		)
		ve.WriteBearerError(w, resourceMetaURL)
		return nil, true
	}

	if authLimiter != nil {
		authLimiter.RecordSuccess(clientIP)
	}
	metrics.AddWAGVerified()

	wagIss, _ := at.Claims["wag_iss"].(string)
	outReq := prepareAuthorizedRequest(r, prof.forwardIdentityHeaders, at.Subject, wagIss, at.Scopes, string(at.Algorithm))
	return outReq, false
}

func (m *WAGManager) verifyDirectMode(
	w http.ResponseWriter,
	r *http.Request,
	origin, subdomain, clientIP, token, resourceMetaURL string,
	requiredScopes []string,
	policy core.TunnelPolicy,
	prof *compiledWAGProfile,
	authLimiter *ratelimit.AuthFailLimiter,
) (*http.Request, bool) {
	expectedAuds := allowedAudiencesForRequest(origin, r.URL, policy.AllowPaths)

	var replay wag.ReplayStore
	if !prof.disableReplayStore {
		replay = scopedReplayStore{scope: prof.name, base: m.replayStore}
	}

	assertion, err := wag.VerifyWAGToken(r.Context(), token, wag.VerifyWAGOptions{
		SafeURLOptions:    wag.SafeURLOptions{AllowInsecureLocalhost: m.allowInsecureLocalhost},
		ExpectedAudience:  expectedAuds,
		Providers:         prof.providers,
		Profile:           prof.profile,
		PQCOnly:           prof.pqcOnly,
		AllowedAlgorithms: prof.allowedAlgorithms,
		JWKSCache:         m.jwksCache,
		ReplayStore:       replay,
		RequiredScopes:    requiredScopes,
	})
	if err != nil {
		ve, ok := wag.AsVerificationError(err)
		if !ok {
			ve = wag.WrapError(wag.ErrInvalidToken, "WAG verification failed", err)
		}
		metrics.AddAuthFailure()
		if authLimiter != nil && ve.Status == http.StatusUnauthorized {
			authLimiter.RecordFailure(clientIP)
		}
		slog.Warn("WAG direct auth failed",
			"event", "auth_failed",
			"subdomain", subdomain,
			"ip", clientIP,
			"auth_mode", "wag",
			"wag_profile", prof.name,
			"wag_error_code", string(ve.Code),
		)
		ve.WriteBearerError(w, resourceMetaURL)
		return nil, true
	}

	if authLimiter != nil {
		authLimiter.RecordSuccess(clientIP)
	}
	metrics.AddWAGVerified()

	slog.Info("WAG direct assertion verified",
		"event", "wag_verified",
		"subdomain", subdomain,
		"ip", clientIP,
		"wag_profile", prof.name,
		"wag_principal", assertion.PrincipalKey,
		"alg", string(assertion.Algorithm),
		"pqc", assertion.IsPQC,
	)

	outReq := prepareAuthorizedRequest(r, prof.forwardIdentityHeaders, assertion.PrincipalKey, assertion.Issuer, assertion.Scopes, string(assertion.Algorithm))
	return outReq, false
}

// StripUntrustedAgentHeaders removes any client-supplied X-QTUN-Agent-* and X-QTUN-Auth-Alg headers
// so external callers can never spoof verified edge identity claims.
func StripUntrustedAgentHeaders(r *http.Request) *http.Request {
	clean := r
	for header := range r.Header {
		name := http.CanonicalHeaderKey(header)
		if !strings.HasPrefix(name, "X-Qtun-Agent-") && name != "X-Qtun-Auth-Alg" {
			continue
		}
		if clean == r {
			clean = r.WithContext(r.Context())
			clean.Header = r.Header.Clone()
		}
		delete(clean.Header, header)
	}
	return clean
}

func prepareAuthorizedRequest(r *http.Request, forwardHeaders bool, principal, issuer string, scopes []string, alg string) *http.Request {
	r2 := StripUntrustedAgentHeaders(r)
	if r2 == r {
		r2 = r.WithContext(r.Context())
		r2.Header = r.Header.Clone()
	}
	r2.Header.Del("Authorization")
	r2.Header.Del("X-API-Key")
	if forwardHeaders {
		if principal != "" {
			r2.Header.Set("X-QTUN-Agent-Principal", principal)
		}
		if issuer != "" {
			r2.Header.Set("X-QTUN-Agent-Issuer", issuer)
		}
		if len(scopes) > 0 {
			r2.Header.Set("X-QTUN-Agent-Scopes", strings.Join(scopes, " "))
		}
		if alg != "" {
			r2.Header.Set("X-QTUN-Auth-Alg", alg)
		}
	}
	return r2
}

func tunnelOriginURL(r *http.Request, subdomain, baseDomain string) string {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(baseDomain), "."))
	if base != "" {
		return fmt.Sprintf("https://%s.%s", subdomain, base)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, strings.ToLower(strings.TrimSpace(r.Host)))
}

func allowedAudiencesForRequest(origin string, requestURL *url.URL, allowPaths []string) []string {
	auds := []string{origin}
	if exact := tunnelResourceURL(origin, requestURL.Path); exact != origin {
		auds = append(auds, exact)
	}
	cleanedReq := path.Clean(requestURL.Path)
	for _, allowed := range allowPaths {
		if allowed == "/" || !middleware.IsPathAllowed(requestURL, []string{allowed}) {
			continue
		}
		prefix := tunnelResourceURL(origin, allowed)
		if !slices.Contains(auds, prefix) {
			auds = append(auds, prefix)
		}
		if !strings.HasSuffix(allowed, "/") && (strings.HasPrefix(cleanedReq, allowed+"/") || strings.HasSuffix(requestURL.Path, "/")) {
			withSlash := prefix + "/"
			if !slices.Contains(auds, withSlash) {
				auds = append(auds, withSlash)
			}
		}
	}
	return auds
}

func canonicalTunnelResource(resource, origin string, allowPaths []string) (string, error) {
	if resource == "" {
		return origin, nil
	}
	u, err := url.Parse(resource)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.ContainsRune(resource, '#') {
		return "", wag.NewError(wag.ErrInvalidTarget, fmt.Sprintf("invalid resource URI %q", resource))
	}
	resOrigin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if resOrigin != origin {
		return "", wag.NewError(wag.ErrInvalidTarget, fmt.Sprintf("resource %q does not belong to tunnel origin %q", resource, origin))
	}
	if u.Path != "" && u.Path != "/" && !middleware.IsPathAllowed(u, allowPaths) {
		return "", wag.NewError(wag.ErrInvalidTarget, fmt.Sprintf("resource path %q is not allowed", u.Path))
	}
	return tunnelResourceURL(origin, u.Path), nil
}

func tunnelResourceURL(origin, resourcePath string) string {
	cleaned := path.Clean(resourcePath)
	if cleaned == "." || cleaned == "/" {
		return origin
	}
	if strings.HasSuffix(resourcePath, "/") {
		cleaned += "/"
	}
	return origin + (&url.URL{Path: cleaned}).EscapedPath()
}

func effectiveAdvertisedScopes(tunnelScopes, allowedScopes, defaultScopes []string) []string {
	if len(tunnelScopes) > 0 {
		return tunnelScopes
	}
	if len(allowedScopes) > 0 {
		return allowedScopes
	}
	return defaultScopes
}

func parseAlgorithmList(raw []string) ([]wag.Algorithm, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]wag.Algorithm, 0, len(raw))
	for _, s := range raw {
		alg := wag.Algorithm(strings.TrimSpace(s))
		if !alg.IsSupported() {
			return nil, fmt.Errorf("unsupported WAG algorithm %q", s)
		}
		if !slices.Contains(out, alg) {
			out = append(out, alg)
		}
	}
	return out, nil
}

func clientIPForLog(r *http.Request, trustedProxies []*net.IPNet) string {
	if ip := middleware.ClientIP(r, trustedProxies); ip != nil {
		return ip.String()
	}
	return r.RemoteAddr
}
