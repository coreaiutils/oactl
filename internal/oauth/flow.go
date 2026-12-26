package oauth

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/auth/extauth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

const (
	// DefaultTokenTimeout is the hard timeout for POST token_endpoint requests (15s).
	DefaultTokenTimeout = 15 * time.Second

	// DefaultAccessTokenTTL is the fallback TTL when an AS omits expires_in.
	DefaultAccessTokenTTL = 1 * time.Hour

	// InvalidGrantCooldown is the negative cooldown recorded after invalid_grant (30s).
	InvalidGrantCooldown = 30 * time.Second

	// EnvRefreshToken is the env var passed by opq exec to _internal-refresh.
	EnvRefreshToken = "OACTL_REFRESH_TOKEN"

	// EnvClientSecret is the optional env var passed by opq exec to _internal-refresh.
	EnvClientSecret = "OACTL_CLIENT_SECRET"
)

var (
	// ErrInvalidGrant aliases authproxy.ErrInvalidGrant so errors.Is matches across packages.
	ErrInvalidGrant = authproxy.ErrInvalidGrant

	// ErrRefreshTokenCommitFailed indicates persisting a rotated refresh_token to opq failed.
	ErrRefreshTokenCommitFailed = errors.New("failed to persist rotated refresh_token to opq; re-login required")
)

// DiscoveryResult holds discovered RFC 9728 PRM and RFC 8414 / OIDC ASM metadata.
type DiscoveryResult struct {
	PRM                         *oauthex.ProtectedResourceMetadata
	ASM                         *oauthex.AuthServerMeta
	DeviceAuthorizationEndpoint string
	Resource                    string
}

// Discover performs RFC 9728 Protected Resource Metadata discovery (unless issuerOverride is set)
// followed by RFC 8414 / OIDC Authorization Server Metadata discovery.
func Discover(ctx context.Context, client *http.Client, resourceURL, issuerOverride string) (*DiscoveryResult, error) {
	if client == nil {
		client = &http.Client{Timeout: DefaultTokenTimeout}
	}

	var prm *oauthex.ProtectedResourceMetadata
	issuer := strings.TrimSpace(issuerOverride)

	if issuer == "" {
		prm = discoverPRM(ctx, client, resourceURL)
		if prm != nil && len(prm.AuthorizationServers) > 0 {
			issuer = prm.AuthorizationServers[0]
		}
	}

	if issuer == "" {
		u, err := url.Parse(resourceURL)
		if err != nil {
			return nil, fmt.Errorf("oauth discover: invalid resource url %q: %w", resourceURL, err)
		}
		u.Path = ""
		u.RawQuery = ""
		u.Fragment = ""
		issuer = u.String()
	}

	// Capture device_authorization_endpoint during GetAuthServerMetadata to avoid
	// re-fetching the same well-known discovery URLs a second time.
	capClient := *client
	baseRT := capClient.Transport
	if baseRT == nil {
		baseRT = http.DefaultTransport
	}
	captureRT := &deviceEndpointCaptureTransport{base: baseRT}
	capClient.Transport = captureRT

	asm, err := auth.GetAuthServerMetadata(ctx, issuer, &capClient)
	if err != nil {
		return nil, fmt.Errorf("oauth discover: authorization server metadata for %q: %w", issuer, err)
	}
	if asm == nil {
		asm = &oauthex.AuthServerMeta{
			Issuer:                issuer,
			AuthorizationEndpoint: strings.TrimRight(issuer, "/") + "/authorize",
			TokenEndpoint:         strings.TrimRight(issuer, "/") + "/token",
			RegistrationEndpoint:  strings.TrimRight(issuer, "/") + "/register",
		}
	}

	deviceEndpoint := captureRT.endpoint
	resource := resourceURL
	if prm != nil && prm.Resource != "" {
		resource = prm.Resource
	}

	return &DiscoveryResult{
		PRM:                         prm,
		ASM:                         asm,
		DeviceAuthorizationEndpoint: deviceEndpoint,
		Resource:                    resource,
	}, nil
}

// LoginOptions configures an interactive or non-interactive OAuth 2.1 login flow.
type LoginOptions struct {
	ConnName       string
	Conn           *config.Connection
	Paths          config.Paths
	Store          vault.Store
	Flow           string // auto | pkce | device | client-credentials
	Scopes         []string
	ClientSecret   string
	NoBrowser      bool
	ManualCallback bool
	In             io.Reader
	Out            io.Writer
	OpenBrowser    func(rawURL string) error
	HTTPClient     *http.Client
	Now            func() time.Time
}

// LoginResult summarizes the completed OAuth 2.1 login.
type LoginResult struct {
	Flow              string
	Meta              *vault.ConnMeta
	HasRefreshToken   bool
	AccessTokenExpiry time.Time
}

// Login executes the selected OAuth 2.1 flow (PKCE, Device, or Client Credentials),
// stores tokens in opq via Store, and persists non-secret metadata to meta/<conn>.json.
func Login(ctx context.Context, opts LoginOptions) (*LoginResult, error) {
	if strings.TrimSpace(opts.ConnName) == "" {
		return nil, errors.New("oauth login: connection name is required")
	}
	if opts.Conn == nil {
		return nil, errors.New("oauth login: connection config is required")
	}
	if opts.Store == nil {
		return nil, errors.New("oauth login: vault store is required")
	}
	if opts.Out == nil {
		opts.Out = os.Stderr
	}
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: DefaultTokenTimeout}
	}

	authCfg := opts.Conn.Auth
	if authCfg == nil {
		authCfg = &config.AuthConfig{}
	}

	flow := cmp.Or(opts.Flow, authCfg.Flow, config.FlowAuto)
	resourceURL := cmp.Or(authCfg.Resource, opts.Conn.URL)

	disc, err := Discover(ctx, opts.HTTPClient, resourceURL, authCfg.Issuer)
	if err != nil {
		return nil, err
	}

	if flow == config.FlowAuto {
		if opts.NoBrowser && !opts.ManualCallback && disc.DeviceAuthorizationEndpoint != "" {
			flow = config.FlowDevice
		} else {
			flow = config.FlowPKCE
		}
	}

	switch flow {
	case config.FlowPKCE:
		return loginPKCE(ctx, opts, authCfg, disc)
	case config.FlowDevice:
		return loginDevice(ctx, opts, authCfg, disc)
	case config.FlowClientCredentials:
		return loginClientCredentials(ctx, opts, authCfg, disc)
	default:
		return nil, fmt.Errorf("oauth login: unsupported flow %q", flow)
	}
}

func loginPKCE(ctx context.Context, opts LoginOptions, authCfg *config.AuthConfig, disc *DiscoveryResult) (*LoginResult, error) {
	session, err := NewLoopbackSession(LoopbackOptions{
		NoBrowser:      opts.NoBrowser,
		ManualCallback: opts.ManualCallback,
		In:             opts.In,
		Out:            opts.Out,
		OpenBrowser:    opts.OpenBrowser,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()

	var capturedCfg *oauth2.Config
	var capturedTok *oauth2.Token

	resourceURL := disc.Resource
	httpClient := withPRMFallbackClient(opts.HTTPClient, resourceURL, disc.ASM.Issuer)

	handlerCfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              session.RedirectURL(),
		AuthorizationCodeFetcher: session.Fetcher(),
		RequestRefreshToken:      true,
		AcceptUnadvertisedIss:    true,
		Client:                   httpClient,
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:              "oactl",
				RedirectURIs:            []string{session.RedirectURL()},
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
				TokenEndpointAuthMethod: "none",
			},
		},
		NewTokenSource: func(_ context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			capturedCfg = cfg
			capturedTok = tok
			return oauth2.StaticTokenSource(tok), nil
		},
	}

	if authCfg.ClientMetadataURL != "" {
		handlerCfg.ClientIDMetadataDocumentConfig = &auth.ClientIDMetadataDocumentConfig{
			URL: authCfg.ClientMetadataURL,
		}
	}
	if authCfg.ClientID != "" {
		pre := &oauthex.ClientCredentials{
			ClientID: authCfg.ClientID,
		}
		if opts.ClientSecret != "" {
			pre.ClientSecretAuth = &oauthex.ClientSecretAuth{
				ClientSecret: opts.ClientSecret,
			}
		}
		handlerCfg.PreregisteredClient = pre
	}

	desiredScopes := mergeScopes(authCfg.Scopes, opts.Scopes)
	if len(desiredScopes) > 0 {
		handlerCfg.ScopeFilter = func(discovered []string) []string {
			return mergeScopes(discovered, desiredScopes)
		}
	}

	handler, err := auth.NewAuthorizationCodeHandler(handlerCfg)
	if err != nil {
		return nil, fmt.Errorf("oauth pkce init: %w", err)
	}

	synReq, synResp, err := syntheticChallenge(ctx, resourceURL, opts.Scopes)
	if err != nil {
		return nil, err
	}
	if err := handler.Authorize(ctx, synReq, synResp); err != nil {
		return nil, fmt.Errorf("oauth pkce authorize: %w", err)
	}
	if capturedTok == nil || capturedCfg == nil {
		return nil, errors.New("oauth pkce: authorization completed without producing a token")
	}

	return persistLoginOutcome(ctx, opts, config.FlowPKCE, disc, capturedCfg.ClientID, capturedCfg.ClientSecret, authStyleToMethod(capturedCfg.Endpoint.AuthStyle, capturedCfg.ClientSecret), capturedCfg.Scopes, capturedTok)
}

func loginClientCredentials(ctx context.Context, opts LoginOptions, authCfg *config.AuthConfig, disc *DiscoveryResult) (*LoginResult, error) {
	if authCfg.ClientID == "" {
		return nil, errors.New("oauth client-credentials: client_id is required")
	}
	if opts.ClientSecret == "" {
		return nil, errors.New("oauth client-credentials: client_secret is required")
	}

	resourceURL := disc.Resource
	httpClient := withPRMFallbackClient(opts.HTTPClient, resourceURL, disc.ASM.Issuer)

	handler, err := extauth.NewClientCredentialsHandler(&extauth.ClientCredentialsHandlerConfig{
		Credentials: &oauthex.ClientCredentials{
			ClientID: authCfg.ClientID,
			ClientSecretAuth: &oauthex.ClientSecretAuth{
				ClientSecret: opts.ClientSecret,
			},
			Issuer: disc.ASM.Issuer,
		},
		HTTPClient: httpClient,
	})
	if err != nil {
		return nil, fmt.Errorf("oauth client-credentials init: %w", err)
	}

	scopes := mergeScopes(authCfg.Scopes, opts.Scopes)
	synReq, synResp, err := syntheticChallenge(ctx, resourceURL, scopes)
	if err != nil {
		return nil, err
	}
	if err := handler.Authorize(ctx, synReq, synResp); err != nil {
		return nil, fmt.Errorf("oauth client-credentials authorize: %w", err)
	}

	ts, err := handler.TokenSource(ctx)
	if err != nil || ts == nil {
		return nil, fmt.Errorf("oauth client-credentials: missing token source: %w", err)
	}
	tok, err := ts.Token()
	if err != nil {
		return nil, fmt.Errorf("oauth client-credentials token: %w", err)
	}

	authMethod := selectAuthMethodName(disc.ASM.TokenEndpointAuthMethodsSupported, true)
	return persistLoginOutcome(ctx, opts, config.FlowClientCredentials, disc, authCfg.ClientID, opts.ClientSecret, authMethod, scopes, tok)
}

func loginDevice(ctx context.Context, opts LoginOptions, authCfg *config.AuthConfig, disc *DiscoveryResult) (*LoginResult, error) {
	if disc.DeviceAuthorizationEndpoint == "" {
		return nil, errors.New("oauth device: authorization server does not advertise device_authorization_endpoint")
	}
	if authCfg.ClientID == "" {
		return nil, errors.New("oauth device: client_id is required")
	}

	scopes := mergeScopes(authCfg.Scopes, opts.Scopes)
	if slices.Contains(disc.ASM.ScopesSupported, "offline_access") && !slices.Contains(scopes, "offline_access") {
		scopes = append(scopes, "offline_access")
	}

	cfg := &oauth2.Config{
		ClientID:     authCfg.ClientID,
		ClientSecret: opts.ClientSecret,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			TokenURL:      disc.ASM.TokenEndpoint,
			DeviceAuthURL: disc.DeviceAuthorizationEndpoint,
		},
	}

	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, opts.HTTPClient)
	var authOpts []oauth2.AuthCodeOption
	if disc.Resource != "" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("resource", disc.Resource))
	}

	da, err := cfg.DeviceAuth(oauthCtx, authOpts...)
	if err != nil {
		return nil, fmt.Errorf("oauth device auth: %w", err)
	}

	if da.VerificationURIComplete != "" {
		_, _ = fmt.Fprintf(opts.Out, "Visit %s to authorize (code: %s)\n", da.VerificationURIComplete, da.UserCode)
	} else {
		_, _ = fmt.Fprintf(opts.Out, "Visit %s and enter code: %s\n", da.VerificationURI, da.UserCode)
	}
	if !opts.NoBrowser && opts.OpenBrowser != nil {
		target := cmp.Or(da.VerificationURIComplete, da.VerificationURI)
		if target != "" {
			_ = opts.OpenBrowser(target)
		}
	}

	tok, err := cfg.DeviceAccessToken(oauthCtx, da, authOpts...)
	if err != nil {
		return nil, fmt.Errorf("oauth device token: %w", err)
	}

	authMethod := selectAuthMethodName(disc.ASM.TokenEndpointAuthMethodsSupported, opts.ClientSecret != "")
	return persistLoginOutcome(ctx, opts, config.FlowDevice, disc, authCfg.ClientID, opts.ClientSecret, authMethod, scopes, tok)
}

func persistLoginOutcome(
	ctx context.Context,
	opts LoginOptions,
	flow string,
	disc *DiscoveryResult,
	clientID, clientSecret, authMethod string,
	requestedScopes []string,
	tok *oauth2.Token,
) (*LoginResult, error) {
	now := opts.Now().UTC()

	// Strict ordering: persist client_secret and refresh_token BEFORE access_token and meta.
	if clientSecret != "" {
		if err := opts.Store.Set(ctx, vault.ClientSecretKey(opts.ConnName), []byte(clientSecret), 0); err != nil {
			return nil, fmt.Errorf("oauth login: persist client_secret: %w", err)
		}
	} else {
		// Remove stale client_secret from a previous confidential-client login.
		_ = opts.Store.Delete(ctx, vault.ClientSecretKey(opts.ConnName))
	}
	if tok.RefreshToken != "" {
		if err := opts.Store.Set(ctx, vault.RefreshTokenKey(opts.ConnName), []byte(tok.RefreshToken), 0); err != nil {
			return nil, fmt.Errorf("oauth login: persist refresh_token: %w", err)
		}
	}

	ttl := computeTokenTTL(now, tok.Expiry)
	if err := opts.Store.Set(ctx, vault.AccessTokenKey(opts.ConnName), []byte(tok.AccessToken), ttl); err != nil {
		return nil, fmt.Errorf("oauth login: persist access_token: %w", err)
	}

	existing, _ := vault.LoadMetaOrEmpty(opts.Paths.MetaPath(opts.ConnName))
	gen := int64(1)
	if existing != nil && existing.Generation > 0 {
		gen = existing.Generation + 1
	}

	granted := extractTokenScopes(tok)
	if len(granted) == 0 {
		granted = requestedScopes
	}

	meta := &vault.ConnMeta{
		Issuer:                  disc.ASM.Issuer,
		TokenEndpoint:           disc.ASM.TokenEndpoint,
		RevocationEndpoint:      disc.ASM.RevocationEndpoint,
		ClientID:                clientID,
		TokenEndpointAuthMethod: authMethod,
		Resource:                disc.Resource,
		GrantedScopes:           granted,
		Generation:              gen,
		UpdatedAt:               now,
		InvalidGrantUntil:       nil,
	}
	if err := vault.SaveMeta(opts.Paths.MetaPath(opts.ConnName), meta); err != nil {
		return nil, fmt.Errorf("oauth login: save meta: %w", err)
	}

	expiry := tok.Expiry
	if expiry.IsZero() {
		expiry = now.Add(ttl)
	}

	return &LoginResult{
		Flow:              flow,
		Meta:              meta,
		HasRefreshToken:   tok.RefreshToken != "",
		AccessTokenExpiry: expiry,
	}, nil
}

// RefreshOptions configures an OAuth 2.1 refresh_token exchange.
type RefreshOptions struct {
	ConnName     string
	Paths        config.Paths
	Store        vault.Store
	RefreshToken string // optional; if empty reads OACTL_REFRESH_TOKEN and calls os.Unsetenv
	ClientSecret string // optional; if empty reads OACTL_CLIENT_SECRET and calls os.Unsetenv
	HTTPClient   *http.Client
	TokenTimeout time.Duration
	Now          func() time.Time
	Force        bool
}

// RefreshResult summarizes a refresh attempt.
type RefreshResult struct {
	Meta                *vault.ConnMeta
	RotatedRefreshToken bool
	AccessTokenTTL      time.Duration
	Skipped             bool
}

type tokenEndpointResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// RefreshWithLock acquires the cross-process flock for ConnName, verifies whether
// another process already bumped meta.Generation past seenGeneration, and runs Refresh.
func RefreshWithLock(ctx context.Context, opts RefreshOptions, seenGeneration int64) (*RefreshResult, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	metaPath := opts.Paths.MetaPath(opts.ConnName)

	fl, err := vault.AcquireLock(ctx, opts.Paths.LockPath(opts.ConnName))
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: acquire lock: %w", err)
	}
	defer func() { _ = fl.Unlock() }()

	meta, err := vault.LoadMeta(metaPath)
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: load meta: %w", err)
	}
	if meta.InInvalidGrantCooldown(opts.Now()) && !opts.Force {
		return nil, fmt.Errorf("%w: cooldown active until %s", ErrInvalidGrant, meta.InvalidGrantUntil.Format(time.RFC3339))
	}
	if !opts.Force && meta.Generation > seenGeneration {
		return &RefreshResult{
			Meta:    meta,
			Skipped: true,
		}, nil
	}

	return Refresh(ctx, opts)
}

// Refresh executes a single OAuth 2.1 refresh_token exchange against meta.TokenEndpoint
// with a hard 15s timeout and strict commit ordering:
//  1. Persist rotated refresh_token to opq FIRST (abort if this fails).
//  2. Persist access_token to opq with --ttl.
//  3. Atomically save meta/<conn>.json incrementing generation.
func Refresh(ctx context.Context, opts RefreshOptions) (*RefreshResult, error) {
	if strings.TrimSpace(opts.ConnName) == "" {
		return nil, errors.New("oauth refresh: connection name is required")
	}
	if opts.Store == nil {
		return nil, errors.New("oauth refresh: vault store is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	refreshToken := opts.RefreshToken
	if refreshToken == "" {
		refreshToken = os.Getenv(EnvRefreshToken)
	}
	_ = os.Unsetenv(EnvRefreshToken)

	clientSecret := opts.ClientSecret
	if clientSecret == "" {
		clientSecret = os.Getenv(EnvClientSecret)
	}
	_ = os.Unsetenv(EnvClientSecret)

	if strings.TrimSpace(refreshToken) == "" {
		return nil, errors.New("oauth refresh: refresh_token is empty")
	}

	metaPath := opts.Paths.MetaPath(opts.ConnName)
	meta, err := vault.LoadMeta(metaPath)
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: load meta: %w", err)
	}
	if strings.TrimSpace(meta.TokenEndpoint) == "" {
		return nil, errors.New("oauth refresh: meta.token_endpoint is empty")
	}

	timeout := cmp.Or(opts.TokenTimeout, DefaultTokenTimeout)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	if meta.Resource != "" {
		form.Set("resource", meta.Resource)
	}

	useBasic := clientSecret != "" && meta.TokenEndpointAuthMethod != "client_secret_post"
	if !useBasic {
		if meta.ClientID != "" {
			form.Set("client_id", meta.ClientID)
		}
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useBasic {
		req.SetBasicAuth(meta.ClientID, clientSecret)
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:       timeout,
			CheckRedirect: authproxy.CheckSameOrigin,
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: token request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("oauth refresh: read response: %w", err)
	}

	var tr tokenEndpointResponse
	_ = json.Unmarshal(body, &tr)

	now := opts.Now().UTC()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tr.Error != "" {
		if strings.EqualFold(tr.Error, "invalid_grant") {
			cooldown := now.Add(InvalidGrantCooldown)
			meta.InvalidGrantUntil = &cooldown
			meta.UpdatedAt = now
			if saveErr := vault.SaveMeta(metaPath, meta); saveErr != nil {
				return nil, fmt.Errorf("%w: %s (and failed to record cooldown: %v)", ErrInvalidGrant, cmp.Or(tr.ErrorDesc, "refresh token rejected"), saveErr)
			}
			return nil, fmt.Errorf("%w: %s", ErrInvalidGrant, cmp.Or(tr.ErrorDesc, "refresh token rejected"))
		}
		if tr.Error != "" {
			return nil, fmt.Errorf("oauth refresh: server error %q (%s)", tr.Error, tr.ErrorDesc)
		}
		return nil, fmt.Errorf("oauth refresh: server returned HTTP %d", resp.StatusCode)
	}

	if strings.TrimSpace(tr.AccessToken) == "" {
		return nil, errors.New("oauth refresh: server returned empty access_token")
	}

	// STRICT COMMIT ORDERING:
	// (1) Persist rotated refresh_token to opq FIRST. Abort immediately on failure.
	rotated := false
	if tr.RefreshToken != "" && tr.RefreshToken != refreshToken {
		if err := opts.Store.Set(ctx, vault.RefreshTokenKey(opts.ConnName), []byte(tr.RefreshToken), 0); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRefreshTokenCommitFailed, err)
		}
		rotated = true
	}

	// (2) Persist access_token to opq with --ttl (clamped against int64 duration overflow).
	const maxExpiresInSecs = int64(1<<62-1) / int64(time.Second)
	ttl := DefaultAccessTokenTTL
	if tr.ExpiresIn > 0 {
		secs := min(tr.ExpiresIn, maxExpiresInSecs)
		ttl = time.Duration(secs) * time.Second
	}
	if err := opts.Store.Set(ctx, vault.AccessTokenKey(opts.ConnName), []byte(tr.AccessToken), ttl); err != nil {
		return nil, fmt.Errorf("oauth refresh: persist access_token: %w", err)
	}

	// (3) Atomically update meta/<conn>.json incrementing generation.
	meta.Generation++
	meta.UpdatedAt = now
	meta.InvalidGrantUntil = nil
	if strings.TrimSpace(tr.Scope) != "" {
		meta.GrantedScopes = strings.Fields(tr.Scope)
	}
	if err := vault.SaveMeta(metaPath, meta); err != nil {
		return nil, fmt.Errorf("oauth refresh: save meta: %w", err)
	}

	return &RefreshResult{
		Meta:                meta,
		RotatedRefreshToken: rotated,
		AccessTokenTTL:      ttl,
	}, nil
}

func discoverPRM(ctx context.Context, client *http.Client, resourceURL string) *oauthex.ProtectedResourceMetadata {
	var metadataURLFromHeader string

	probeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, resourceURL, nil)
	if err == nil {
		if resp, err := client.Do(probeReq); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if challenges, cErr := oauthex.ParseWWWAuthenticate(resp.Header[http.CanonicalHeaderKey("WWW-Authenticate")]); cErr == nil {
				for _, c := range challenges {
					if u := c.Params["resource_metadata"]; u != "" {
						metadataURLFromHeader = u
						if strings.EqualFold(c.Scheme, "bearer") {
							break
						}
					}
				}
			}
		}
	}

	type candidate struct {
		metaURL  string
		resource string
	}
	var candidates []candidate
	if metadataURLFromHeader != "" && isSafeMetadataURL(metadataURLFromHeader, resourceURL) {
		candidates = append(candidates, candidate{metaURL: metadataURLFromHeader, resource: resourceURL})
	}
	if ru, err := url.Parse(resourceURL); err == nil {
		mu := *ru
		mu.RawQuery = ""
		mu.Fragment = ""
		if strings.TrimLeft(ru.Path, "/") != "" {
			mu.Path = "/.well-known/oauth-protected-resource/" + strings.TrimLeft(ru.Path, "/")
			candidates = append(candidates, candidate{metaURL: mu.String(), resource: resourceURL})
		}
		mu.Path = "/.well-known/oauth-protected-resource"
		rootRes := *ru
		rootRes.Path = ""
		rootRes.RawQuery = ""
		rootRes.Fragment = ""
		candidates = append(candidates, candidate{metaURL: mu.String(), resource: resourceURL})
		candidates = append(candidates, candidate{metaURL: mu.String(), resource: rootRes.String()})
	}

	safeClient := *client
	if safeClient.CheckRedirect == nil {
		safeClient.CheckRedirect = authproxy.CheckSameOrigin
	}
	for _, c := range candidates {
		prm, err := oauthex.GetProtectedResourceMetadata(ctx, c.metaURL, c.resource, &safeClient)
		if err == nil && prm != nil && len(prm.AuthorizationServers) > 0 {
			return prm
		}
	}
	return nil
}

// isSafeMetadataURL prevents SSRF from untrusted WWW-Authenticate resource_metadata URLs.
func isSafeMetadataURL(metaRaw, resourceRaw string) bool {
	mu, err := url.Parse(strings.TrimSpace(metaRaw))
	if err != nil || mu.Host == "" || mu.User != nil {
		return false
	}
	ru, rErr := url.Parse(resourceRaw)
	if rErr != nil {
		return false
	}
	scheme := strings.ToLower(mu.Scheme)
	sameHost := strings.EqualFold(normalizedHostPort(mu), normalizedHostPort(ru))
	if scheme == "https" {
		return sameHost
	}
	if scheme == "http" {
		host := mu.Hostname()
		isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
		return isLoopback && sameHost
	}
	return false
}

func normalizedHostPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if port == "" {
		return host
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

// deviceEndpointCaptureTransport extracts device_authorization_endpoint from
// the authorization server metadata JSON fetched by auth.GetAuthServerMetadata
// without making duplicate well-known HTTP requests.
type deviceEndpointCaptureTransport struct {
	base     http.RoundTripper
	endpoint string
}

func (t *deviceEndpointCaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK || t.endpoint != "" {
		return resp, err
	}
	if strings.Contains(req.URL.Path, "/.well-known/") || strings.Contains(req.URL.Path, "openid-configuration") {
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if rErr != nil {
			return nil, rErr
		}
		var doc struct {
			DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
		}
		if json.Unmarshal(body, &doc) == nil && doc.DeviceAuthorizationEndpoint != "" {
			t.endpoint = doc.DeviceAuthorizationEndpoint
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
	}
	return resp, nil
}

// prmFallbackTransport intercepts 404 responses on /.well-known/oauth-protected-resource
// when an explicit issuer was configured (e.g., OpenAPI/GraphQL APIs without RFC 9728 PRM),
// returning a synthetic PRM pointing to the configured issuer so go-sdk/auth and extauth
// execute their full RFC 8414 / PKCE / DCR / SEP-1046 pipelines seamlessly.
type prmFallbackTransport struct {
	base     http.RoundTripper
	resource string
	issuer   string
}

func (t *prmFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if t.issuer != "" && strings.HasPrefix(req.URL.Path, "/.well-known/oauth-protected-resource") && resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		payload, _ := json.Marshal(oauthex.ProtectedResourceMetadata{
			Resource:             t.resource,
			AuthorizationServers: []string{t.issuer},
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(payload)),
			Request:    req,
		}, nil
	}
	return resp, nil
}

func withPRMFallbackClient(base *http.Client, resource, issuer string) *http.Client {
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	clone := *base
	clone.Transport = &prmFallbackTransport{
		base:     rt,
		resource: resource,
		issuer:   issuer,
	}
	return &clone
}

func syntheticChallenge(ctx context.Context, resourceURL string, scopes []string) (*http.Request, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resourceURL, nil)
	if err != nil {
		return nil, nil, err
	}
	hdr := http.Header{}
	if len(scopes) > 0 {
		hdr.Set("WWW-Authenticate", fmt.Sprintf(`Bearer scope=%q`, strings.Join(scopes, " ")))
	} else {
		hdr.Set("WWW-Authenticate", "Bearer")
	}
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}
	return req, resp, nil
}

func mergeScopes(a, b []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, s := range append(slices.Clone(a), b...) {
		for field := range strings.FieldsSeq(s) {
			if _, ok := seen[field]; !ok {
				seen[field] = struct{}{}
				out = append(out, field)
			}
		}
	}
	return out
}

func extractTokenScopes(tok *oauth2.Token) []string {
	if tok == nil {
		return nil
	}
	raw, ok := tok.Extra("scope").(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Fields(raw)
}

func computeTokenTTL(now, expiry time.Time) time.Duration {
	if expiry.IsZero() {
		return DefaultAccessTokenTTL
	}
	d := expiry.Sub(now)
	if d <= 0 {
		return time.Second
	}
	return d
}

func authStyleToMethod(style oauth2.AuthStyle, secret string) string {
	if secret == "" {
		return "none"
	}
	switch style {
	case oauth2.AuthStyleInParams:
		return "client_secret_post"
	default:
		return "client_secret_basic"
	}
}

func selectAuthMethodName(supported []string, hasSecret bool) string {
	if !hasSecret {
		return "none"
	}
	if slices.Contains(supported, "client_secret_post") {
		return "client_secret_post"
	}
	return "client_secret_basic"
}
