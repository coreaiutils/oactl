package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// memStore is an in-memory vault.Store for deterministic OAuth unit tests.
type memStore struct {
	mu      sync.Mutex
	secrets map[string][]byte
	ttls    map[string]time.Duration
	setLog  []string
	failKey string
}

func newMemStore() *memStore {
	return &memStore{
		secrets: make(map[string][]byte),
		ttls:    make(map[string]time.Duration),
	}
}

func (m *memStore) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setLog = append(m.setLog, key)
	if m.failKey != "" && key == m.failKey {
		return errors.New("simulated opq set failure")
	}
	m.secrets[key] = bytes.Clone(value)
	m.ttls[key] = ttl
	return nil
}

func (m *memStore) Info(_ context.Context, key string) (*vault.SecretInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.secrets[key]; !ok {
		return nil, vault.ErrSecretNotFound
	}
	info := &vault.SecretInfo{Name: key, Status: "active", HasValue: true}
	if ttl := m.ttls[key]; ttl > 0 {
		exp := time.Now().Add(ttl)
		info.ExpiresAt = &exp
	}
	return info, nil
}

func (m *memStore) List(_ context.Context, _ string) ([]vault.SecretInfo, error) { return nil, nil }
func (m *memStore) Revoke(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.secrets, key)
	return nil
}
func (m *memStore) Delete(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.secrets, k)
	}
	return nil
}
func (m *memStore) ExecCmd(ctx context.Context, _ map[string]string, cmd string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, cmd, args...)
}
func (m *memStore) Binary() string { return "fake-opq" }

func (m *memStore) get(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.secrets[key])
}

func TestLogin_PKCE_PRM_DCR_RFC9207_RFC8707(t *testing.T) {
	t.Parallel()

	var (
		mu              sync.Mutex
		savedChallenge  string
		savedResource   string
		dcrRegisteredID string
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, srv.URL))
			w.WriteHeader(http.StatusUnauthorized)

		case "/.well-known/oauth-protected-resource/mcp":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL},
				"scopes_supported":      []string{"mcp:read"},
			})

		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                     srv.URL,
				"authorization_endpoint":                     srv.URL + "/authorize",
				"token_endpoint":                             srv.URL + "/token",
				"registration_endpoint":                      srv.URL + "/register",
				"revocation_endpoint":                        srv.URL + "/revoke",
				"jwks_uri":                                   srv.URL + "/jwks",
				"response_types_supported":                   []string{"code"},
				"code_challenge_methods_supported":           []string{"S256"},
				"scopes_supported":                           []string{"mcp:read", "offline_access"},
				"authorization_response_iss_parameter_supported": true,
			})

		case "/register":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			mu.Lock()
			dcrRegisteredID = "dcr-client-123"
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":                  "dcr-client-123",
				"token_endpoint_auth_method": "none",
				"redirect_uris":              []string{},
			})

		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", 400)
				return
			}
			// Verify PKCE S256 verifier matches saved challenge.
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

			mu.Lock()
			wantChallenge := savedChallenge
			wantRes := savedResource
			mu.Unlock()

			if gotChallenge != wantChallenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			if r.FormValue("resource") != wantRes {
				http.Error(w, "resource mismatch", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "pkce_access_tok_1",
				"token_type":    "Bearer",
				"expires_in":    1800,
				"refresh_token": "pkce_refresh_tok_1",
				"scope":         "mcp:read offline_access",
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := newMemStore()
	paths := config.Paths{
		ConfigDir: t.TempDir(),
		StateDir:  t.TempDir(),
		CacheDir:  t.TempDir(),
	}
	conn := &config.Connection{
		Kind: config.KindMCP,
		URL:  srv.URL + "/mcp",
		Auth: &config.AuthConfig{Type: config.AuthOAuth2},
	}

	var out bytes.Buffer
	res, err := Login(t.Context(), LoginOptions{
		ConnName:   "my_mcp",
		Conn:       conn,
		Paths:      paths,
		Store:      store,
		Flow:       config.FlowPKCE,
		Out:        &out,
		HTTPClient: srv.Client(),
		OpenBrowser: func(rawURL string) error {
			// Simulate user approving in browser and redirecting to loopback callback with RFC 9207 iss.
			u, err := url.Parse(rawURL)
			if err != nil {
				return err
			}
			q := u.Query()
			if q.Get("code_challenge_method") != "S256" {
				return fmt.Errorf("expected S256, got %q", q.Get("code_challenge_method"))
			}
			mu.Lock()
			savedChallenge = q.Get("code_challenge")
			savedResource = q.Get("resource")
			mu.Unlock()

			cbURL, err := url.Parse(q.Get("redirect_uri"))
			if err != nil {
				return err
			}
			cbQ := cbURL.Query()
			cbQ.Set("code", "auth_code_xyz")
			cbQ.Set("state", q.Get("state"))
			cbQ.Set("iss", srv.URL)
			cbURL.RawQuery = cbQ.Encode()

			go func() {
				resp, reqErr := http.Get(cbURL.String())
				if reqErr == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Login PKCE failed: %v", err)
	}

	if !res.HasRefreshToken {
		t.Fatal("expected HasRefreshToken=true")
	}
	if res.Meta.ClientID != dcrRegisteredID {
		t.Fatalf("Meta.ClientID = %q, want %q", res.Meta.ClientID, dcrRegisteredID)
	}
	if res.Meta.Generation != 1 {
		t.Fatalf("Meta.Generation = %d, want 1", res.Meta.Generation)
	}
	if store.get(vault.AccessTokenKey("my_mcp")) != "pkce_access_tok_1" {
		t.Fatalf("access_token not persisted")
	}
	if store.get(vault.RefreshTokenKey("my_mcp")) != "pkce_refresh_tok_1" {
		t.Fatalf("refresh_token not persisted")
	}
}

func TestLoopbackSession_ManualCallback(t *testing.T) {
	t.Parallel()

	input := "http://127.0.0.1/callback?code=manual_code_1&state=st42&iss=https://as.example.com\n"
	var out bytes.Buffer
	sess, err := NewLoopbackSession(LoopbackOptions{
		NoBrowser:      true,
		ManualCallback: true,
		In:             strings.NewReader(input),
		Out:            &out,
	})
	if err != nil {
		t.Fatalf("NewLoopbackSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.Fetcher()(t.Context(), &auth.AuthorizationArgs{URL: "https://as.example.com/authorize"})
	if err != nil {
		t.Fatalf("manual fetcher: %v", err)
	}
	if res.Code != "manual_code_1" || res.State != "st42" || res.Iss != "https://as.example.com" {
		t.Fatalf("unexpected manual result: %+v", res)
	}
}

func TestLogin_ClientCredentials_SEP1046(t *testing.T) {
	t.Parallel()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                              srv.URL,
				"authorization_endpoint":              srv.URL + "/authorize",
				"token_endpoint":                      srv.URL + "/token",
				"jwks_uri":                            srv.URL + "/jwks",
				"response_types_supported":            []string{"code"},
				"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
			})
		case "/token":
			_ = r.ParseForm()
			if r.FormValue("grant_type") != "client_credentials" {
				http.Error(w, "wrong grant", 400)
				return
			}
			if r.FormValue("client_id") != "svc-client" || r.FormValue("client_secret") != "svc-secret" {
				http.Error(w, "bad creds", 401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "cc_token_1",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := newMemStore()
	paths := config.Paths{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()}
	conn := &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  srv.URL + "/api",
		Auth: &config.AuthConfig{
			Type:     config.AuthOAuth2,
			Issuer:   srv.URL,
			ClientID: "svc-client",
			Scopes:   []string{"api:read"},
		},
	}

	res, err := Login(t.Context(), LoginOptions{
		ConnName:     "svc_api",
		Conn:         conn,
		Paths:        paths,
		Store:        store,
		Flow:         config.FlowClientCredentials,
		ClientSecret: "svc-secret",
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("Login client-credentials: %v", err)
	}
	if res.Flow != config.FlowClientCredentials {
		t.Fatalf("Flow = %q, want client-credentials", res.Flow)
	}
	if store.get(vault.AccessTokenKey("svc_api")) != "cc_token_1" {
		t.Fatalf("access_token mismatch")
	}
	if store.get(vault.ClientSecretKey("svc_api")) != "svc-secret" {
		t.Fatalf("client_secret not persisted")
	}
}

func TestLogin_DeviceFlow_RFC8628(t *testing.T) {
	t.Parallel()

	var pollCount atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                        srv.URL,
				"authorization_endpoint":        srv.URL + "/authorize",
				"token_endpoint":                srv.URL + "/token",
				"device_authorization_endpoint": srv.URL + "/device",
				"jwks_uri":                      srv.URL + "/jwks",
				"response_types_supported":      []string{"code"},
			})
		case "/device":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev-code-1",
				"user_code":        "ABCD-EFGH",
				"verification_uri": srv.URL + "/verify",
				"expires_in":       300,
				"interval":         1,
			})
		case "/token":
			if pollCount.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "dev_access_1",
				"refresh_token": "dev_refresh_1",
				"token_type":    "Bearer",
				"expires_in":    600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := newMemStore()
	paths := config.Paths{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()}
	conn := &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  srv.URL + "/api",
		Auth: &config.AuthConfig{
			Type:     config.AuthOAuth2,
			Issuer:   srv.URL,
			ClientID: "dev-client",
		},
	}

	var out bytes.Buffer
	res, err := Login(t.Context(), LoginOptions{
		ConnName:   "dev_api",
		Conn:       conn,
		Paths:      paths,
		Store:      store,
		Flow:       config.FlowDevice,
		NoBrowser:  true,
		Out:        &out,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Login device flow: %v", err)
	}
	if !strings.Contains(out.String(), "ABCD-EFGH") {
		t.Fatalf("expected user_code in output, got: %s", out.String())
	}
	if !res.HasRefreshToken || store.get(vault.AccessTokenKey("dev_api")) != "dev_access_1" {
		t.Fatalf("device tokens not persisted properly")
	}
}

func TestRefreshWithLock_Concurrent10Goroutines_ZeroReuseDetection(t *testing.T) {
	t.Parallel()

	var (
		mu            sync.Mutex
		activeRefresh = "rt_gen_1"
		usedRefresh   = map[string]bool{}
		reuseDetected atomic.Bool
		tokenHits     atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		_ = r.ParseForm()
		gotRT := r.FormValue("refresh_token")

		mu.Lock()
		if usedRefresh[gotRT] || gotRT != activeRefresh {
			reuseDetected.Store(true)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":             "invalid_grant",
				"error_description": "refresh token reuse detected",
			})
			return
		}
		usedRefresh[gotRT] = true
		activeRefresh = "rt_gen_2"
		mu.Unlock()

		// Slight delay so all 10 goroutines contend on flock.
		time.Sleep(30 * time.Millisecond)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at_gen_2",
			"refresh_token": "rt_gen_2",
			"token_type":    "Bearer",
			"expires_in":    1800,
		})
	}))
	defer srv.Close()

	store := newMemStore()
	paths := config.Paths{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()}
	if err := vault.SaveMeta(paths.MetaPath("rot"), &vault.ConnMeta{
		Issuer:        srv.URL,
		TokenEndpoint: srv.URL + "/token",
		ClientID:      "c1",
		Generation:    1,
		UpdatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveMeta: %v", err)
	}

	const goroutines = 10
	var (
		wg         sync.WaitGroup
		skippedCnt atomic.Int32
		rotatedCnt atomic.Int32
		errCh      = make(chan error, goroutines)
	)

	startGate := make(chan struct{})
	for range goroutines {
		wg.Go(func() {
			<-startGate
			res, err := RefreshWithLock(t.Context(), RefreshOptions{
				ConnName:     "rot",
				Paths:        paths,
				Store:        store,
				RefreshToken: "rt_gen_1",
				HTTPClient:   srv.Client(),
			}, 1)
			if err != nil {
				errCh <- err
				return
			}
			if res.Skipped {
				skippedCnt.Add(1)
			} else if res.RotatedRefreshToken {
				rotatedCnt.Add(1)
			}
		})
	}
	close(startGate)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent refresh error: %v", err)
	}
	if reuseDetected.Load() {
		t.Fatal("refresh token reuse was detected by AS!")
	}
	if tokenHits.Load() != 1 {
		t.Fatalf("token endpoint hit %d times, want exactly 1", tokenHits.Load())
	}
	if rotatedCnt.Load() != 1 || skippedCnt.Load() != goroutines-1 {
		t.Fatalf("rotated=%d skipped=%d, want 1 and %d", rotatedCnt.Load(), skippedCnt.Load(), goroutines-1)
	}
	meta, err := vault.LoadMeta(paths.MetaPath("rot"))
	if err != nil {
		t.Fatalf("LoadMeta: %v", err)
	}
	if meta.Generation != 2 {
		t.Fatalf("meta.Generation = %d, want 2", meta.Generation)
	}
	if store.get(vault.RefreshTokenKey("rot")) != "rt_gen_2" {
		t.Fatalf("rotated refresh_token not persisted")
	}
	if store.get(vault.AccessTokenKey("rot")) != "at_gen_2" {
		t.Fatalf("new access_token not persisted")
	}
}

func TestRefresh_StrictCommitOrdering_AbortsOnRefreshTokenWriteFailure(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at_new",
			"refresh_token": "rt_rotated",
			"expires_in":    1200,
		})
	}))
	defer srv.Close()

	store := newMemStore()
	store.failKey = vault.RefreshTokenKey("strict")
	paths := config.Paths{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()}

	if err := vault.SaveMeta(paths.MetaPath("strict"), &vault.ConnMeta{
		TokenEndpoint: srv.URL + "/token",
		ClientID:      "c1",
		Generation:    5,
	}); err != nil {
		t.Fatalf("SaveMeta: %v", err)
	}

	_, err := Refresh(t.Context(), RefreshOptions{
		ConnName:     "strict",
		Paths:        paths,
		Store:        store,
		RefreshToken: "rt_old",
		HTTPClient:   srv.Client(),
	})
	if !errors.Is(err, ErrRefreshTokenCommitFailed) {
		t.Fatalf("expected ErrRefreshTokenCommitFailed, got: %v", err)
	}
	// Verify access_token was NOT written and meta.Generation was NOT bumped.
	if store.get(vault.AccessTokenKey("strict")) != "" {
		t.Fatal("access_token must NOT be written when refresh_token commit fails")
	}
	meta, _ := vault.LoadMeta(paths.MetaPath("strict"))
	if meta.Generation != 5 {
		t.Fatalf("meta.Generation = %d, want unchanged 5", meta.Generation)
	}
}

func TestRefresh_InvalidGrantRecords30sCooldown(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": "token revoked",
		})
	}))
	defer srv.Close()

	store := newMemStore()
	paths := config.Paths{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()}
	if err := vault.SaveMeta(paths.MetaPath("ig"), &vault.ConnMeta{
		TokenEndpoint: srv.URL + "/token",
		ClientID:      "c1",
		Generation:    1,
	}); err != nil {
		t.Fatalf("SaveMeta: %v", err)
	}

	now := time.Now().UTC()
	_, err := Refresh(t.Context(), RefreshOptions{
		ConnName:     "ig",
		Paths:        paths,
		Store:        store,
		RefreshToken: "rt_revoked",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return now },
	})
	if !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant, got: %v", err)
	}

	meta, _ := vault.LoadMeta(paths.MetaPath("ig"))
	if !meta.InInvalidGrantCooldown(now.Add(10 * time.Second)) {
		t.Fatal("expected 30s invalid_grant cooldown to be active")
	}

	// Second RefreshWithLock must fail immediately without calling AS.
	_, err = RefreshWithLock(t.Context(), RefreshOptions{
		ConnName:     "ig",
		Paths:        paths,
		Store:        store,
		RefreshToken: "rt_revoked",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return now.Add(5 * time.Second) },
	}, 1)
	if !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant during cooldown, got: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("AS hit %d times, want 1 (second blocked by cooldown)", hits.Load())
	}
}

func TestRevokeToken_RFC7009(t *testing.T) {
	t.Parallel()

	var gotToken, gotHint, gotUser, gotPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotToken = r.FormValue("token")
		gotHint = r.FormValue("token_type_hint")
		gotUser, gotPass, _ = r.BasicAuth()
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := RevokeToken(t.Context(), RevokeOptions{
		Endpoint:      srv.URL + "/revoke",
		Token:         "secret_tok_99",
		TokenTypeHint: "refresh_token",
		ClientID:      "cid",
		ClientSecret:  "csec",
		AuthMethod:    "client_secret_basic",
		HTTPClient:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if gotToken != "secret_tok_99" || gotHint != "refresh_token" || gotUser != "cid" || gotPass != "csec" {
		t.Fatalf("unexpected revoke request: token=%q hint=%q user=%q pass=%q", gotToken, gotHint, gotUser, gotPass)
	}

	err = RevokeToken(t.Context(), RevokeOptions{
		Endpoint:   srv.URL + "/fail",
		Token:      "do_not_leak_this_token",
		HTTPClient: srv.Client(),
	})
	if err == nil {
		t.Fatal("expected error on 500")
	}
	if strings.Contains(err.Error(), "do_not_leak_this_token") {
		t.Fatalf("token leaked in error message: %v", err)
	}
}
