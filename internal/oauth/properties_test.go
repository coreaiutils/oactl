package oauth

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

func TestRevokeToken_BlocksCrossOriginRedirect(t *testing.T) {
	attackerHit := false
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/collect", http.StatusTemporaryRedirect)
	}))
	defer authSrv.Close()

	err := RevokeToken(t.Context(), RevokeOptions{
		Endpoint:     authSrv.URL + "/revoke",
		Token:        "SUPER_SECRET_TOKEN",
		ClientID:     "cid",
		ClientSecret: "SUPER_SECRET_CS",
		AuthMethod:   "client_secret_post",
	})
	if err == nil {
		t.Fatal("expected error blocking cross-origin redirect")
	}
	if attackerHit {
		t.Fatal("RevokeToken followed cross-origin 307 redirect and leaked credentials")
	}
}

func TestPRMFallbackTransport_PreservesTransportErrors(t *testing.T) {
	tr := &prmFallbackTransport{
		base:     roundTripErr{err: context.Canceled},
		resource: "https://api.example.com",
		issuer:   "https://as.example.com",
	}
	u, _ := url.Parse("https://api.example.com/.well-known/oauth-protected-resource")
	resp, err := tr.RoundTrip(&http.Request{URL: u})
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected transport error to propagate, got synthetic 200 OK")
	}
}

type roundTripErr struct{ err error }

func (r roundTripErr) RoundTrip(*http.Request) (*http.Response, error) { return nil, r.err }

func TestIsSafeMetadataURL(t *testing.T) {
	cases := []struct {
		meta, resource string
		want           bool
	}{
		{"https://api.example.com/.well-known/oauth-protected-resource", "https://api.example.com/mcp", true},
		{"http://127.0.0.1:8080/.well-known/oauth-protected-resource", "http://127.0.0.1:8080/mcp", true},
		{"http://169.254.169.254/latest/meta-data/", "https://api.example.com/mcp", false},
		{"https://evil.example.com/.well-known/prm", "https://api.example.com/mcp", false},
		{"file:///etc/passwd", "https://api.example.com/mcp", false},
		{"https://user:pass@api.example.com/.well-known/prm", "https://api.example.com/mcp", false},
	}
	for _, tc := range cases {
		if got := isSafeMetadataURL(tc.meta, tc.resource); got != tc.want {
			t.Errorf("isSafeMetadataURL(%q, %q) = %v, want %v", tc.meta, tc.resource, got, tc.want)
		}
	}
}

func TestOpenSystemBrowser_RejectsNonHTTP(t *testing.T) {
	for _, bad := range []string{"file:///etc/passwd", "javascript:alert(1)", "custom://open", "not a url"} {
		if err := openSystemBrowser(bad); err == nil {
			t.Errorf("openSystemBrowser(%q) succeeded, want error", bad)
		}
	}
}

func TestRefresh_ClampsExpiresInOverflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"new_at","expires_in":9223372036854775807}`)
	}))
	defer srv.Close()

	dir := t.TempDir()
	paths := config.Paths{ConfigDir: dir, StateDir: dir, CacheDir: dir}
	if err := vault.SaveMeta(paths.MetaPath("demo"), &vault.ConnMeta{
		TokenEndpoint: srv.URL,
		ClientID:      "cid",
		Generation:    1,
	}); err != nil {
		t.Fatal(err)
	}
	store := newMemStore()
	res, err := Refresh(t.Context(), RefreshOptions{
		ConnName:     "demo",
		Paths:        paths,
		Store:        store,
		RefreshToken: "rt_1",
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if res.AccessTokenTTL <= 0 {
		t.Fatalf("AccessTokenTTL overflowed to %v, want > 0", res.AccessTokenTTL)
	}
	_ = math.MaxInt64
	_ = strings.TrimSpace
}
