package oauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreaiutils/oactl/internal/authproxy"
)

// DefaultRevokeTimeout is the bounded timeout for best-effort RFC 7009 token revocation.
const DefaultRevokeTimeout = 5 * time.Second

// RevokeOptions configures an RFC 7009 token revocation request.
type RevokeOptions struct {
	Endpoint      string
	Token         string
	TokenTypeHint string // "access_token" or "refresh_token" (optional)
	ClientID      string
	ClientSecret  string
	AuthMethod    string // "client_secret_basic", "client_secret_post", or "none"
	HTTPClient    *http.Client
	Timeout       time.Duration
}

// RevokeToken sends a best-effort RFC 7009 POST request to revoke a token at the AS.
// It never includes the token or client secret in returned error messages.
func RevokeToken(ctx context.Context, opts RevokeOptions) error {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		return errors.New("oauth revoke: revocation endpoint is empty")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return errors.New("oauth revoke: token is empty")
	}

	timeout := cmp.Or(opts.Timeout, DefaultRevokeTimeout)
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	form := url.Values{
		"token": {opts.Token},
	}
	if opts.TokenTypeHint != "" {
		form.Set("token_type_hint", opts.TokenTypeHint)
	}

	useBasic := opts.ClientSecret != "" && opts.AuthMethod != "client_secret_post"
	if !useBasic {
		if opts.ClientID != "" {
			form.Set("client_id", opts.ClientID)
		}
		if opts.ClientSecret != "" {
			form.Set("client_secret", opts.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("oauth revoke: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if useBasic {
		req.SetBasicAuth(opts.ClientID, opts.ClientSecret)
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
		return fmt.Errorf("oauth revoke: request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()

	// RFC 7009 §2.2: HTTP 200 OK indicates revocation succeeded (or token was already invalid).
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("oauth revoke: server returned HTTP %d", resp.StatusCode)
	}
	return nil
}
