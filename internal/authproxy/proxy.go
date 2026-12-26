package authproxy

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/awnumar/memguard"

	"github.com/coreaiutils/oactl/internal/config"
)

const (
	// HeaderNonce carries the per-proxy 256-bit hex nonce between AuthTransport and _auth-proxy.
	HeaderNonce = "X-Oactl-Nonce"

	// HeaderTargetScheme and HeaderTargetHost carry the requested upstream origin
	// so _auth-proxy can enforce the connection's host allowlist before forwarding.
	HeaderTargetScheme = "X-Oactl-Target-Scheme"
	HeaderTargetHost   = "X-Oactl-Target-Host"

	// ReadyPath is the nonce-protected readiness probe served by _auth-proxy.
	ReadyPath = "/_oactl/ready"

	// EnvAccessToken is the environment variable populated by opq exec for OAuth connections.
	EnvAccessToken = "OACTL_ACCESS_TOKEN"

	// EnvStaticSecret is the environment variable populated by opq exec for static credentials.
	EnvStaticSecret = "OACTL_STATIC_SECRET"

	defaultDrainHTTPTimeout    = 30 * time.Second
	defaultDrainSSEIdleTimeout = 5 * time.Second
)

// ErrCrossOriginRedirect is returned when a redirect or request targets a different origin
// than the connection's configured upstream URL.
var ErrCrossOriginRedirect = errors.New("cross-origin redirect blocked")

// ProxyOptions configures the isolated UDS _auth-proxy process.
type ProxyOptions struct {
	SocketPath          string
	TargetURL           string
	AuthType            string
	APIKeyIn            string
	APIKeyName          string
	BasicUsername       string
	MaxResponseBytes    int64
	Stdin               io.Reader
	EnvVar              string
	DrainHTTPTimeout    time.Duration
	DrainSSEIdleTimeout time.Duration
	HTTPTransport       http.RoundTripper
}

// CheckSameOrigin is an http.Client CheckRedirect function that blocks cross-origin
// redirects so credentials are never leaked to another scheme or host.
func CheckSameOrigin(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
		return fmt.Errorf("%w: %s://%s -> %s://%s",
			ErrCrossOriginRedirect,
			via[0].URL.Scheme, via[0].URL.Host,
			req.URL.Scheme, req.URL.Host,
		)
	}
	return nil
}

// RunProxy runs the authenticated UDS reverse proxy until ctx is canceled.
// It reads the 256-bit hex nonce from stdin, closes stdin, reads the credential
// from env, immediately unsets the env var, stores the secret in a memguard.LockedBuffer,
// and serves requests on a 0600 Unix domain socket inside a 0700 directory.
func RunProxy(ctx context.Context, opts ProxyOptions) error {
	if strings.TrimSpace(opts.SocketPath) == "" {
		return errors.New("authproxy: socket path is required")
	}
	targetURL, err := parseAllowedTarget(opts.TargetURL)
	if err != nil {
		return err
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	nonceBytes, err := readNonce(stdin)
	if err != nil {
		return err
	}

	authType := cmp.Or(opts.AuthType, config.AuthNone)
	lockedSecret, err := loadAndUnsetSecret(authType, opts.EnvVar)
	if err != nil {
		return err
	}
	if lockedSecret != nil {
		defer lockedSecret.Destroy()
	}

	sockDir := filepath.Dir(opts.SocketPath)
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return fmt.Errorf("authproxy: create socket dir %q: %w", sockDir, err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		return fmt.Errorf("authproxy: chmod socket dir %q: %w", sockDir, err)
	}
	if err := os.Remove(opts.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("authproxy: remove stale socket %q: %w", opts.SocketPath, err)
	}

	ln, err := net.Listen("unix", opts.SocketPath)
	if err != nil {
		return fmt.Errorf("authproxy: listen unix %q: %w", opts.SocketPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(opts.SocketPath)
	}()

	if err := os.Chmod(opts.SocketPath, 0o600); err != nil {
		return fmt.Errorf("authproxy: chmod socket %q: %w", opts.SocketPath, err)
	}

	upstreamTransport := opts.HTTPTransport
	if upstreamTransport == nil {
		upstreamTransport = newUpstreamTransport()
	}
	maxRespBytes := opts.MaxResponseBytes
	if maxRespBytes <= 0 {
		maxRespBytes = config.DefaultMaxResponseBytes
	}
	drainHTTP := cmp.Or(opts.DrainHTTPTimeout, defaultDrainHTTPTimeout)
	drainSSEIdle := cmp.Or(opts.DrainSSEIdleTimeout, defaultDrainSSEIdleTimeout)

	drainingCh := make(chan struct{})

	rp := &httputil.ReverseProxy{
		Transport:     upstreamTransport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del(HeaderNonce)
			pr.Out.Header.Del(HeaderTargetScheme)
			pr.Out.Header.Del(HeaderTargetHost)
			// Request uncompressed responses so streaming scrubbing always sees plaintext.
			pr.Out.Header.Del("Accept-Encoding")

			pr.Out.URL.Scheme = targetURL.Scheme
			pr.Out.URL.Host = targetURL.Host
			pr.Out.Host = targetURL.Host

			injectAuth(pr.Out, authType, opts, lockedSecret)
		},
		ModifyResponse: func(resp *http.Response) error {
			if isRedirectStatus(resp.StatusCode) {
				if loc := resp.Header.Get("Location"); loc != "" {
					resolved, parseErr := resp.Request.URL.Parse(loc)
					if parseErr != nil || !sameOrigin(targetURL, resolved) {
						_ = resp.Body.Close()
						return ErrCrossOriginRedirect
					}
				}
			}

			if resp.ContentLength > maxRespBytes {
				_ = resp.Body.Close()
				return ErrResponseTooLarge
			}

			mediaType, mtErr := parseMediaTypeLower(resp.Header.Get("Content-Type"))
			needScrub := lockedSecret != nil && lockedSecret.Size() > 0 && shouldScrub(resp.StatusCode, mediaType, mtErr)

			body := newLimitedReadCloser(resp.Body, maxRespBytes)

			if needScrub {
				enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
				skipDecompress := resp.StatusCode == http.StatusNoContent ||
					resp.StatusCode == http.StatusNotModified ||
					resp.ContentLength == 0 ||
					(resp.Request != nil && resp.Request.Method == http.MethodHead)
				if !skipDecompress && (enc == "gzip" || enc == "x-gzip") {
					rawBody := body
					gzr, gzErr := gzip.NewReader(rawBody)
					if gzErr != nil {
						_ = rawBody.Close()
						return fmt.Errorf("authproxy: decompress gzip response: %w", gzErr)
					}
					body = newLimitedReadCloser(&compositeReadCloser{Reader: gzr, closeFn: func() error {
						err1 := gzr.Close()
						err2 := rawBody.Close()
						return errors.Join(err1, err2)
					}}, maxRespBytes)
					resp.Header.Del("Content-Encoding")
				}
			}

			// Wrap drainAwareSSEReader INSIDE scrubbingReadCloser so a drain timeout
			// never calls scrubbingReadCloser.Close() concurrently with Read().
			if mtErr == nil && mediaType == "text/event-stream" {
				body = newDrainAwareSSEReader(body, drainingCh, drainSSEIdle)
			}

			if needScrub {
				body = newScrubbingReadCloser(body, lockedSecret.Bytes())
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
			}

			resp.Body = body
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			switch {
			case errors.Is(proxyErr, ErrCrossOriginRedirect):
				http.Error(w, "cross-origin redirect blocked", http.StatusBadGateway)
			case errors.Is(proxyErr, ErrResponseTooLarge):
				http.Error(w, "upstream response exceeded max_response_bytes", http.StatusBadGateway)
			default:
				http.Error(w, "upstream proxy error", http.StatusBadGateway)
			}
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotNonce := r.Header.Get(HeaderNonce)
		if subtle.ConstantTimeCompare([]byte(gotNonce), nonceBytes) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == ReadyPath {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ready"}`))
			return
		}

		reqScheme := r.Header.Get(HeaderTargetScheme)
		reqHost := r.Header.Get(HeaderTargetHost)
		if reqScheme != "" || reqHost != "" {
			if !strings.EqualFold(reqScheme, targetURL.Scheme) || !strings.EqualFold(reqHost, targetURL.Host) {
				http.Error(w, "target host not allowed", http.StatusForbidden)
				return
			}
		}

		rp.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case serveErr := <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	case <-ctx.Done():
		close(drainingCh)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), drainHTTP)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	}
}

func newUpstreamTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
	}
}

func parseAllowedTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("authproxy: invalid target url %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("authproxy: target url scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("authproxy: target url %q missing host", raw)
	}
	if u.User != nil {
		return nil, errors.New("authproxy: target url must not embed credentials")
	}
	u.Scheme = scheme
	return u, nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	return strings.EqualFold(normalizedHostPort(a), normalizedHostPort(b))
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
	return net.JoinHostPort(host, port)
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

type compositeReadCloser struct {
	io.Reader
	closeFn func() error
}

func (c *compositeReadCloser) Close() error {
	return c.closeFn()
}

func readNonce(r io.Reader) ([]byte, error) {
	defer func() {
		if c, ok := r.(io.Closer); ok {
			_ = c.Close()
		}
	}()

	limited := io.LimitReader(r, 256)
	br := bufio.NewReader(limited)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("authproxy: read nonce from stdin: %w", err)
	}
	trimmed := strings.TrimSpace(line)
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("authproxy: stdin nonce must be a 256-bit (64-char) hex string")
	}
	return []byte(strings.ToLower(trimmed)), nil
}

func loadAndUnsetSecret(authType, envVar string) (*memguard.LockedBuffer, error) {
	var secret string
	if envVar != "" {
		secret = os.Getenv(envVar)
		_ = os.Unsetenv(envVar)
	} else {
		secret = cmp.Or(os.Getenv(EnvAccessToken), os.Getenv(EnvStaticSecret))
	}
	_ = os.Unsetenv(EnvAccessToken)
	_ = os.Unsetenv(EnvStaticSecret)

	if authType == config.AuthNone {
		return nil, nil
	}
	if secret == "" {
		return nil, fmt.Errorf("authproxy: missing secret in environment for auth type %q", authType)
	}
	buf := []byte(secret)
	locked := memguard.NewBufferFromBytes(buf)
	return locked, nil
}

func injectAuth(req *http.Request, authType string, opts ProxyOptions, secret *memguard.LockedBuffer) {
	if secret == nil || secret.Size() == 0 {
		return
	}
	val := string(secret.Bytes())
	switch authType {
	case config.AuthOAuth2, config.AuthBearer:
		req.Header.Set("Authorization", "Bearer "+val)
	case config.AuthAPIKey:
		name := cmp.Or(opts.APIKeyName, "X-API-Key")
		if strings.EqualFold(opts.APIKeyIn, "query") {
			if q, err := url.ParseQuery(req.URL.RawQuery); err == nil {
				q.Set(name, val)
				req.URL.RawQuery = q.Encode()
			} else {
				param := url.QueryEscape(name) + "=" + url.QueryEscape(val)
				if req.URL.RawQuery == "" {
					req.URL.RawQuery = param
				} else {
					req.URL.RawQuery += "&" + param
				}
			}
		} else {
			req.Header.Set(name, val)
		}
	case config.AuthBasic:
		req.SetBasicAuth(opts.BasicUsername, val)
	}
}

// drainAwareSSEReader enforces an idle timeout on SSE streams once the server begins draining.
type drainAwareSSEReader struct {
	rc          io.ReadCloser
	drainingCh  <-chan struct{}
	idleTimeout time.Duration
	closeOnce   sync.Once
	timedOut    bool
	buf         []byte
}

func newDrainAwareSSEReader(rc io.ReadCloser, drainingCh <-chan struct{}, idleTimeout time.Duration) io.ReadCloser {
	return &drainAwareSSEReader{
		rc:          rc,
		drainingCh:  drainingCh,
		idleTimeout: idleTimeout,
	}
}

func (d *drainAwareSSEReader) Read(p []byte) (int, error) {
	if d.timedOut {
		return 0, io.EOF
	}
	select {
	case <-d.drainingCh:
		// Server is draining: read into an internal buffer so the caller's slice p
		// is never raced if the idle timer fires before d.rc.Read unblocks.
		if cap(d.buf) < len(p) {
			d.buf = make([]byte, len(p))
		}
		tmp := d.buf[:len(p)]
		type readResult struct {
			n   int
			err error
		}
		ch := make(chan readResult, 1)
		go func() {
			n, err := d.rc.Read(tmp)
			ch <- readResult{n: n, err: err}
		}()
		timer := time.NewTimer(d.idleTimeout)
		defer timer.Stop()
		select {
		case res := <-ch:
			if res.n > 0 {
				copy(p, tmp[:res.n])
			}
			return res.n, res.err
		case <-timer.C:
			d.timedOut = true
			_ = d.Close()
			return 0, io.EOF
		}
	default:
		return d.rc.Read(p)
	}
}

func (d *drainAwareSSEReader) Close() error {
	var err error
	d.closeOnce.Do(func() {
		err = d.rc.Close()
	})
	return err
}
