package authproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// inProcessProxy wraps RunProxy in a goroutine to implement ProxyProcess for deterministic tests.
type inProcessProxy struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startInProcessProxy(t *testing.T, opts ProxyOptions, secret string) (*inProcessProxy, string) {
	t.Helper()
	if opts.Stdin == nil {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatalf("rand: %v", err)
		}
		nonceHex := hex.EncodeToString(b[:])
		opts.Stdin = strings.NewReader(nonceHex + "\n")
		return spawnInProcessWithNonce(t, opts, nonceHex, secret), nonceHex
	}
	t.Fatal("use spawnInProcessWithNonce when setting custom stdin")
	return nil, ""
}

var envMu sync.Mutex

func spawnInProcessWithNonce(t *testing.T, opts ProxyOptions, nonceHex, secret string) *inProcessProxy {
	t.Helper()
	envVar := opts.EnvVar
	if envVar == "" {
		if opts.AuthType == config.AuthOAuth2 || opts.AuthType == "" {
			envVar = EnvAccessToken
		} else {
			envVar = EnvStaticSecret
		}
	}
	opts.EnvVar = envVar

	ctx, cancel := context.WithCancel(context.Background())
	p := &inProcessProxy{cancel: cancel, done: make(chan struct{})}

	envMu.Lock()
	_ = os.Setenv(envVar, secret)
	go func() {
		p.err = RunProxy(ctx, opts)
		close(p.done)
	}()

	// Wait until RunProxy unsets the env var or exits (brief poll).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if os.Getenv(envVar) == "" {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	envMu.Unlock()

	t.Cleanup(func() {
		p.cancel()
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
		}
	})
	return p
}

func (p *inProcessProxy) Wait() error {
	<-p.done
	return p.err
}
func (p *inProcessProxy) Signal(sig os.Signal) error {
	if sig == syscall.SIGTERM || sig == syscall.SIGINT {
		p.cancel()
	}
	return nil
}
func (p *inProcessProxy) Kill() error {
	p.cancel()
	return nil
}

// shortTempDir replaces t.TempDir for Unix sockets: macOS caps socket paths at 103 bytes,
// and t.TempDir includes the test name under an already long $TMPDIR.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "oactl-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func waitSocketReady(t *testing.T, sockPath, nonceHex string) *http.Client {
	t.Helper()
	client := &http.Client{
		Transport:     newUDSTransport(sockPath),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://oactl.unix"+ReadyPath, nil)
		req.Header.Set(HeaderNonce, nonceHex)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return client
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy at %s did not become ready", sockPath)
	return nil
}

// chunkedReader yields data in fixed-size chunks to test boundary scrubbing.
type chunkedReader struct {
	data      []byte
	chunkSize int
	pos       int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	end := min(c.pos+c.chunkSize, len(c.data))
	n := copy(p, c.data[c.pos:end])
	c.pos += n
	return n, nil
}

func (c *chunkedReader) Close() error { return nil }

func TestScrubbingReadCloser_AcrossChunkBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		token     string
		input     string
		chunkSize int
		want      string
	}{
		{
			name:      "1-byte chunks split token",
			token:     "sk_secret_12345",
			input:     `{"msg":"leaked sk_secret_12345 here"}`,
			chunkSize: 1,
			want:      `{"msg":"leaked [REDACTED] here"}`,
		},
		{
			name:      "overlapping prefix match",
			token:     "ababc",
			input:     "xxabababcyy",
			chunkSize: 2,
			want:      "xxab[REDACTED]yy",
		},
		{
			name:      "multiple occurrences across chunks",
			token:     "tok_xyz",
			input:     "a tok_xyz b tok_xyz c tok_xy",
			chunkSize: 3,
			want:      "a [REDACTED] b [REDACTED] c tok_xy",
		},
		{
			name:      "token at very end",
			token:     "SECRET",
			input:     "prefix SECRET",
			chunkSize: 4,
			want:      "prefix [REDACTED]",
		},
		{
			name:      "no match",
			token:     "SECRET",
			input:     "clean payload without secret",
			chunkSize: 5,
			want:      "clean payload without secret",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := &chunkedReader{data: []byte(tc.input), chunkSize: tc.chunkSize}
			rc := newScrubbingReadCloser(src, []byte(tc.token))
			defer func() { _ = rc.Close() }()

			// Read using small destination buffer too.
			var out bytes.Buffer
			buf := make([]byte, 3)
			for {
				n, err := rc.Read(buf)
				if n > 0 {
					out.Write(buf[:n])
				}
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("unexpected read err: %v", err)
				}
			}
			if got := out.String(); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunProxy_NonceStrippingAllowlistRedirectAndPermissions(t *testing.T) {
	const secret = "tok_super_secret_value_999"

	var gotAuth, gotNonce, gotTargetHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotNonce = r.Header.Get(HeaderNonce)
		gotTargetHost = r.Header.Get(HeaderTargetHost)

		switch r.URL.Path {
		case "/echo":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"echo":"token=%s"}`, secret)
		case "/redirect-cross":
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
		case "/redirect-same":
			http.Redirect(w, r, "/echo", http.StatusFound)
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
		case "/err-binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, "crash %s", secret)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	runDir := filepath.Join(shortTempDir(t), "run")
	sockPath := filepath.Join(runDir, "test-proxy.sock")
	_, nonceHex := startInProcessProxy(t, ProxyOptions{
		SocketPath:       sockPath,
		TargetURL:        upstream.URL,
		AuthType:         config.AuthOAuth2,
		MaxResponseBytes: 1024,
	}, secret)

	client := waitSocketReady(t, sockPath, nonceHex)

	// Verify 0700 dir and 0600 socket permissions.
	dirInfo, err := os.Stat(runDir)
	if err != nil {
		t.Fatalf("stat runDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("runDir perm = %o, want 0700", perm)
	}
	sockInfo, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat sockPath: %v", err)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("sockPath perm = %o, want 0600", perm)
	}

	// Verify env var was unset.
	if v := os.Getenv(EnvAccessToken); v != "" {
		t.Fatalf("OACTL_ACCESS_TOKEN still set in env!")
	}

	// 1. Invalid nonce rejected with 401.
	reqBadNonce, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/echo", nil)
	reqBadNonce.Header.Set(HeaderNonce, strings.Repeat("0", 64))
	resp, err := client.Do(reqBadNonce)
	if err != nil {
		t.Fatalf("bad nonce req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad nonce status = %d, want 401", resp.StatusCode)
	}

	// 2. Host allowlist violation rejected with 403.
	reqBadHost, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/echo", nil)
	reqBadHost.Header.Set(HeaderNonce, nonceHex)
	reqBadHost.Header.Set(HeaderTargetScheme, "https")
	reqBadHost.Header.Set(HeaderTargetHost, "evil.example.com")
	resp, err = client.Do(reqBadHost)
	if err != nil {
		t.Fatalf("bad host req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad host status = %d, want 403", resp.StatusCode)
	}

	// 3. Valid request injects Bearer, strips X-Oactl-Nonce, and scrubs echoed secret.
	reqOK, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/echo", nil)
	reqOK.Header.Set(HeaderNonce, nonceHex)
	resp, err = client.Do(reqOK)
	if err != nil {
		t.Fatalf("echo req: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("echo status = %d, want 200", resp.StatusCode)
	}
	if gotAuth != "Bearer "+secret {
		t.Fatalf("upstream Authorization = %q, want Bearer <secret>", gotAuth)
	}
	if gotNonce != "" {
		t.Fatalf("X-Oactl-Nonce leaked to upstream: %q", gotNonce)
	}
	if gotTargetHost != "" {
		t.Fatalf("X-Oactl-Target-Host leaked to upstream: %q", gotTargetHost)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("secret leaked in response body: %s", string(body))
	}
	if string(body) != `{"echo":"token=[REDACTED]"}` {
		t.Fatalf("unexpected scrubbed body: %s", string(body))
	}

	// 4. Cross-origin redirect blocked (502).
	reqCross, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/redirect-cross", nil)
	reqCross.Header.Set(HeaderNonce, nonceHex)
	resp, err = client.Do(reqCross)
	if err != nil {
		t.Fatalf("cross redirect req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("cross redirect status = %d, want 502", resp.StatusCode)
	}

	// 5. Same-origin redirect allowed through proxy.
	reqSame, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/redirect-same", nil)
	reqSame.Header.Set(HeaderNonce, nonceHex)
	resp, err = client.Do(reqSame)
	if err != nil {
		t.Fatalf("same redirect req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("same redirect status = %d, want 302", resp.StatusCode)
	}

	// 6. 5xx error body scrubbed even with application/octet-stream.
	reqErrBin, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/err-binary", nil)
	reqErrBin.Header.Set(HeaderNonce, nonceHex)
	resp, err = client.Do(reqErrBin)
	if err != nil {
		t.Fatalf("err-binary req: %v", err)
	}
	errBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(errBody), secret) || string(errBody) != "crash [REDACTED]" {
		t.Fatalf("5xx binary body not scrubbed: %q", string(errBody))
	}

	// 7. Response body cap enforced (Content-Length > 1024 rejected with 502).
	reqBig, _ := http.NewRequest(http.MethodGet, "http://oactl.unix/big", nil)
	reqBig.Header.Set(HeaderNonce, nonceHex)
	resp, err = client.Do(reqBig)
	if err != nil {
		t.Fatalf("big req: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("big response status = %d, want 502", resp.StatusCode)
	}
}

func TestRunProxy_SSEStreamingAndScrubbing(t *testing.T) {
	const secret = "sse_secret_token_42"
	secondEventGate := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)

		// Send first event immediately, split secret across two flushes.
		_, _ = io.WriteString(w, "data: hello sse_sec")
		flusher.Flush()
		_, _ = io.WriteString(w, "ret_token_42 world\n\n")
		flusher.Flush()

		// Wait until client confirms it received event 1 BEFORE sending event 2.
		<-secondEventGate
		_, _ = io.WriteString(w, "data: event2\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	sockPath := filepath.Join(shortTempDir(t), "sse.sock")
	_, nonceHex := startInProcessProxy(t, ProxyOptions{
		SocketPath: sockPath,
		TargetURL:  upstream.URL,
		AuthType:   config.AuthOAuth2,
	}, secret)

	client := waitSocketReady(t, sockPath, nonceHex)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://oactl.unix/events", nil)
	req.Header.Set(HeaderNonce, nonceHex)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("sse request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	scanner := bufio.NewScanner(resp.Body)
	if !scanner.Scan() {
		t.Fatalf("expected first SSE line, err=%v", scanner.Err())
	}
	line1 := scanner.Text()
	if line1 != "data: hello [REDACTED] world" {
		t.Fatalf("line1 = %q, want scrubbed event 1", line1)
	}
	// Consume blank line separating SSE events, then release event 2.
	scanner.Scan()
	close(secondEventGate)

	if !scanner.Scan() {
		t.Fatalf("expected second SSE line, err=%v", scanner.Err())
	}
	if got := scanner.Text(); got != "data: event2" {
		t.Fatalf("line2 = %q, want %q", got, "data: event2")
	}
}

func TestAuthTransport_HotSwapWithoutDroppingInFlight(t *testing.T) {
	var currentToken atomic.Value
	currentToken.Store("token_gen_1")

	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseInFlight) })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			close(inFlightStarted)
			<-releaseInFlight
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "slow-ok:"+r.Header.Get("Authorization"))
		case "/fast":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "fast-ok:"+r.Header.Get("Authorization"))
		}
	}))
	defer upstream.Close()

	paths := config.Paths{
		ConfigDir: t.TempDir(),
		StateDir:  shortTempDir(t),
		CacheDir:  t.TempDir(),
	}

	conn := &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  upstream.URL,
		Auth: &config.AuthConfig{Type: config.AuthOAuth2},
	}

	tr, err := NewAuthTransport(AuthTransportConfig{
		ConnName: "demo",
		Conn:     conn,
		Paths:    paths,
		SpawnProxyFunc: func(ctx context.Context, sockPath, nonceHex string, generation int64) (ProxyProcess, error) {
			tok := currentToken.Load().(string)
			return spawnInProcessWithNonce(t, ProxyOptions{
				SocketPath: sockPath,
				TargetURL:  upstream.URL,
				AuthType:   config.AuthOAuth2,
				Stdin:      strings.NewReader(nonceHex + "\n"),
			}, nonceHex, tok), nil
		},
		RefreshFunc: func(ctx context.Context) error {
			currentToken.Store("token_gen_2")
			meta, _ := vault.LoadMetaOrEmpty(paths.MetaPath("demo"))
			meta.Generation++
			meta.UpdatedAt = time.Now().UTC()
			return vault.SaveMeta(paths.MetaPath("demo"), meta)
		},
	})
	if err != nil {
		t.Fatalf("NewAuthTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()
	defer release() // Closing the proxy and upstream waits for /slow, so a failed test must release it first.

	client := NewHTTPClient(tr)

	// Start a slow in-flight request on generation 0.
	slowErrCh := make(chan error, 1)
	slowBodyCh := make(chan string, 1)
	go func() {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL+"/slow", nil)
		resp, err := client.Do(req)
		if err != nil {
			slowErrCh <- err
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		slowBodyCh <- string(b)
		slowErrCh <- nil
	}()

	select {
	case <-inFlightStarted:
	case err := <-slowErrCh:
		t.Fatalf("in-flight request ended before reaching upstream: %v", err)
	}

	// Trigger hot-swap N -> N+1 while /slow is still in flight.
	if err := tr.SwapToNewProxy(t.Context()); err != nil {
		t.Fatalf("SwapToNewProxy: %v", err)
	}
	if tr.CurrentGeneration() != 1 {
		t.Fatalf("CurrentGeneration = %d, want 1", tr.CurrentGeneration())
	}

	// New request immediately uses generation N+1 (token_gen_2; note scrubber redacts token_gen_2).
	reqFast, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL+"/fast", nil)
	respFast, err := client.Do(reqFast)
	if err != nil {
		t.Fatalf("fast req after swap: %v", err)
	}
	fastBody, _ := io.ReadAll(respFast.Body)
	_ = respFast.Body.Close()
	if string(fastBody) != "fast-ok:Bearer [REDACTED]" {
		t.Fatalf("fastBody = %q, want fast-ok:Bearer [REDACTED]", string(fastBody))
	}

	// Release slow in-flight request on old proxy N and confirm it completes cleanly!
	release()
	if err := <-slowErrCh; err != nil {
		t.Fatalf("in-flight request failed during hot-swap: %v", err)
	}
	if got := <-slowBodyCh; got != "slow-ok:Bearer [REDACTED]" {
		t.Fatalf("slowBody = %q, want slow-ok:Bearer [REDACTED]", got)
	}
}

func TestAuthTransport_RollbackOnSwapFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	paths := config.Paths{
		ConfigDir: t.TempDir(),
		StateDir:  shortTempDir(t),
		CacheDir:  t.TempDir(),
	}

	var failNext atomic.Bool
	conn := &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  upstream.URL,
		Auth: &config.AuthConfig{Type: config.AuthOAuth2},
	}

	tr, err := NewAuthTransport(AuthTransportConfig{
		ConnName: "rollback",
		Conn:     conn,
		Paths:    paths,
		SpawnProxyFunc: func(ctx context.Context, sockPath, nonceHex string, generation int64) (ProxyProcess, error) {
			if failNext.Load() {
				return nil, errors.New("simulated N+1 startup failure")
			}
			return spawnInProcessWithNonce(t, ProxyOptions{
				SocketPath: sockPath,
				TargetURL:  upstream.URL,
				AuthType:   config.AuthOAuth2,
				Stdin:      strings.NewReader(nonceHex + "\n"),
			}, nonceHex, "good_token"), nil
		},
		RefreshFunc: func(ctx context.Context) error {
			meta, _ := vault.LoadMetaOrEmpty(paths.MetaPath("rollback"))
			meta.Generation++
			return vault.SaveMeta(paths.MetaPath("rollback"), meta)
		},
	})
	if err != nil {
		t.Fatalf("NewAuthTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	client := NewHTTPClient(tr)

	// Initial request succeeds on gen 0.
	resp, err := client.Get(upstream.URL + "/ping")
	if err != nil {
		t.Fatalf("initial req: %v", err)
	}
	_ = resp.Body.Close()

	// Next swap fails to start N+1.
	failNext.Store(true)
	if err := tr.SwapToNewProxy(t.Context()); err == nil {
		t.Fatal("expected swap error when N+1 fails to start")
	}

	// Old proxy gen 0 must still be active and serving requests!
	if tr.CurrentGeneration() != 0 {
		t.Fatalf("generation = %d, want 0 after rollback", tr.CurrentGeneration())
	}
	resp, err = client.Get(upstream.URL + "/ping")
	if err != nil {
		t.Fatalf("request after rollback failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestAuthTransport_Reactive401RetryAnd403NoRetry(t *testing.T) {
	var currentToken atomic.Value
	currentToken.Store("stale_token")

	var hits401 atomic.Int32
	var hits403 atomic.Int32
	var refreshCount atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/needs-refresh":
			hits401.Add(1)
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("Authorization") != "Bearer fresh_token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/always-401":
			hits401.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		case "/insufficient-scope":
			hits403.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="repo write:org", error_description="need write"`)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer upstream.Close()

	paths := config.Paths{
		ConfigDir: t.TempDir(),
		StateDir:  shortTempDir(t),
		CacheDir:  t.TempDir(),
	}
	conn := &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  upstream.URL,
		Auth: &config.AuthConfig{Type: config.AuthOAuth2},
	}

	tr, err := NewAuthTransport(AuthTransportConfig{
		ConnName: "github",
		Conn:     conn,
		Paths:    paths,
		SpawnProxyFunc: func(ctx context.Context, sockPath, nonceHex string, generation int64) (ProxyProcess, error) {
			tok := currentToken.Load().(string)
			return spawnInProcessWithNonce(t, ProxyOptions{
				SocketPath: sockPath,
				TargetURL:  upstream.URL,
				AuthType:   config.AuthOAuth2,
				Stdin:      strings.NewReader(nonceHex + "\n"),
			}, nonceHex, tok), nil
		},
		RefreshFunc: func(ctx context.Context) error {
			refreshCount.Add(1)
			currentToken.Store("fresh_token")
			meta, _ := vault.LoadMetaOrEmpty(paths.MetaPath("github"))
			meta.Generation++
			return vault.SaveMeta(paths.MetaPath("github"), meta)
		},
	})
	if err != nil {
		t.Fatalf("NewAuthTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	client := NewHTTPClient(tr)

	// 1. 401 triggers 1x refresh + replay of POST body.
	resp, err := client.Post(upstream.URL+"/needs-refresh", "application/json", strings.NewReader(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("POST /needs-refresh: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(body) != `{"hello":"world"}` {
		t.Fatalf("replayed body = %q, want %q", string(body), `{"hello":"world"}`)
	}
	if refreshCount.Load() != 1 {
		t.Fatalf("refreshCount = %d, want 1", refreshCount.Load())
	}

	// 2. Always-401 retries at most 1x (2 upstream hits total for this request).
	hits401.Store(0)
	resp, err = client.Get(upstream.URL + "/always-401")
	if err != nil {
		t.Fatalf("GET /always-401: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if hits401.Load() != 2 {
		t.Fatalf("always-401 hits = %d, want 2 (1 initial + 1 retry)", hits401.Load())
	}

	// 3. 403 insufficient_scope NEVER retries and returns structured InsufficientScopeError.
	_, err = client.Get(upstream.URL + "/insufficient-scope")
	if err == nil {
		t.Fatal("expected InsufficientScopeError on 403 insufficient_scope")
	}
	scopeErr, ok := errors.AsType[*InsufficientScopeError](err)
	if !ok {
		t.Fatalf("expected *InsufficientScopeError, got %T: %v", err, err)
	}
	if hits403.Load() != 1 {
		t.Fatalf("403 hits = %d, want 1 (must never retry)", hits403.Load())
	}
	wantRemediation := `oactl login github --scope "repo write:org"`
	if scopeErr.Remediation() != wantRemediation {
		t.Fatalf("remediation = %q, want %q", scopeErr.Remediation(), wantRemediation)
	}
}

func TestAuthTransport_InvalidGrantCooldown(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	paths := config.Paths{
		ConfigDir: t.TempDir(),
		StateDir:  shortTempDir(t),
		CacheDir:  t.TempDir(),
	}
	cooldownUntil := time.Now().Add(30 * time.Second)
	if err := vault.SaveMeta(paths.MetaPath("cool"), &vault.ConnMeta{
		InvalidGrantUntil: &cooldownUntil,
	}); err != nil {
		t.Fatalf("SaveMeta: %v", err)
	}

	var refreshCalls atomic.Int32
	tr, err := NewAuthTransport(AuthTransportConfig{
		ConnName: "cool",
		Conn: &config.Connection{
			Kind: config.KindOpenAPI,
			URL:  upstream.URL,
			Auth: &config.AuthConfig{Type: config.AuthOAuth2},
		},
		Paths: paths,
		SpawnProxyFunc: func(ctx context.Context, sockPath, nonceHex string, generation int64) (ProxyProcess, error) {
			return spawnInProcessWithNonce(t, ProxyOptions{
				SocketPath: sockPath,
				TargetURL:  upstream.URL,
				AuthType:   config.AuthOAuth2,
				Stdin:      strings.NewReader(nonceHex + "\n"),
			}, nonceHex, "tok"), nil
		},
		RefreshFunc: func(ctx context.Context) error {
			refreshCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewAuthTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()

	client := NewHTTPClient(tr)
	_, err = client.Get(upstream.URL + "/test")
	if !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant during cooldown, got: %v", err)
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("RefreshFunc called %d times during cooldown, want 0", refreshCalls.Load())
	}
}

func TestAuthTransport_ReportsWhyCredentialCheckFailed(t *testing.T) {
	tests := []struct {
		name      string
		opq       string
		wantLogin bool
		wantText  string
	}{
		{"opq cannot reach its backend", `echo "dial tcp 127.0.0.1:8200: connect: can't assign requested address" >&2; exit 1`, false, "can't assign requested address"},
		{"opq is not installed", `echo "opq: command not found" >&2; exit 127`, false, "command not found"},
		{"no credential stored", `echo "opq: secret \"$2\" not found; run 'opq list' to see stored secrets" >&2; exit 1`, true, "missing or expired credential"},
		{"credential expired", `echo '{"status":"EXPIRED"}'`, true, "credential expired"},
		{"credential revoked", `echo '{"status":"REVOKED"}'`, true, "credential revoked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			opq := filepath.Join(dir, "opq")
			if err := os.WriteFile(opq, []byte("#!/bin/sh\n"+tt.opq+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			const url = "https://api.example.com"
			tr, err := NewAuthTransport(AuthTransportConfig{
				ConnName: "demo",
				Conn:     &config.Connection{Kind: config.KindOpenAPI, URL: url, Auth: &config.AuthConfig{Type: config.AuthAPIKey}},
				Paths:    config.Paths{ConfigDir: dir, StateDir: dir, CacheDir: dir},
				Store:    vault.NewOPQStore(opq),
			})
			if err != nil {
				t.Fatalf("NewAuthTransport: %v", err)
			}
			defer func() { _ = tr.Close() }()

			_, err = NewHTTPClient(tr).Get(url)
			if err == nil || !strings.Contains(err.Error(), tt.wantText) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantText)
			}
			if got := errors.Is(err, ErrAuthRequired); got != tt.wantLogin {
				t.Errorf("asks for a login = %v, want %v: %v", got, tt.wantLogin, err)
			}
		})
	}
}
