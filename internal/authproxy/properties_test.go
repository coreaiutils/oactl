package authproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreaiutils/oactl/internal/config"
)

func TestProperty_ScrubbingReadCloser_MatchesReplaceAll(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	alphabet := []byte("abAB01._-")

	for i := range 500 {
		tokLen := 1 + rng.IntN(24)
		tok := make([]byte, tokLen)
		for j := range tok {
			tok[j] = alphabet[rng.IntN(len(alphabet))]
		}
		if i == 0 {
			// Adversarial repetitive-prefix token (previously quadratic).
			tok = []byte(strings.Repeat("a", 63) + "b")
		}

		// Build payload mixing random bytes and exact/partial token occurrences.
		var buf bytes.Buffer
		parts := rng.IntN(16)
		for range parts {
			switch rng.IntN(3) {
			case 0:
				buf.Write(tok)
			case 1:
				cut := 1 + rng.IntN(len(tok))
				buf.Write(tok[:cut])
			default:
				n := rng.IntN(40)
				for range n {
					buf.WriteByte(alphabet[rng.IntN(len(alphabet))])
				}
			}
		}
		payload := buf.Bytes()
		want := bytes.ReplaceAll(payload, tok, redactedReplacement)

		chunkSize := 1 + rng.IntN(17)
		src := &chunkedReader{data: payload, chunkSize: chunkSize}
		sr := newScrubbingReadCloser(io.NopCloser(src), tok)
		got, err := io.ReadAll(sr)
		if err != nil {
			t.Fatalf("iter %d: ReadAll: %v", i, err)
		}
		if err := sr.Close(); err != nil {
			t.Fatalf("iter %d: Close: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("iter %d (tok=%q chunk=%d): mismatch\ngot:  %q\nwant: %q", i, tok, chunkSize, got, want)
		}
		if sc, ok := sr.(*scrubbingReadCloser); ok {
			backing := sc.pending[:cap(sc.pending)]
			for idx, b := range backing {
				if b != 0 {
					t.Fatalf("iter %d: pending backing[%d]=%d not zeroed on Close", i, idx, b)
				}
			}
		}
	}
}

func TestScrubbing_GzipResponseDecompressedAndScrubbed(t *testing.T) {
	const secret = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_abc_def_ghi_jkl"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "" {
			t.Errorf("upstream saw Accept-Encoding=%q, want empty", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		tok := r.Header.Get("Authorization")
		_, _ = gz.Write([]byte(`{"a":"` + tok + `","b":"` + tok + `"}`))
		_ = gz.Close()
	}))
	defer upstream.Close()

	sockPath := filepath.Join(shortTempDir(t), "gz.sock")
	_, nonceHex := startInProcessProxy(t, ProxyOptions{
		SocketPath: sockPath,
		TargetURL:  upstream.URL,
		AuthType:   config.AuthBearer,
		EnvVar:     EnvAccessToken,
	}, secret)
	waitSocketReady(t, sockPath, nonceHex)

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, "http://proxy.local/echo", nil)
	req.Header.Set(HeaderNonce, nonceHex)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read scrubbed response: %v", err)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected Content-Encoding stripped, got %q", ce)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("secret leaked in decompressed gzip response: %s", body)
	}
	want := `{"a":"Bearer [REDACTED]","b":"Bearer [REDACTED]"}`
	if string(body) != want {
		t.Fatalf("got %s, want %s", body, want)
	}
}

func TestSameOrigin_DefaultPortsAndCase(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://api.example.com/v1", "https://api.example.com:443/v2", true},
		{"HTTPS://API.EXAMPLE.COM/v1", "https://api.example.com:443/v2", true},
		{"http://api.example.com/v1", "http://api.example.com:80/v2", true},
		{"https://api.example.com/v1", "https://api.example.com:8443/v2", false},
		{"http://api.example.com/v1", "https://api.example.com/v1", false},
		{"https://api.example.com/v1", "https://evil.example.com/v1", false},
	}
	for _, tc := range cases {
		ua, _ := url.Parse(tc.a)
		ub, _ := url.Parse(tc.b)
		if got := sameOrigin(ua, ub); got != tc.want {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseAllowedTarget_RejectsCredentialsAndNormalizesScheme(t *testing.T) {
	if _, err := parseAllowedTarget("https://user:pass@api.example.com"); err == nil {
		t.Fatal("expected error for embedded credentials in target URL")
	}
	u, err := parseAllowedTarget("HTTPS://api.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if u.Scheme != "https" {
		t.Fatalf("scheme = %q, want https", u.Scheme)
	}
}

func TestProxyHandle_IsDeadIdempotentAndStopTerminates(t *testing.T) {
	done := make(chan struct{})
	h := &proxyHandle{done: done}
	errBoom := errors.New("boom")
	h.exitErr.Store(&errBoom)
	close(done)

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 20 {
				if !h.isDead() {
					t.Errorf("isDead() returned false after done closed")
				}
			}
			h.stop(50 * time.Millisecond)
		})
	}
	wg.Wait()
	if !errors.Is(h.waitErr(), errBoom) {
		t.Fatalf("waitErr() = %v, want %v", h.waitErr(), errBoom)
	}
}

type blockingReadCloser struct {
	block chan struct{}
	once  sync.Once
}

func (b *blockingReadCloser) Read(p []byte) (int, error) {
	<-b.block
	if len(p) > 0 {
		p[0] = 'X'
	}
	return 1, io.EOF
}

func (b *blockingReadCloser) Close() error {
	b.once.Do(func() { close(b.block) })
	return nil
}

func TestDrainAwareSSEReader_NoDataRaceOnTimeout(t *testing.T) {
	draining := make(chan struct{})
	close(draining)
	src := &blockingReadCloser{block: make(chan struct{})}
	// Exact production ordering from proxy.go: drainAwareSSEReader INSIDE scrubbingReadCloser.
	r := newScrubbingReadCloser(newDrainAwareSSEReader(src, draining, 15*time.Millisecond), []byte("SECRET_TOKEN"))

	callerBuf := make([]byte, 16)
	n, err := r.Read(callerBuf)
	if n != 0 || err != io.EOF {
		t.Fatalf("Read = (%d, %v), want (0, EOF)", n, err)
	}
	// Overwrite caller buffer immediately; must not race with background reader goroutine.
	for i := range callerBuf {
		callerBuf[i] = 'Z'
	}
	if n2, err2 := r.Read(callerBuf); n2 != 0 || err2 != io.EOF {
		t.Fatalf("second Read = (%d, %v), want (0, EOF)", n2, err2)
	}
	_ = r.Close()
}

func TestWaitReady_EarlyExitAndSocketPathLimit(t *testing.T) {
	// PR #2: deep StateDir exceeds 103-byte sun_path limit and fails cleanly before spawning.
	deepState := filepath.Join(t.TempDir(), strings.Repeat("a", 120))
	tr, err := NewAuthTransport(AuthTransportConfig{
		ConnName: "demo",
		Conn:     &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com", Auth: &config.AuthConfig{Type: config.AuthBearer}},
		Paths:    config.Paths{ConfigDir: deepState, StateDir: deepState, CacheDir: deepState},
		SpawnProxyFunc: func(context.Context, string, string, int64) (ProxyProcess, error) {
			t.Fatal("SpawnProxyFunc must not be called when socket path exceeds OS limit")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	if _, err := tr.startProxyHandle(t.Context(), 1, nil); err == nil || !strings.Contains(err.Error(), "exceeds OS limit") {
		t.Fatalf("expected OS limit error, got %v", err)
	}

	// PR #3: early exit returns immediately without waiting ReadyTimeout.
	short := shortTempDir(t)
	tr2, err := NewAuthTransport(AuthTransportConfig{
		ConnName:     "demo",
		Conn:         &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com", Auth: &config.AuthConfig{Type: config.AuthBearer}},
		Paths:        config.Paths{ConfigDir: short, StateDir: short, CacheDir: short},
		ReadyTimeout: 5 * time.Second,
		SpawnProxyFunc: func(context.Context, string, string, int64) (ProxyProcess, error) {
			return immediateExitProc{err: errors.New("crashed")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr2.Close() }()
	start := time.Now()
	_, err = tr2.startProxyHandle(t.Context(), 1, nil)
	if err == nil || !strings.Contains(err.Error(), "exited before ready") {
		t.Fatalf("expected exited before ready error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("early exit took %v, expected immediate return", elapsed)
	}
}

type immediateExitProc struct{ err error }

func (p immediateExitProc) Wait() error            { return p.err }
func (p immediateExitProc) Signal(os.Signal) error { return nil }
func (p immediateExitProc) Kill() error            { return nil }

func BenchmarkScrubbingReadCloser10MiB(b *testing.B) {
	tok := []byte("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_abc_def_ghi")
	chunk := append([]byte(`{"msg":"hello world","tok":"`), tok...)
	chunk = append(chunk, []byte(`"}`+"\n")...)
	var data []byte
	for len(data) < 10<<20 {
		data = append(data, chunk...)
	}
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		sr := newScrubbingReadCloser(io.NopCloser(bytes.NewReader(data)), tok)
		_, _ = io.Copy(io.Discard, sr)
		_ = sr.Close()
	}
}
