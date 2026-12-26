package oauth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

const (
	defaultManualRedirectURI = "http://127.0.0.1/callback"
	callbackPath             = "/callback"
)

// LoopbackOptions configures the RFC 8252 loopback / manual OAuth callback handler.
type LoopbackOptions struct {
	NoBrowser      bool
	ManualCallback bool
	RedirectURI    string
	In             io.Reader
	Out            io.Writer
	OpenBrowser    func(rawURL string) error
}

// LoopbackSession manages an ephemeral 127.0.0.1:0 HTTP callback server (RFC 8252)
// or manual paste-URL callback flow for auth.AuthorizationCodeFetcher.
type LoopbackSession struct {
	opts        LoopbackOptions
	ln          net.Listener
	redirectURL string
	closeOnce   sync.Once
}

// NewLoopbackSession binds an ephemeral 127.0.0.1:0 listener unless ManualCallback is set.
func NewLoopbackSession(opts LoopbackOptions) (*LoopbackSession, error) {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stderr
	}
	if opts.OpenBrowser == nil {
		opts.OpenBrowser = openSystemBrowser
	}

	if opts.ManualCallback {
		redir := strings.TrimSpace(opts.RedirectURI)
		if redir == "" {
			redir = defaultManualRedirectURI
		}
		return &LoopbackSession{
			opts:        opts,
			redirectURL: redir,
		}, nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("oauth loopback listen: %w", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	return &LoopbackSession{
		opts:        opts,
		ln:          ln,
		redirectURL: fmt.Sprintf("http://127.0.0.1:%d%s", addr.Port, callbackPath),
	}, nil
}

// RedirectURL returns the exact redirect URI (including ephemeral loopback port)
// to register with the authorization server.
func (s *LoopbackSession) RedirectURL() string {
	return s.redirectURL
}

// Close closes the underlying loopback listener if still open.
func (s *LoopbackSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.ln != nil {
			err = s.ln.Close()
		}
	})
	return err
}

// Fetcher returns an auth.AuthorizationCodeFetcher compatible with go-sdk/auth.
func (s *LoopbackSession) Fetcher() auth.AuthorizationCodeFetcher {
	return func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		if args == nil || strings.TrimSpace(args.URL) == "" {
			return nil, errors.New("oauth: authorization URL is empty")
		}

		if s.opts.ManualCallback {
			return s.fetchManual(ctx, args.URL)
		}
		return s.fetchLoopback(ctx, args.URL)
	}
}

func (s *LoopbackSession) fetchLoopback(ctx context.Context, authURL string) (*auth.AuthorizationResult, error) {
	type cbOutcome struct {
		res *auth.AuthorizationResult
		err error
	}
	outcomeCh := make(chan cbOutcome, 1)
	var deliverOnce sync.Once
	deliver := func(res *auth.AuthorizationResult, err error) {
		deliverOnce.Do(func() {
			outcomeCh <- cbOutcome{res: res, err: err}
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		res, err := parseCallbackQuery(r.URL.Query())
		if err != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Authorization Failed</h1><p>You may close this window.</p></body></html>")
			deliver(nil, err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Authorization Complete</h1><p>You may close this window and return to oactl.</p></body></html>")
		deliver(res, nil)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(s.ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = s.Close()
	}()

	if s.opts.NoBrowser {
		_, _ = fmt.Fprintf(s.opts.Out, "Open the following URL in your browser to authorize:\n\n  %s\n\nWaiting for callback on %s ...\n", authURL, s.redirectURL)
	} else {
		_, _ = fmt.Fprintf(s.opts.Out, "Opening browser for authorization...\nIf it does not open automatically, visit:\n  %s\n", authURL)
		if err := s.opts.OpenBrowser(authURL); err != nil {
			_, _ = fmt.Fprintf(s.opts.Out, "Could not launch browser (%v); please open the URL above manually.\n", err)
		}
	}

	select {
	case out := <-outcomeCh:
		return out.res, out.err
	case err := <-serveErrCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return nil, fmt.Errorf("oauth loopback server error: %w", err)
		}
		return nil, errors.New("oauth loopback server closed before receiving callback")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *LoopbackSession) fetchManual(ctx context.Context, authURL string) (*auth.AuthorizationResult, error) {
	if !s.opts.NoBrowser {
		_ = s.opts.OpenBrowser(authURL)
	}
	_, _ = fmt.Fprintf(s.opts.Out, "Open the following URL in your browser to authorize:\n\n  %s\n\nPaste the full redirect callback URL here and press Enter: ", authURL)

	type readRes struct {
		line string
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		br := bufio.NewReader(s.opts.In)
		line, err := br.ReadString('\n')
		ch <- readRes{line: line, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			return nil, fmt.Errorf("read manual callback: %w", r.err)
		}
		raw := strings.TrimSpace(r.line)
		if raw == "" {
			return nil, errors.New("empty manual callback input")
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.RawQuery == "" {
			return nil, errors.New("manual callback must be a valid redirect URL containing query parameters (code & state)")
		}
		return parseCallbackQuery(parsed.Query())
	}
}

func parseCallbackQuery(q url.Values) (*auth.AuthorizationResult, error) {
	if errCode := strings.TrimSpace(q.Get("error")); errCode != "" {
		desc := strings.TrimSpace(q.Get("error_description"))
		if desc != "" {
			return nil, fmt.Errorf("oauth authorization error %q: %s", errCode, desc)
		}
		return nil, fmt.Errorf("oauth authorization error %q", errCode)
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return nil, errors.New("oauth callback missing required 'code' parameter")
	}
	return &auth.AuthorizationResult{
		Code:  code,
		State: q.Get("state"),
		Iss:   q.Get("iss"),
	}, nil
}

func openSystemBrowser(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("oauth: refusing to open invalid browser URL %q", rawURL)
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("oauth: refusing to open non-http(s) browser URL scheme %q", u.Scheme)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start()
}
