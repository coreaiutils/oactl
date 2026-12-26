package authproxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/sync/singleflight"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

const (
	defaultProactiveRefreshWindow = 60 * time.Second
	defaultRefreshTimeout         = 20 * time.Second
	// opq takes several seconds to start the proxy on a busy machine.
	defaultReadyTimeout       = 15 * time.Second
	defaultMaxReplayBodyBytes = 4 * 1024 * 1024 // 4 MiB
)

var (
	// ErrAuthRequired indicates no valid credential is available and interactive login is required.
	ErrAuthRequired = errors.New("authentication required")

	// ErrInvalidGrant indicates the refresh token was rejected (invalid_grant) and cooldown is active.
	ErrInvalidGrant = errors.New("invalid_grant: re-authentication required")
)

// AuthRequiredError is returned when authentication is missing, expired, or rejected.
type AuthRequiredError struct {
	ConnName string
	Reason   string
	Err      error
}

func (e *AuthRequiredError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("connection %q requires authentication (%s): run `oactl login %s`", e.ConnName, e.Reason, e.ConnName)
	}
	return fmt.Sprintf("connection %q requires authentication: run `oactl login %s`", e.ConnName, e.ConnName)
}

func (e *AuthRequiredError) Unwrap() error {
	if e.Err != nil {
		return e.Err
	}
	return ErrAuthRequired
}

// InsufficientScopeError is returned on HTTP 403 with WWW-Authenticate error="insufficient_scope".
// AuthTransport never retries this error automatically.
type InsufficientScopeError struct {
	ConnName       string
	RequiredScopes []string
	Description    string
}

func (e *InsufficientScopeError) Error() string {
	cmd := e.Remediation()
	if e.Description != "" {
		return fmt.Sprintf("insufficient_scope for connection %q (%s): run `%s`", e.ConnName, e.Description, cmd)
	}
	return fmt.Sprintf("insufficient_scope for connection %q: run `%s`", e.ConnName, cmd)
}

// Remediation returns the exact CLI command to grant the required scopes.
func (e *InsufficientScopeError) Remediation() string {
	if len(e.RequiredScopes) == 0 {
		return fmt.Sprintf("oactl login %s", e.ConnName)
	}
	return fmt.Sprintf("oactl login %s --scope %q", e.ConnName, strings.Join(e.RequiredScopes, " "))
}

// ProxyProcess represents a running isolated _auth-proxy instance.
// Tests may inject a custom SpawnProxyFunc returning a ProxyProcess.
type ProxyProcess interface {
	Wait() error
	Signal(sig os.Signal) error
	Kill() error
}

type osProxyProcess struct {
	cmd *exec.Cmd
}

func (p *osProxyProcess) Wait() error              { return p.cmd.Wait() }
func (p *osProxyProcess) Signal(s os.Signal) error { return p.cmd.Process.Signal(s) }
func (p *osProxyProcess) Kill() error              { return p.cmd.Process.Kill() }

// AuthTransportConfig configures the supervisor AuthTransport.
type AuthTransportConfig struct {
	ConnName               string
	Conn                   *config.Connection
	Paths                  config.Paths
	Store                  vault.Store
	SelfBinary             string
	ProactiveRefreshWindow time.Duration
	RefreshTimeout         time.Duration
	ReadyTimeout           time.Duration
	DrainHTTPTimeout       time.Duration
	DrainSSEIdleTimeout    time.Duration
	MaxReplayBodyBytes     int64
	Stderr                 io.Writer
	Now                    func() time.Time

	// Optional hooks for in-process testing without spawning external binaries.
	SpawnProxyFunc func(ctx context.Context, sockPath, nonceHex string, generation int64) (ProxyProcess, error)
	RefreshFunc    func(ctx context.Context) error
}

type proxyHandle struct {
	sockPath   string
	nonceHex   string
	generation int64
	expiresAt  *time.Time
	proc       ProxyProcess
	done       chan struct{}
	exitErr    atomic.Pointer[error]
	client     *http.Client
	transport  *http.Transport
	stopOnce   sync.Once
}

func (h *proxyHandle) stop(drainTimeout time.Duration) {
	if h == nil {
		return
	}
	h.stopOnce.Do(func() {
		if h.proc != nil {
			_ = h.proc.Signal(syscall.SIGTERM)
			timer := time.NewTimer(drainTimeout)
			defer timer.Stop()
			select {
			case <-h.done:
			case <-timer.C:
				_ = h.proc.Kill()
				<-h.done
			}
		}
		if h.transport != nil {
			h.transport.CloseIdleConnections()
		}
		if h.sockPath != "" {
			_ = os.Remove(h.sockPath)
		}
	})
}

func (h *proxyHandle) isDead() bool {
	if h == nil {
		return true
	}
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

func (h *proxyHandle) waitErr() error {
	if p := h.exitErr.Load(); p != nil {
		return *p
	}
	return nil
}

// AuthTransport is an http.RoundTripper that lazily supervises an isolated
// UDS _auth-proxy process, handles proactive and reactive OAuth token refreshes,
// performs zero-downtime proxy hot-swaps, and never holds secrets in supervisor memory.
type AuthTransport struct {
	cfg       AuthTransportConfig
	targetURL *url.URL
	direct    *http.Transport

	mu       sync.Mutex
	closed   bool
	current  atomic.Pointer[proxyHandle]
	spawnSeq atomic.Int64
	startSF  singleflight.Group
	swapSF   singleflight.Group
	draining sync.WaitGroup
}

// NewAuthTransport constructs a lazy AuthTransport without starting _auth-proxy or invoking opq.
func NewAuthTransport(cfg AuthTransportConfig) (*AuthTransport, error) {
	if strings.TrimSpace(cfg.ConnName) == "" {
		return nil, errors.New("authproxy: connection name is required")
	}
	if cfg.Conn == nil {
		return nil, errors.New("authproxy: connection config is required")
	}
	targetURL, err := parseAllowedTarget(cfg.Conn.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Conn.EffectiveAuthType() != config.AuthNone && cfg.Store == nil && cfg.SpawnProxyFunc == nil {
		return nil, errors.New("authproxy: vault store is required for authenticated connections")
	}

	cfg.ProactiveRefreshWindow = cmp.Or(cfg.ProactiveRefreshWindow, defaultProactiveRefreshWindow)
	cfg.RefreshTimeout = cmp.Or(cfg.RefreshTimeout, defaultRefreshTimeout)
	cfg.ReadyTimeout = cmp.Or(cfg.ReadyTimeout, defaultReadyTimeout)
	cfg.DrainHTTPTimeout = cmp.Or(cfg.DrainHTTPTimeout, defaultDrainHTTPTimeout)
	cfg.DrainSSEIdleTimeout = cmp.Or(cfg.DrainSSEIdleTimeout, defaultDrainSSEIdleTimeout)
	if cfg.MaxReplayBodyBytes <= 0 {
		cfg.MaxReplayBodyBytes = defaultMaxReplayBodyBytes
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &AuthTransport{
		cfg:       cfg,
		targetURL: targetURL,
		direct:    newUpstreamTransport(),
	}, nil
}

// NewHTTPClient wraps tr in an *http.Client that blocks cross-origin redirects.
func NewHTTPClient(tr *AuthTransport) *http.Client {
	return &http.Client{
		Transport:     tr,
		CheckRedirect: CheckSameOrigin,
	}
}

// RoundTrip executes req through the isolated _auth-proxy (or direct transport for AuthNone).
func (t *AuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("authproxy: nil request or URL")
	}
	if !sameOrigin(t.targetURL, req.URL) {
		return nil, fmt.Errorf("%w: request to %s://%s not allowed (expected %s://%s)",
			ErrCrossOriginRedirect,
			req.URL.Scheme, req.URL.Host,
			t.targetURL.Scheme, t.targetURL.Host,
		)
	}

	authType := t.cfg.Conn.EffectiveAuthType()
	if authType == config.AuthNone {
		return t.roundTripDirect(req)
	}

	ctx := req.Context()
	handle, err := t.ensureProxy(ctx)
	if err != nil {
		return nil, err
	}

	if authType == config.AuthOAuth2 && t.needsProactiveRefresh(handle) {
		if swapped, swapErr := t.refreshAndSwap(ctx, handle.generation); swapErr == nil && swapped != nil {
			handle = swapped
		} else if swapErr != nil && t.isExpired(handle) {
			return nil, swapErr
		}
	}

	var replayBody []byte
	replayable := false
	if authType == config.AuthOAuth2 {
		replayBody, replayable, err = prepareReplayableBody(req, t.cfg.MaxReplayBodyBytes)
		if err != nil {
			return nil, err
		}
	}

	resp, err := t.doViaProxy(handle, req, replayBody, replayable)
	if err != nil {
		return nil, err
	}

	// Never retry 403 insufficient_scope; return structured error with remediation.
	if scopeErr := t.checkForbiddenScope(resp); scopeErr != nil {
		return nil, scopeErr
	}
	if resp.StatusCode == http.StatusForbidden {
		return resp, nil
	}

	// Reactive 1x retry on 401 for OAuth2 connections with replayable bodies.
	if resp.StatusCode == http.StatusUnauthorized && authType == config.AuthOAuth2 && replayable {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		swapped, swapErr := t.refreshAndSwap(ctx, handle.generation)
		if swapErr != nil {
			return nil, swapErr
		}
		retryResp, retryErr := t.doViaProxy(swapped, req, replayBody, true)
		if retryErr != nil {
			return nil, retryErr
		}
		if scopeErr := t.checkForbiddenScope(retryResp); scopeErr != nil {
			return nil, scopeErr
		}
		return retryResp, nil
	}

	return resp, nil
}

func (t *AuthTransport) checkForbiddenScope(resp *http.Response) error {
	if resp.StatusCode != http.StatusForbidden {
		return nil
	}
	if scopeErr := parseInsufficientScopeError(t.cfg.ConnName, resp); scopeErr != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return scopeErr
	}
	return nil
}

// SwapToNewProxy triggers an explicit refresh-and-swap (used by tests or forced refresh).
func (t *AuthTransport) SwapToNewProxy(ctx context.Context) error {
	var gen int64
	if h := t.current.Load(); h != nil {
		gen = h.generation
	}
	_, err := t.refreshAndSwap(ctx, gen)
	return err
}

// CurrentGeneration returns the generation of the currently active proxy handle, or 0 if not started.
func (t *AuthTransport) CurrentGeneration() int64 {
	if h := t.current.Load(); h != nil {
		return h.generation
	}
	return 0
}

// Close terminates the active _auth-proxy and waits for any draining proxies to exit.
func (t *AuthTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	old := t.current.Swap(nil)
	t.mu.Unlock()
	if old != nil {
		old.stop(t.cfg.DrainHTTPTimeout)
	}
	t.draining.Wait()
	if t.direct != nil {
		t.direct.CloseIdleConnections()
	}
	return nil
}

func (t *AuthTransport) installHandle(h *proxyHandle, onlyIfNewer bool) (installed *proxyHandle, err error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		h.stop(t.cfg.DrainHTTPTimeout)
		return nil, errors.New("authproxy: transport is closed")
	}
	cur := t.current.Load()
	if onlyIfNewer && cur != nil && !cur.isDead() && cur.generation >= h.generation {
		t.mu.Unlock()
		h.stop(t.cfg.DrainHTTPTimeout)
		return cur, nil
	}
	old := t.current.Swap(h)
	t.mu.Unlock()
	if old != nil && old != h {
		t.draining.Go(func() {
			old.stop(t.cfg.DrainHTTPTimeout)
		})
	}
	return h, nil
}

func (t *AuthTransport) invalidGrantErr() error {
	return &AuthRequiredError{
		ConnName: t.cfg.ConnName,
		Reason:   "invalid_grant cooldown active",
		Err:      ErrInvalidGrant,
	}
}

func (t *AuthTransport) roundTripDirect(req *http.Request) (*http.Response, error) {
	resp, err := t.direct.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	maxBytes := t.cfg.Conn.EffectiveMaxResponseBytes()
	if resp.ContentLength > maxBytes {
		_ = resp.Body.Close()
		return nil, ErrResponseTooLarge
	}
	resp.Body = newLimitedReadCloser(resp.Body, maxBytes)
	return resp, nil
}

func (t *AuthTransport) ensureProxy(ctx context.Context) (*proxyHandle, error) {
	if h := t.current.Load(); h != nil && !h.isDead() {
		return h, nil
	}

	v, err, _ := t.startSF.Do("start", func() (any, error) {
		if h := t.current.Load(); h != nil && !h.isDead() {
			return h, nil
		}

		// Isolate shared startup/refresh from the first caller's cancellation deadline.
		sfCtx := context.WithoutCancel(ctx)
		now := t.cfg.Now()
		authType := t.cfg.Conn.EffectiveAuthType()
		var expiresAt *time.Time
		var gen int64

		meta, _ := vault.LoadMetaOrEmpty(t.cfg.Paths.MetaPath(t.cfg.ConnName))
		if meta != nil {
			gen = meta.Generation
		}

		if t.cfg.Store != nil {
			secretKey := t.secretKeyForAuth()
			info, infoErr := t.cfg.Store.Info(sfCtx, secretKey)
			if authType == config.AuthOAuth2 {
				needsRefresh := infoErr != nil || info == nil || !info.IsActive(now) || info.ExpiresWithin(now, t.cfg.ProactiveRefreshWindow)
				if needsRefresh {
					if meta != nil && meta.InInvalidGrantCooldown(now) {
						return nil, t.invalidGrantErr()
					}
					if _, refErr := t.refreshLocked(sfCtx, gen); refErr != nil {
						if infoErr != nil || info == nil || !info.IsActive(now) {
							return nil, refErr
						}
						// Token is still active even though proactive refresh failed; proceed with current token.
					} else {
						if refreshedMeta, mErr := vault.LoadMetaOrEmpty(t.cfg.Paths.MetaPath(t.cfg.ConnName)); mErr == nil && refreshedMeta != nil {
							gen = refreshedMeta.Generation
						}
						info, infoErr = t.cfg.Store.Info(sfCtx, secretKey)
					}
				}
			}

			if infoErr != nil && !errors.Is(infoErr, vault.ErrSecretNotFound) {
				// opq itself failed, so a new login would not help.
				return nil, fmt.Errorf("connection %q: cannot check its credential: %w", t.cfg.ConnName, infoErr)
			}
			if infoErr != nil || info == nil || !info.IsActive(now) {
				reason := "missing or expired credential"
				if info != nil && info.IsRevoked() {
					reason = "credential revoked"
				} else if info != nil && info.IsExpired(now) {
					reason = "credential expired"
				}
				return nil, &AuthRequiredError{
					ConnName: t.cfg.ConnName,
					Reason:   reason,
					Err:      ErrAuthRequired,
				}
			}
			expiresAt = info.ExpiresAt
		}

		h, err := t.startProxyHandle(sfCtx, gen, expiresAt)
		if err != nil {
			return nil, err
		}
		return t.installHandle(h, true)
	})
	if err != nil {
		return nil, err
	}
	return v.(*proxyHandle), nil
}

func (t *AuthTransport) needsProactiveRefresh(h *proxyHandle) bool {
	if h == nil || h.expiresAt == nil {
		return false
	}
	return !t.cfg.Now().Add(t.cfg.ProactiveRefreshWindow).Before(*h.expiresAt)
}

func (t *AuthTransport) isExpired(h *proxyHandle) bool {
	if h == nil || h.expiresAt == nil {
		return false
	}
	return !t.cfg.Now().Before(*h.expiresAt)
}

func (t *AuthTransport) refreshAndSwap(ctx context.Context, seenGen int64) (*proxyHandle, error) {
	v, err, _ := t.swapSF.Do("swap", func() (any, error) {
		if cur := t.current.Load(); cur != nil && !cur.isDead() && cur.generation > seenGen {
			return cur, nil
		}

		sfCtx := context.WithoutCancel(ctx)
		newGen, err := t.refreshLocked(sfCtx, seenGen)
		if err != nil {
			return nil, err
		}

		var expiresAt *time.Time
		if t.cfg.Store != nil {
			if info, infoErr := t.cfg.Store.Info(sfCtx, t.secretKeyForAuth()); infoErr == nil && info != nil {
				expiresAt = info.ExpiresAt
			}
		}

		// Start N+1 proxy and verify readiness BEFORE swapping atomic.Pointer.
		// If N+1 fails, leave old handle untouched (clean rollback).
		newHandle, err := t.startProxyHandle(sfCtx, newGen, expiresAt)
		if err != nil {
			return nil, fmt.Errorf("authproxy: start replacement proxy gen %d: %w", newGen, err)
		}

		return t.installHandle(newHandle, false)
	})
	if err != nil {
		return nil, err
	}
	return v.(*proxyHandle), nil
}

func (t *AuthTransport) refreshLocked(ctx context.Context, seenGen int64) (int64, error) {
	now := t.cfg.Now()
	metaPath := t.cfg.Paths.MetaPath(t.cfg.ConnName)

	// Fast check for negative invalid_grant cooldown before acquiring lock.
	if meta, err := vault.LoadMetaOrEmpty(metaPath); err == nil && meta.InInvalidGrantCooldown(now) {
		return 0, t.invalidGrantErr()
	}

	lockCtx, lockCancel := context.WithTimeout(ctx, t.cfg.RefreshTimeout)
	defer lockCancel()

	fl, err := vault.AcquireLock(lockCtx, t.cfg.Paths.LockPath(t.cfg.ConnName))
	if err != nil {
		return 0, fmt.Errorf("authproxy: acquire refresh lock: %w", err)
	}
	defer func() { _ = fl.Unlock() }()

	// Re-check meta after acquiring flock.
	meta, err := vault.LoadMetaOrEmpty(metaPath)
	if err != nil {
		return 0, fmt.Errorf("authproxy: load meta: %w", err)
	}
	if meta.InInvalidGrantCooldown(t.cfg.Now()) {
		return 0, t.invalidGrantErr()
	}
	if meta.Generation > seenGen {
		// Another process already completed the refresh while we waited on flock.
		return meta.Generation, nil
	}

	refCtx, refCancel := context.WithTimeout(ctx, t.cfg.RefreshTimeout)
	defer refCancel()

	if t.cfg.RefreshFunc != nil {
		if err := t.cfg.RefreshFunc(refCtx); err != nil {
			return 0, err
		}
	} else {
		if err := t.runInternalRefresh(refCtx); err != nil {
			return 0, err
		}
	}

	updated, err := vault.LoadMetaOrEmpty(metaPath)
	if err != nil {
		return seenGen + 1, nil
	}
	if updated.Generation <= seenGen {
		return seenGen + 1, nil
	}
	return updated.Generation, nil
}

func (t *AuthTransport) runInternalRefresh(ctx context.Context) error {
	if t.cfg.Store == nil {
		return errors.New("authproxy: vault store is required to refresh credentials")
	}
	refreshKey := vault.RefreshTokenKey(t.cfg.ConnName)
	refInfo, refInfoErr := t.cfg.Store.Info(ctx, refreshKey)
	if refInfoErr != nil {
		if errors.Is(refInfoErr, vault.ErrSecretNotFound) {
			return &AuthRequiredError{
				ConnName: t.cfg.ConnName,
				Reason:   "no refresh token stored; login required",
				Err:      ErrAuthRequired,
			}
		}
		return fmt.Errorf("authproxy: inspect refresh token %q: %w", refreshKey, refInfoErr)
	}
	if !refInfo.IsActive(t.cfg.Now()) {
		return &AuthRequiredError{
			ConnName: t.cfg.ConnName,
			Reason:   fmt.Sprintf("refresh token is %s; login required", refInfo.NormalizedStatus()),
			Err:      ErrAuthRequired,
		}
	}

	selfBin, err := t.resolveSelfBinary()
	if err != nil {
		return err
	}

	envMap := map[string]string{
		"OACTL_REFRESH_TOKEN": refreshKey,
	}
	if info, infoErr := t.cfg.Store.Info(ctx, vault.ClientSecretKey(t.cfg.ConnName)); infoErr == nil && info != nil && info.IsActive(t.cfg.Now()) {
		envMap["OACTL_CLIENT_SECRET"] = vault.ClientSecretKey(t.cfg.ConnName)
	}

	cmd := t.cfg.Store.ExecCmd(ctx, envMap, selfBin, "_internal-refresh", t.cfg.ConnName)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(strings.ToLower(msg), "invalid_grant") {
			return &AuthRequiredError{
				ConnName: t.cfg.ConnName,
				Reason:   "invalid_grant",
				Err:      ErrInvalidGrant,
			}
		}
		return fmt.Errorf("authproxy: _internal-refresh failed: %w (%s)", err, msg)
	}
	return nil
}

func (t *AuthTransport) startProxyHandle(ctx context.Context, generation int64, expiresAt *time.Time) (*proxyHandle, error) {
	runDir := t.cfg.Paths.RunDir()
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("authproxy: create run dir %q: %w", runDir, err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return nil, fmt.Errorf("authproxy: chmod run dir %q: %w", runDir, err)
	}

	nonceHex, err := generateNonceHex()
	if err != nil {
		return nil, err
	}

	seq := t.spawnSeq.Add(1)
	sockPath := filepath.Join(runDir, fmt.Sprintf("%d-%d-%d.sock", os.Getpid(), generation, seq))
	if len(sockPath) > maxUnixSocketPathLen {
		return nil, fmt.Errorf("authproxy: unix socket path %q (%d bytes) exceeds OS limit of %d bytes; shorten XDG_STATE_HOME", sockPath, len(sockPath), maxUnixSocketPathLen)
	}

	var proc ProxyProcess
	if t.cfg.SpawnProxyFunc != nil {
		proc, err = t.cfg.SpawnProxyFunc(ctx, sockPath, nonceHex, generation)
	} else {
		proc, err = t.spawnSubprocessProxy(sockPath, nonceHex)
	}
	if err != nil {
		_ = os.Remove(sockPath)
		return nil, err
	}

	done := make(chan struct{})
	handle := &proxyHandle{
		sockPath:   sockPath,
		nonceHex:   nonceHex,
		generation: generation,
		expiresAt:  expiresAt,
		proc:       proc,
		done:       done,
	}
	go func() {
		waitErr := proc.Wait()
		handle.exitErr.Store(&waitErr)
		close(done)
	}()

	udsTransport := newUDSTransport(sockPath)
	udsClient := &http.Client{
		Transport:     udsTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	handle.client = udsClient
	handle.transport = udsTransport

	if err := t.waitReady(ctx, handle); err != nil {
		handle.stop(2 * time.Second)
		return nil, err
	}
	return handle, nil
}

func (t *AuthTransport) spawnSubprocessProxy(sockPath, nonceHex string) (ProxyProcess, error) {
	selfBin, err := t.resolveSelfBinary()
	if err != nil {
		return nil, err
	}

	envVar := EnvAccessToken
	if t.cfg.Conn.EffectiveAuthType() != config.AuthOAuth2 {
		envVar = EnvStaticSecret
	}
	envMap := map[string]string{
		envVar: t.secretKeyForAuth(),
	}

	// Subprocess lifetime is managed explicitly via SIGTERM/SIGKILL in proxyHandle.stop,
	// not tied to the first HTTP request's context.
	cmd := t.cfg.Store.ExecCmd(context.Background(), envMap, selfBin, "_auth-proxy", "--sock", sockPath, "--conn", t.cfg.ConnName)
	cmd.Stderr = t.cfg.Stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("authproxy: stdin pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("authproxy: start _auth-proxy: %w", err)
	}
	if _, err := io.WriteString(stdin, nonceHex+"\n"); err != nil {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("authproxy: write nonce to stdin: %w", err)
	}
	_ = stdin.Close()

	return &osProxyProcess{cmd: cmd}, nil
}

// maxUnixSocketPathLen reserves space under POSIX sun_path limits (104 bytes on macOS, 108 on Linux).
const maxUnixSocketPathLen = 103

func (t *AuthTransport) waitReady(ctx context.Context, h *proxyHandle) error {
	deadline := time.NewTimer(t.cfg.ReadyTimeout)
	defer deadline.Stop()

	backoff := 2 * time.Millisecond
	const maxBackoff = 100 * time.Millisecond

	checkAbort := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-h.done:
			return fmt.Errorf("authproxy: _auth-proxy exited before ready: %v", h.waitErr())
		case <-deadline.C:
			return fmt.Errorf("authproxy: timed out waiting for %s on %s", ReadyPath, h.sockPath)
		default:
			return nil
		}
	}

	for {
		if err := checkAbort(); err != nil {
			return err
		}

		probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://oactl.unix"+ReadyPath, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set(HeaderNonce, h.nonceHex)

		resp, err := h.client.Do(req)
		cancel()
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}

		sleep := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			sleep.Stop()
			return ctx.Err()
		case <-h.done:
			sleep.Stop()
			return fmt.Errorf("authproxy: _auth-proxy exited before ready: %v", h.waitErr())
		case <-deadline.C:
			sleep.Stop()
			return fmt.Errorf("authproxy: timed out waiting for %s on %s", ReadyPath, h.sockPath)
		case <-sleep.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (t *AuthTransport) doViaProxy(h *proxyHandle, req *http.Request, replayBody []byte, replayable bool) (*http.Response, error) {
	outReq := req.Clone(req.Context())
	outReq.URL.Scheme = "http"
	outReq.URL.Host = "oactl.unix"
	outReq.Host = "oactl.unix"
	outReq.RequestURI = ""

	outReq.Header.Set(HeaderNonce, h.nonceHex)
	outReq.Header.Set(HeaderTargetScheme, req.URL.Scheme)
	outReq.Header.Set(HeaderTargetHost, req.URL.Host)

	if replayable && replayBody != nil {
		outReq.Body = io.NopCloser(bytes.NewReader(replayBody))
		outReq.ContentLength = int64(len(replayBody))
		outReq.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(replayBody)), nil
		}
	}

	return h.client.Do(outReq)
}

func (t *AuthTransport) secretKeyForAuth() string {
	if t.cfg.Conn.EffectiveAuthType() == config.AuthOAuth2 {
		return vault.AccessTokenKey(t.cfg.ConnName)
	}
	return vault.StaticSecretKey(t.cfg.ConnName)
}

func (t *AuthTransport) resolveSelfBinary() (string, error) {
	if strings.TrimSpace(t.cfg.SelfBinary) != "" {
		return t.cfg.SelfBinary, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("authproxy: resolve executable: %w", err)
	}
	return exe, nil
}

func newUDSTransport(sockPath string) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
}

func generateNonceHex() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("authproxy: generate nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// prepareReplayableBody buffers req.Body up to maxBytes so a 401 can be retried once.
// If the body exceeds maxBytes, it is streamed without buffering and replayable is false.
func prepareReplayableBody(req *http.Request, maxBytes int64) ([]byte, bool, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, true, nil
	}
	if req.ContentLength > maxBytes {
		return nil, false, nil
	}
	if req.GetBody != nil && req.ContentLength >= 0 {
		// Caller already provides an idempotent replay reader; skip double-buffering.
		rc, err := req.GetBody()
		if err == nil {
			buf, rErr := io.ReadAll(io.LimitReader(rc, maxBytes+1))
			_ = rc.Close()
			if rErr == nil && int64(len(buf)) <= maxBytes {
				return buf, true, nil
			}
		}
	}
	limited := io.LimitReader(req.Body, maxBytes+1)
	var buf []byte
	var err error
	if req.ContentLength > 0 && req.ContentLength <= maxBytes {
		var bb bytes.Buffer
		bb.Grow(int(req.ContentLength))
		_, err = bb.ReadFrom(limited)
		buf = bb.Bytes()
	} else {
		buf, err = io.ReadAll(limited)
	}
	if err != nil {
		return nil, false, err
	}
	if int64(len(buf)) > maxBytes {
		// Exceeded replay cap: stitch buffered prefix back onto remaining stream.
		orig := req.Body
		req.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(buf), orig),
			Closer: orig,
		}
		return nil, false, nil
	}
	_ = req.Body.Close()
	return buf, true, nil
}

func parseInsufficientScopeError(connName string, resp *http.Response) *InsufficientScopeError {
	hdrs := resp.Header[http.CanonicalHeaderKey("WWW-Authenticate")]
	if len(hdrs) == 0 {
		return nil
	}
	challenges, err := oauthex.ParseWWWAuthenticate(hdrs)
	if err != nil {
		return nil
	}
	for _, c := range challenges {
		if !strings.EqualFold(c.Scheme, "bearer") {
			continue
		}
		if strings.EqualFold(c.Params["error"], "insufficient_scope") {
			var scopes []string
			if s := strings.TrimSpace(c.Params["scope"]); s != "" {
				scopes = strings.Fields(s)
			}
			return &InsufficientScopeError{
				ConnName:       connName,
				RequiredScopes: scopes,
				Description:    c.Params["error_description"],
			}
		}
	}
	return nil
}
