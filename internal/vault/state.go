package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ConnMeta holds non-secret per-connection OAuth metadata stored in meta/<conn>.json (0600).
// Secret values (access_token, refresh_token, client_secret) are never stored here.
type ConnMeta struct {
	Issuer                  string     `json:"issuer,omitempty"`
	TokenEndpoint           string     `json:"token_endpoint,omitempty"`
	RevocationEndpoint      string     `json:"revocation_endpoint,omitempty"`
	ClientID                string     `json:"client_id,omitempty"`
	TokenEndpointAuthMethod string     `json:"token_endpoint_auth_method,omitempty"`
	Resource                string     `json:"resource,omitempty"`
	GrantedScopes           []string   `json:"granted_scopes,omitempty"`
	Generation              int64      `json:"generation"`
	UpdatedAt               time.Time  `json:"updated_at"`
	InvalidGrantUntil       *time.Time `json:"invalid_grant_until,omitempty"`
}

// InInvalidGrantCooldown reports whether a negative cooldown after invalid_grant is active at now.
func (m *ConnMeta) InInvalidGrantCooldown(now time.Time) bool {
	if m == nil || m.InvalidGrantUntil == nil {
		return false
	}
	return now.Before(*m.InvalidGrantUntil)
}

// LoadMeta reads and decodes a ConnMeta JSON file.
func LoadMeta(path string) (*ConnMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read meta %q: %w", path, err)
	}
	var m ConnMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("decode meta %q: %w", path, err)
	}
	return &m, nil
}

// LoadMetaOrEmpty reads path if it exists, or returns an empty ConnMeta when absent.
func LoadMetaOrEmpty(path string) (*ConnMeta, error) {
	m, err := LoadMeta(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ConnMeta{}, nil
		}
		return nil, err
	}
	return m, nil
}

// SaveMeta atomically writes meta as 0600 JSON (tmp + fsync + rename).
func SaveMeta(path string, meta *ConnMeta) error {
	if meta == nil {
		return errors.New("meta is nil")
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("encode meta: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create meta dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".oactl-meta-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp meta: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp meta: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp meta: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp meta: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp meta: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp meta to %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// DeleteMeta removes the metadata file at path, ignoring os.ErrNotExist.
func DeleteMeta(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete meta %q: %w", path, err)
	}
	return nil
}

// FileLock represents an acquired exclusive cross-process advisory flock.
type FileLock struct {
	f *os.File
}

// AcquireLock acquires an exclusive flock(LOCK_EX|LOCK_NB) on lockPath using
// exponential backoff from 10ms to 200ms while respecting ctx.Done().
func AcquireLock(ctx context.Context, lockPath string) (*FileLock, error) {
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create locks dir %q: %w", dir, err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
	}

	const (
		initialBackoff = 10 * time.Millisecond
		maxBackoff     = 200 * time.Millisecond
	)
	backoff := initialBackoff

	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &FileLock{f: f}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("flock %q: %w", lockPath, err)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, fmt.Errorf("acquire lock %q: %w", lockPath, ctx.Err())
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// Unlock releases the advisory flock and closes the underlying file descriptor.
func (l *FileLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	unlockErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
	closeErr := f.Close()
	return errors.Join(unlockErr, closeErr)
}

// CleanStaleSockets removes orphaned UDS socket files named <pid>-*.sock in runDir
// whose owning PID is no longer alive (kill(pid, 0) == ESRCH).
func CleanStaleSockets(runDir string) ([]string, error) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read run dir %q: %w", runDir, err)
	}

	var removed []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sock") {
			continue
		}
		pidStr, _, ok := strings.Cut(name, "-")
		if !ok || pidStr == "" {
			continue
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			continue
		}
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			full := filepath.Join(runDir, name)
			if rmErr := os.Remove(full); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
				removed = append(removed, full)
			}
		}
	}
	return removed, nil
}
