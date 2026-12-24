package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ErrSecretNotFound is returned when opq reports that a secret does not exist.
var ErrSecretNotFound = errors.New("secret not found")

// AccessTokenKey returns the opq key name for a connection's OAuth access token.
func AccessTokenKey(conn string) string { return "oactl." + conn + ".access_token" }

// RefreshTokenKey returns the opq key name for a connection's OAuth refresh token.
func RefreshTokenKey(conn string) string { return "oactl." + conn + ".refresh_token" }

// ClientSecretKey returns the opq key name for a connection's OAuth client secret.
func ClientSecretKey(conn string) string { return "oactl." + conn + ".client_secret" }

// StaticSecretKey returns the opq key name for a connection's static credential (Bearer/API key/Basic).
func StaticSecretKey(conn string) string { return "oactl." + conn + ".static_secret" }

// AllKeys returns all four opq secret key names belonging to conn.
func AllKeys(conn string) []string {
	return []string{
		AccessTokenKey(conn),
		RefreshTokenKey(conn),
		ClientSecretKey(conn),
		StaticSecretKey(conn),
	}
}

// SecretInfo represents non-secret metadata returned by `opq info --json` and `opq list --json`.
type SecretInfo struct {
	Name      string     `json:"name"`
	Backend   string     `json:"backend,omitempty"`
	Status    string     `json:"status"`
	HasValue  bool       `json:"has_value,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// NormalizedStatus returns Status lowercased and trimmed (opq info uses uppercase EXPIRED/REVOKED,
// while opq list uses lowercase).
func (s *SecretInfo) NormalizedStatus() string {
	if s == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s.Status))
}

// IsActive reports whether the secret is currently active and not expired at now.
func (s *SecretInfo) IsActive(now time.Time) bool {
	if s == nil {
		return false
	}
	if s.NormalizedStatus() != "active" {
		return false
	}
	if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
		return false
	}
	return true
}

// IsExpired reports whether the secret is expired at now.
func (s *SecretInfo) IsExpired(now time.Time) bool {
	if s == nil {
		return false
	}
	if s.NormalizedStatus() == "expired" {
		return true
	}
	return s.ExpiresAt != nil && !now.Before(*s.ExpiresAt)
}

// IsRevoked reports whether the secret has been revoked.
func (s *SecretInfo) IsRevoked() bool {
	if s == nil {
		return false
	}
	return s.NormalizedStatus() == "revoked"
}

// ExpiresWithin reports whether the secret has an expiry and expires within d of now.
func (s *SecretInfo) ExpiresWithin(now time.Time, d time.Duration) bool {
	if s == nil || s.ExpiresAt == nil {
		return false
	}
	return !now.Add(d).Before(*s.ExpiresAt)
}

// Store abstracts secret custody operations delegated to the opq v1.5.1 CLI.
type Store interface {
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Info(ctx context.Context, key string) (*SecretInfo, error)
	List(ctx context.Context, prefix string) ([]SecretInfo, error)
	Revoke(ctx context.Context, key string) error
	Delete(ctx context.Context, keys ...string) error
	ExecCmd(ctx context.Context, envMap map[string]string, command string, args ...string) *exec.Cmd
	Binary() string
}

// OPQStore implements Store by shelling out to the opq CLI.
type OPQStore struct {
	binary string
}

// NewOPQStore constructs an OPQStore using the given opq binary path (defaults to "opq").
func NewOPQStore(binary string) *OPQStore {
	if strings.TrimSpace(binary) == "" {
		binary = "opq"
	}
	return &OPQStore{binary: binary}
}

// Binary returns the configured opq binary path.
func (s *OPQStore) Binary() string {
	return s.binary
}

// Set stores value under key via `opq set <key> --trim [--ttl <dur>]`.
// The secret value is written exclusively to stdin and never placed in argv or error messages.
func (s *OPQStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("opq set: key is empty")
	}
	args := []string{"set", key, "--trim"}
	if ttl > 0 {
		args = append(args, "--ttl", formatOpqTTL(ttl))
	}

	cmd := exec.CommandContext(ctx, s.binary, args...)
	cmd.Stdin = bytes.NewReader(value)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opq set %q: %w (%s)", key, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Info queries `opq info <key> --json`.
func (s *OPQStore) Info(ctx context.Context, key string) (*SecretInfo, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("opq info: key is empty")
	}
	cmd := exec.CommandContext(ctx, s.binary, "info", key, "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if isNotFoundMessage(msg) {
			return nil, fmt.Errorf("opq info %q: %w", key, ErrSecretNotFound)
		}
		return nil, fmt.Errorf("opq info %q: %w (%s)", key, err, msg)
	}

	var info SecretInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		return nil, fmt.Errorf("opq info %q: decode json: %w", key, err)
	}
	return &info, nil
}

// List queries `opq list --json` and filters entries by prefix if non-empty.
func (s *OPQStore) List(ctx context.Context, prefix string) ([]SecretInfo, error) {
	cmd := exec.CommandContext(ctx, s.binary, "list", "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("opq list: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	var all []SecretInfo
	if len(bytes.TrimSpace(stdout.Bytes())) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(stdout.Bytes(), &all); err != nil {
		return nil, fmt.Errorf("opq list: decode json: %w", err)
	}
	if prefix == "" {
		return all, nil
	}

	filtered := make([]SecretInfo, 0, len(all))
	for _, item := range all {
		if strings.HasPrefix(item.Name, prefix) {
			filtered = append(filtered, item)
		}
	}
	return filtered, nil
}

// Revoke wipes the secret value and leaves a revoked tombstone via `opq revoke <key>`.
func (s *OPQStore) Revoke(ctx context.Context, key string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("opq revoke: key is empty")
	}
	cmd := exec.CommandContext(ctx, s.binary, "revoke", key)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if isNotFoundMessage(msg) {
			return fmt.Errorf("opq revoke %q: %w", key, ErrSecretNotFound)
		}
		return fmt.Errorf("opq revoke %q: %w (%s)", key, err, msg)
	}
	return nil
}

// Delete removes one or more secrets and their metadata via `opq delete <keys...>`.
func (s *OPQStore) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	args := append([]string{"delete"}, keys...)
	cmd := exec.CommandContext(ctx, s.binary, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if isNotFoundMessage(msg) {
			return fmt.Errorf("opq delete: %w", ErrSecretNotFound)
		}
		return fmt.Errorf("opq delete: %w (%s)", err, msg)
	}
	return nil
}

// ExecCmd builds an *exec.Cmd invoking `opq exec --env VAR=secret_key ... -- <command> <args...>`.
// Keys in envMap are sorted deterministically.
func (s *OPQStore) ExecCmd(ctx context.Context, envMap map[string]string, command string, args ...string) *exec.Cmd {
	envNames := make([]string, 0, len(envMap))
	for k := range envMap {
		envNames = append(envNames, k)
	}
	sort.Strings(envNames)

	cmdArgs := make([]string, 0, 2+len(envNames)*2+1+len(args))
	cmdArgs = append(cmdArgs, "exec")
	for _, envVar := range envNames {
		cmdArgs = append(cmdArgs, "--env", envVar+"="+envMap[envVar])
	}
	cmdArgs = append(cmdArgs, "--", command)
	cmdArgs = append(cmdArgs, args...)

	return exec.CommandContext(ctx, s.binary, cmdArgs...)
}

func formatOpqTTL(d time.Duration) string {
	secs := max(int64(math.Ceil(d.Seconds())), 1)
	return fmt.Sprintf("%ds", secs)
}

// notFoundMessage must not match other failures, such as "opq: command not found".
var notFoundMessage = regexp.MustCompile(`(?i)\bsecret ("[^"]*" )?not found`)

func isNotFoundMessage(msg string) bool {
	return notFoundMessage.MatchString(msg)
}
