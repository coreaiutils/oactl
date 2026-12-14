package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestFakeOPQHelper acts as a faithful fake `opq` v1.5.1 CLI when invoked via the
// wrapper script created by newFakeOPQ.
func TestFakeOPQHelper(t *testing.T) {
	if os.Getenv("OACTL_FAKE_OPQ") != "1" {
		return
	}
	os.Exit(runFakeOPQ(os.Args[1:]))
}

type fakeRecord struct {
	Name      string     `json:"name"`
	Value     string     `json:"value,omitempty"`
	Status    string     `json:"status"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func runFakeOPQ(rawArgs []string) int {
	// Strip Go test flags before "--".
	args := rawArgs
	for i, a := range rawArgs {
		if a == "--" {
			args = rawArgs[i+1:]
			break
		}
	}

	stateDir := os.Getenv("OACTL_FAKE_OPQ_DIR")
	argvLog := filepath.Join(stateDir, "argv.log")
	_ = appendLine(argvLog, strings.Join(args, "\x1f"))

	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "opq: missing command")
		return 2
	}

	dbPath := filepath.Join(stateDir, "store.json")
	loadDB := func() map[string]*fakeRecord {
		db := map[string]*fakeRecord{}
		if b, err := os.ReadFile(dbPath); err == nil {
			_ = json.Unmarshal(b, &db)
		}
		return db
	}
	saveDB := func(db map[string]*fakeRecord) {
		b, _ := json.MarshalIndent(db, "", "  ")
		_ = os.WriteFile(dbPath, b, 0o600)
	}

	now := time.Now().UTC()
	effectiveStatus := func(r *fakeRecord, upper bool) string {
		st := r.Status
		if st == "active" && r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			st = "expired"
		}
		if upper && (st == "expired" || st == "revoked") {
			return strings.ToUpper(st)
		}
		return st
	}

	switch args[0] {
	case "set":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "opq: set requires key")
			return 2
		}
		key := args[1]
		var ttl time.Duration
		trim := false
		for i := 2; i < len(args); i++ {
			switch args[i] {
			case "--trim":
				trim = true
			case "--ttl":
				if i+1 < len(args) {
					i++
					d, err := time.ParseDuration(args[i])
					if err != nil {
						fmt.Fprintf(os.Stderr, "opq: invalid ttl %q: %v\n", args[i], err)
						return 2
					}
					ttl = d
				}
			}
		}
		rawVal, _ := io.ReadAll(os.Stdin)
		val := string(rawVal)
		if trim {
			val = strings.TrimRight(val, "\r\n")
		}
		db := loadDB()
		rec := &fakeRecord{
			Name:      key,
			Value:     val,
			Status:    "active",
			CreatedAt: &now,
		}
		if ttl > 0 {
			exp := now.Add(ttl)
			rec.ExpiresAt = &exp
		}
		db[key] = rec
		saveDB(db)
		return 0

	case "info":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "opq: info requires key")
			return 2
		}
		key := args[1]
		db := loadDB()
		rec, ok := db[key]
		if !ok {
			fmt.Fprintf(os.Stderr, "opq: secret %q not found; run 'opq list' to see stored secrets\n", key)
			return 1
		}
		out := SecretInfo{
			Name:      rec.Name,
			Backend:   "fake",
			Status:    effectiveStatus(rec, true),
			HasValue:  rec.Value != "",
			CreatedAt: rec.CreatedAt,
			ExpiresAt: rec.ExpiresAt,
			RevokedAt: rec.RevokedAt,
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return 0

	case "list":
		db := loadDB()
		keys := make([]string, 0, len(db))
		for k := range db {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]SecretInfo, 0, len(keys))
		for _, k := range keys {
			rec := db[k]
			out = append(out, SecretInfo{
				Name:      rec.Name,
				Status:    effectiveStatus(rec, false),
				CreatedAt: rec.CreatedAt,
				ExpiresAt: rec.ExpiresAt,
				RevokedAt: rec.RevokedAt,
			})
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return 0

	case "revoke":
		if len(args) < 2 {
			return 2
		}
		key := args[1]
		db := loadDB()
		rec, ok := db[key]
		if !ok {
			fmt.Fprintf(os.Stderr, "opq: secret %q not found\n", key)
			return 1
		}
		rec.Value = ""
		rec.Status = "revoked"
		rec.RevokedAt = &now
		saveDB(db)
		return 0

	case "delete":
		db := loadDB()
		for _, key := range args[1:] {
			delete(db, key)
		}
		saveDB(db)
		return 0

	case "exec":
		db := loadDB()
		envInject := map[string]string{}
		var secrets []string
		sep := -1
		for i := 1; i < len(args); i++ {
			if args[i] == "--" {
				sep = i
				break
			}
			if (args[i] == "--env" || args[i] == "-e") && i+1 < len(args) {
				i++
				varName, keyName, ok := strings.Cut(args[i], "=")
				if !ok {
					keyName = varName
				}
				rec, exists := db[keyName]
				if !exists {
					fmt.Fprintf(os.Stderr, "opq: secret %q not found\n", keyName)
					return 1
				}
				st := effectiveStatus(rec, false)
				if st != "active" {
					fmt.Fprintf(os.Stderr, "opq: secret %q is %s\n", keyName, st)
					return 1
				}
				envInject[varName] = rec.Value
				if rec.Value != "" {
					secrets = append(secrets, rec.Value)
				}
			}
		}
		if sep < 0 || sep+1 >= len(args) {
			fmt.Fprintln(os.Stderr, "opq: exec requires command after --")
			return 2
		}
		child := exec.Command(args[sep+1], args[sep+2:]...)
		child.Stdin = os.Stdin
		child.Env = os.Environ()
		for k, v := range envInject {
			child.Env = append(child.Env, k+"="+v)
		}
		var outBuf, errBuf bytes.Buffer
		child.Stdout = &outBuf
		child.Stderr = &errBuf
		err := child.Run()

		redact := func(s string) string {
			for _, sec := range secrets {
				s = strings.ReplaceAll(s, sec, "[REDACTED]")
			}
			return s
		}
		_, _ = io.WriteString(os.Stdout, redact(outBuf.String()))
		_, _ = io.WriteString(os.Stderr, redact(errBuf.String()))
		if err != nil {
			if ee, ok := errors.AsType[*exec.ExitError](err); ok {
				return ee.ExitCode()
			}
			return 1
		}
		return 0
	}

	fmt.Fprintf(os.Stderr, "opq: unknown command %q\n", args[0])
	return 2
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, line)
	return err
}

func newFakeOPQ(t *testing.T) (*OPQStore, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "opq")
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	script := fmt.Sprintf("#!/bin/sh\nexport OACTL_FAKE_OPQ=1\nexport OACTL_FAKE_OPQ_DIR=%q\nexec %q -test.run=^TestFakeOPQHelper$ -- \"$@\"\n", dir, testBin)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake opq wrapper: %v", err)
	}
	return NewOPQStore(bin), dir
}

func TestOPQStoreLifecycleAndZeroLeakage(t *testing.T) {
	t.Parallel()

	store, dir := newFakeOPQ(t)
	ctx := context.Background()

	const secretVal = "super_secret_access_token_xyz_987654"
	key := AccessTokenKey("stripe")

	// Set with trailing newline and TTL.
	if err := store.Set(ctx, key, []byte(secretVal+"\n"), 10*time.Minute); err != nil {
		t.Fatalf("Set() error: %v", err)
	}

	// Verify secret never appeared in argv log.
	argvBytes, err := os.ReadFile(filepath.Join(dir, "argv.log"))
	if err != nil {
		t.Fatalf("read argv.log: %v", err)
	}
	if strings.Contains(string(argvBytes), secretVal) {
		t.Fatalf("secret leaked into opq argv: %s", string(argvBytes))
	}

	// Info is SSOT for active status and TTL.
	info, err := store.Info(ctx, key)
	if err != nil {
		t.Fatalf("Info() error: %v", err)
	}
	now := time.Now().UTC()
	if !info.IsActive(now) || info.IsExpired(now) || info.IsRevoked() {
		t.Fatalf("unexpected Info state: %+v", info)
	}
	if info.ExpiresAt == nil || !info.ExpiresWithin(now, 15*time.Minute) {
		t.Fatalf("expected ExpiresAt within 15m, got %+v", info.ExpiresAt)
	}

	// List with prefix filter.
	if err := store.Set(ctx, RefreshTokenKey("stripe"), []byte("refresh_abc"), 0); err != nil {
		t.Fatalf("Set refresh_token error: %v", err)
	}
	if err := store.Set(ctx, AccessTokenKey("github"), []byte("gh_tok"), 0); err != nil {
		t.Fatalf("Set github token error: %v", err)
	}
	listed, err := store.List(ctx, "oactl.stripe.")
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("List(oactl.stripe.) = %d items, want 2", len(listed))
	}

	// ExecCmd injects env var and redacts secret from stdout/stderr.
	cmd := store.ExecCmd(ctx, map[string]string{"OACTL_ACCESS_TOKEN": key}, "sh", "-c", "printf 'out=%s' \"$OACTL_ACCESS_TOKEN\"; printf 'err=%s' \"$OACTL_ACCESS_TOKEN\" >&2")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("ExecCmd.Run() error: %v (stderr=%s)", err, errBuf.String())
	}
	if strings.Contains(outBuf.String(), secretVal) || strings.Contains(errBuf.String(), secretVal) {
		t.Fatalf("secret leaked through opq exec output: stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "[REDACTED]") || !strings.Contains(errBuf.String(), "[REDACTED]") {
		t.Fatalf("expected redacted output, got stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}

	// Revoke leaves revoked tombstone and Info reports REVOKED.
	if err := store.Revoke(ctx, key); err != nil {
		t.Fatalf("Revoke() error: %v", err)
	}
	revInfo, err := store.Info(ctx, key)
	if err != nil {
		t.Fatalf("Info() after revoke error: %v", err)
	}
	if !revInfo.IsRevoked() || revInfo.IsActive(time.Now().UTC()) {
		t.Fatalf("expected revoked status, got %+v", revInfo)
	}

	// Delete removes secret completely -> ErrSecretNotFound.
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete() error: %v", err)
	}
	_, err = store.Info(ctx, key)
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("Info() after delete = %v, want ErrSecretNotFound", err)
	}
}

func TestOPQStoreExpiredSecretSSOT(t *testing.T) {
	t.Parallel()

	store, _ := newFakeOPQ(t)
	ctx := context.Background()
	key := AccessTokenKey("shortlived")

	if err := store.Set(ctx, key, []byte("tok"), 1*time.Second); err != nil {
		t.Fatalf("Set() error: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)

	info, err := store.Info(ctx, key)
	if err != nil {
		t.Fatalf("Info() error: %v", err)
	}
	if !info.IsExpired(time.Now().UTC()) || info.IsActive(time.Now().UTC()) {
		t.Fatalf("expected expired status, got %+v", info)
	}
}

func TestMetaSaveLoadAndPermissions(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "meta", "stripe.json")
	empty, err := LoadMetaOrEmpty(path)
	if err != nil {
		t.Fatalf("LoadMetaOrEmpty() error: %v", err)
	}
	if empty.Generation != 0 {
		t.Fatalf("expected generation 0, got %d", empty.Generation)
	}

	until := time.Now().UTC().Add(30 * time.Second).Truncate(time.Second)
	meta := &ConnMeta{
		Issuer:                  "https://auth.stripe.com",
		TokenEndpoint:           "https://auth.stripe.com/oauth/token",
		RevocationEndpoint:      "https://auth.stripe.com/oauth/revoke",
		ClientID:                "cli_abc",
		TokenEndpointAuthMethod: "client_secret_basic",
		Resource:                "https://api.stripe.com",
		GrantedScopes:           []string{"read", "write"},
		Generation:              3,
		UpdatedAt:               time.Now().UTC().Truncate(time.Second),
		InvalidGrantUntil:       &until,
	}
	if err := SaveMeta(path, meta); err != nil {
		t.Fatalf("SaveMeta() error: %v", err)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("meta file perm = %04o, want 0600", perm)
	}

	loaded, err := LoadMeta(path)
	if err != nil {
		t.Fatalf("LoadMeta() error: %v", err)
	}
	if loaded.Generation != 3 || loaded.ClientID != "cli_abc" || !loaded.InInvalidGrantCooldown(time.Now().UTC()) {
		t.Fatalf("loaded meta mismatch: %+v", loaded)
	}
	if err := DeleteMeta(path); err != nil {
		t.Fatalf("DeleteMeta() error: %v", err)
	}
	if _, err := LoadMeta(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadMeta after delete = %v, want os.ErrNotExist", err)
	}
}

func TestAcquireLockConcurrentContentionAndCancellation(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(t.TempDir(), "locks", "stripe.lock")
	const workers = 10

	var active atomic.Int32
	var maxConcurrent atomic.Int32
	var completed atomic.Int32

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			lk, err := AcquireLock(ctx, lockPath)
			if err != nil {
				t.Errorf("AcquireLock() error: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			completed.Add(1)
			if err := lk.Unlock(); err != nil {
				t.Errorf("Unlock() error: %v", err)
			}
		}()
	}
	wg.Wait()

	if completed.Load() != workers {
		t.Fatalf("completed = %d, want %d", completed.Load(), workers)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("maxConcurrent = %d, want 1 (flock mutual exclusion violated)", maxConcurrent.Load())
	}

	// Verify context cancellation while lock is held.
	holder, err := AcquireLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("holder AcquireLock() error: %v", err)
	}
	defer holder.Unlock()

	cancelCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err = AcquireLock(cancelCtx, lockPath)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded while lock held, got %v", err)
	}
}

func TestCleanStaleSockets(t *testing.T) {
	t.Parallel()

	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// Live PID (our own process) must NOT be removed.
	liveSock := filepath.Join(runDir, strconv.Itoa(os.Getpid())+"-1.sock")
	// Very high PID that is guaranteed not to exist on Linux (or a dead subprocess PID).
	deadCmd := exec.Command("true")
	if err := deadCmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	deadPID := deadCmd.Process.Pid
	staleSock := filepath.Join(runDir, strconv.Itoa(deadPID)+"-2.sock")
	unrelated := filepath.Join(runDir, "readme.txt")

	for _, p := range []string{liveSock, staleSock, unrelated} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatalf("WriteFile(%q): %v", p, err)
		}
	}

	removed, err := CleanStaleSockets(runDir)
	if err != nil {
		t.Fatalf("CleanStaleSockets() error: %v", err)
	}
	if len(removed) != 1 || removed[0] != staleSock {
		t.Fatalf("removed = %v, want [%s]", removed, staleSock)
	}
	if _, err := os.Stat(staleSock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale socket still exists: %v", err)
	}
	if _, err := os.Stat(liveSock); err != nil {
		t.Errorf("live socket was unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Errorf("unrelated file was unexpectedly removed: %v", err)
	}
}
