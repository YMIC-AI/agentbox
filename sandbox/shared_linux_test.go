//go:build linux

package sandbox

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

func TestWatchShared(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, nil, 0o600)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "a"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "sub", "run"), nil, 0o700)
	os.Chmod(filepath.Join(dir, "sub", "run"), 0o4700)
	os.Symlink(outside, filepath.Join(dir, "link"))
	os.Chmod(dir, 0o700)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchShared(ctx, dir, slog.Default())
	want := map[string]os.FileMode{dir: 0o777, filepath.Join(dir, "a"): 0o666, filepath.Join(dir, "sub"): 0o777,
		filepath.Join(dir, "sub", "run"): 0o777, filepath.Join(dir, "sub", "new", "f"): 0o666, filepath.Join(dir, "b"): 0o666}
	time.Sleep(200 * time.Millisecond)
	os.MkdirAll(filepath.Join(dir, "sub", "new"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "new", "f"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, ".b"), []byte("x"), 0o600)
	os.Rename(filepath.Join(dir, ".b"), filepath.Join(dir, "b"))
	time.Sleep(500 * time.Millisecond)
	for p, m := range want {
		if got := mode(t, p); got != m {
			t.Errorf("%s: %v, want %v", p, got, m)
		}
	}
	if got := mode(t, outside); got != 0o600 {
		t.Fatalf("followed symlink: %v", got)
	}
}
