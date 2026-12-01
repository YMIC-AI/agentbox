package sandbox

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestRemoveUserAndIdle(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "keep.txt")
	os.WriteFile(outside, []byte("x"), 0o644)
	now := time.Now()
	for i, u := range []string{"boss", "u1", "u2"} {
		d := UserDir(root, u)
		os.MkdirAll(filepath.Join(d, "work", "sub"), 0o700)
		os.WriteFile(filepath.Join(d, "work", "sub", "f"), []byte("x"), 0o600)
		if runtime.GOOS != "windows" {
			os.Symlink(filepath.Dir(outside), filepath.Join(d, "work", "link"))
		}
		at := now.Add(-48 * time.Hour)
		if i == 2 {
			at = now
		}
		os.Chtimes(d, at, at)
	}
	idle, err := Idle(root, "boss", now.Add(-24*time.Hour))
	if err != nil || !slices.Equal(idle, []string{"u1"}) {
		t.Fatal(idle, err)
	}
	if err := RemoveUser(root, "u1"); err != nil {
		t.Fatal(err)
	}
	if users, _ := Users(root); !slices.Equal(users, []string{"boss", "u2"}) {
		t.Fatal(users)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("followed symlink:", err)
	}
	if RemoveUser(root, "nobody") != nil || RemoveUser(root, "../x") == nil {
		t.Fatal("RemoveUser checks")
	}
}
