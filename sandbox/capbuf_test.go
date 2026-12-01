package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCapBufMarker(t *testing.T) {
	b := newCapBuf(10, 0)
	b.Write([]byte("12345\na\nb\nc\n67890"))
	out, cut := b.bytes("/work/x.txt")
	if !cut || string(out) != "12345\n\n... [4 lines truncated, full output: /work/x.txt] ...\n\n67890" {
		t.Fatalf("%q", out)
	}
	b = newCapBuf(4, 0)
	b.Write([]byte("abcdefgh"))
	if out, _ := b.bytes(""); string(out) != "ab\n\n... [4 bytes truncated] ...\n\ngh" {
		t.Fatalf("%q", out)
	}
}

func TestCapBufLines(t *testing.T) {
	b := newCapBuf(1000, 4)
	for i := range 10 {
		fmt.Fprintf(b, "%d\n", i)
	}
	if out, cut := b.bytes(""); !cut || string(out) != "0\n1\n\n\n... [6 lines truncated] ...\n\n8\n9\n" {
		t.Fatalf("%q", out)
	}
	b = newCapBuf(1000, 4)
	b.Write([]byte("a\nb\nc\n"))
	if out, cut := b.bytes(""); cut || string(out) != "a\nb\nc\n" {
		t.Fatalf("%q", out)
	}
}

const testSpill = ".agentbox/spill"

func TestCleanSpill(t *testing.T) {
	root := t.TempDir()
	shared := filepath.Join(UserDir(root, "u1"), "work", filepath.FromSlash(testSpill))
	private := filepath.Join(UserDir(root, "u2"), "work", filepath.FromSlash(testSpill))
	past := time.Now().Add(-48 * time.Hour)
	var olds []string
	for _, dir := range []string{shared, private} {
		os.MkdirAll(dir, 0o700)
		old := filepath.Join(dir, "old.txt")
		os.WriteFile(old, []byte("x"), 0o600)
		os.Chtimes(old, past, past)
		olds = append(olds, old)
	}
	fresh := filepath.Join(shared, "new.txt")
	os.WriteFile(fresh, []byte("x"), 0o600)
	// 软链出工作目录的 spill 不跟随。
	victim := filepath.Join(root, "victim")
	os.MkdirAll(victim, 0o700)
	os.WriteFile(filepath.Join(victim, "old.txt"), []byte("x"), 0o600)
	os.Chtimes(filepath.Join(victim, "old.txt"), past, past)
	evil := filepath.Join(UserDir(root, "u3"), "work", ".agentbox")
	os.MkdirAll(evil, 0o700)
	if err := os.Symlink(victim, filepath.Join(evil, "spill")); err != nil {
		t.Skip(err)
	}
	n, err := CleanSpill(root, testSpill, time.Now().Add(-24*time.Hour))
	if _, err := os.Stat(filepath.Join(victim, "old.txt")); err != nil {
		t.Fatal("followed symlink:", err)
	}
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, old := range olds {
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Fatal("old file kept", old)
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal(err)
	}
	if n, err := CleanSpill(filepath.Join(root, "missing"), testSpill, time.Now()); n != 0 || err != nil {
		t.Fatalf("missing root: %d %v", n, err)
	}
}
