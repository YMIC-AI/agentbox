package sandbox

import (
	"bytes"
	"fmt"
	"sync"
)

// capBuf 留存前 cap/2 与最后 cap/2 字节，中间丢弃并计数；lines > 0 时首尾也各不超过 lines/2 行。
type capBuf struct {
	mu        sync.Mutex
	half      int
	halfLines int
	head      []byte
	headFull  bool
	tail      []byte
	tailLines int
	dropped   int64
	lines     int
}

func newCapBuf(limit, lines int) *capBuf {
	return &capBuf{half: max(limit/2, 1), halfLines: lines / 2}
}

func (b *capBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if !b.headFull {
		k := min(b.half-len(b.head), len(p))
		if b.halfLines > 0 {
			if left := b.halfLines - bytes.Count(b.head, []byte{'\n'}); left <= 0 {
				k = 0
			} else if i := nthNewline(p[:k], left); i >= 0 {
				k = i + 1
			}
		}
		b.head = append(b.head, p[:k]...)
		p = p[k:]
		b.headFull = len(p) > 0
	}
	b.tail = append(b.tail, p...)
	b.tailLines += bytes.Count(p, []byte{'\n'})
	if over := len(b.tail) - b.half; over > 0 {
		b.drop(over)
	}
	for b.halfLines > 0 && b.tailLines > b.halfLines {
		b.drop(bytes.IndexByte(b.tail, '\n') + 1)
	}
	return n, nil
}

func (b *capBuf) drop(k int) {
	c := bytes.Count(b.tail[:k], []byte{'\n'})
	b.dropped += int64(k)
	b.lines += c
	b.tailLines -= c
	b.tail = append(b.tail[:0], b.tail[k:]...)
}

// nthNewline 返回 p 中第 n 个（n >= 1）换行符的下标，不足 n 个返回 -1。
func nthNewline(p []byte, n int) int {
	off := 0
	for {
		i := bytes.IndexByte(p[off:], '\n')
		if i < 0 {
			return -1
		}
		if n--; n == 0 {
			return off + i
		}
		off += i + 1
	}
}

// bytes 返回首尾拼接的输出；spill 是完整输出在沙箱里的路径，空则不提。标记格式同 loop.Marker。
func (b *capBuf) bytes(spill string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]byte{}, b.head...)
	if b.dropped > 0 {
		what := fmt.Sprintf("%d lines", b.lines)
		if b.lines == 0 {
			what = fmt.Sprintf("%d bytes", b.dropped)
		}
		if spill != "" {
			out = fmt.Appendf(out, "\n\n... [%s truncated, full output: %s] ...\n\n", what, spill)
		} else {
			out = fmt.Appendf(out, "\n\n... [%s truncated] ...\n\n", what)
		}
	}
	return append(out, b.tail...), b.dropped > 0
}

// OutBuf 是 Request.OutCap / OutLines 的留存方式，非托管的执行器照此截断。
type OutBuf struct{ b *capBuf }

func NewOutBuf(limit, lines int) OutBuf { return OutBuf{newCapBuf(limit, lines)} }

func (o OutBuf) Write(p []byte) (int, error) { return o.b.Write(p) }

// Bytes 同 capBuf.bytes。
func (o OutBuf) Bytes(spill string) ([]byte, bool) { return o.b.bytes(spill) }
