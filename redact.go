package main

import (
	"bytes"
	"io"
	"sort"
	"sync"
)

const minRedactLen = 4

type secret struct {
	value []byte
	mask  []byte
}

// redactor replaces secret values in a stream. It holds back only the tail
// that could still be the start of a secret, so normal output is not delayed.
type redactor struct {
	mu      sync.Mutex
	out     io.Writer
	secrets []secret
	buf     []byte
	first   [256]bool
	covered int // leading bytes of buf whose mask is already written
}

func newRedactor(out io.Writer, values map[string]string) *redactor {
	r := &redactor{out: out}
	for k, v := range values {
		if len(v) < minRedactLen {
			continue
		}
		r.first[v[0]] = true
		r.secrets = append(r.secrets, secret{[]byte(v), []byte("***" + k + "***")})
	}
	sort.Slice(r.secrets, func(i, j int) bool {
		a, b := r.secrets[i], r.secrets[j]
		if len(a.value) != len(b.value) {
			return len(a.value) > len(b.value)
		}
		return bytes.Compare(a.mask, b.mask) < 0
	})
	return r
}

func (r *redactor) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	if err := r.emit(len(r.buf) - r.holdback()); err != nil {
		return 0, err
	}
	return len(p), nil
}

// emit writes buf[:end]. Overlapping matches share one mask, because masking
// them one at a time would print the bytes only the second match covers.
func (r *redactor) emit(end int) error {
	var out []byte
	covered := r.covered
	for i := 0; i < end; i++ {
		if !r.first[r.buf[i]] {
			if i >= covered {
				j := i + 1
				for j < end && !r.first[r.buf[j]] {
					j++
				}
				out = append(out, r.buf[i:j]...)
				i = j - 1
			}
			continue
		}
		for _, s := range r.secrets {
			if !bytes.HasPrefix(r.buf[i:], s.value) {
				continue
			}
			if i >= covered {
				out = append(out, s.mask...)
			}
			covered = max(covered, i+len(s.value))
			break
		}
		if i >= covered {
			out = append(out, r.buf[i])
		}
	}
	r.buf = append(r.buf[:0], r.buf[end:]...)
	r.covered = max(0, covered-end)
	_, err := r.out.Write(out)
	return err
}

func (r *redactor) holdback() int {
	best := 0
	for _, s := range r.secrets {
		for k := min(len(s.value)-1, len(r.buf)); k > best; k-- {
			if bytes.HasPrefix(s.value, r.buf[len(r.buf)-k:]) {
				best = k
				break
			}
		}
	}
	return best
}

func (r *redactor) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.emit(len(r.buf))
}
