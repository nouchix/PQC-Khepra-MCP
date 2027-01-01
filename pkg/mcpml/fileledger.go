// Copyright 2026 SOUHIMBOU DOH KONE LLC, exclusively licensed to SecRed Knowledge Inc.

package mcpml

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/nouchix/khepra-pqc/sign"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// lockFile is a cross-platform inter-process lock built on atomic O_CREATE|O_EXCL
// so two processes cannot concurrently open and fork sequence numbers in the same
// JSONL evidence log on Windows, Linux, or macOS.
type lockFile struct {
	path string
	f    *os.File
}

func acquireLockFile(path string, timeout time.Duration) (*lockFile, error) {
	lockPath := path + ".lock"
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			_ = f.Sync()
			return &lockFile{path: lockPath, f: f}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("mcpml: acquire lock %s: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("mcpml: evidence log %s is locked by another process (%s)", path, lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (lf *lockFile) release() error {
	if lf == nil {
		return nil
	}
	var err1 error
	if lf.f != nil {
		err1 = lf.f.Close()
		lf.f = nil
	}
	err2 := os.Remove(lf.path)
	if errors.Is(err2, os.ErrNotExist) {
		err2 = nil
	}
	return errors.Join(err1, err2)
}

// Close releases the file and inter-process lock behind a ledger from
// OpenFileLedger; appending after Close fails. It is a no-op for an in-memory ledger.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closer == nil {
		return nil
	}
	c := l.closer
	l.closer = nil
	return c.Close()
}

type lockedCloser struct {
	file *os.File
	lock *lockFile
}

func (lc *lockedCloser) Close() error {
	var err1 error
	if lc.file != nil {
		err1 = lc.file.Close()
		lc.file = nil
	}
	err2 := lc.lock.release()
	return errors.Join(err1, err2)
}

// SetSink makes every Append write its record to sink before the record joins
// the chain. If the sink fails, the append fails and nothing is recorded, so a
// ruling that cannot be evidenced durably is denied by the caller (fail closed).
func (l *Ledger) SetSink(sink func(Record) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sink = sink
}

// OpenFileLedger opens or creates a JSON-lines evidence log at path under an
// exclusive inter-process lock (<path>.lock). Existing records are verified in
// full (hashes, links and ML-DSA-87 signatures under key) before anything is
// appended; a log that does not verify is an error, so a tampered or
// truncated-in-the-middle file stops the service instead of being continued.
// Records are flushed (fsync) to disk before Append returns.
func OpenFileLedger(key *sign.PrivateKey, path string) (*Ledger, error) {
	lock, err := acquireLockFile(path, 2*time.Second)
	if err != nil {
		return nil, err
	}
	var recs []Record
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			if len(bytes.TrimSpace(sc.Bytes())) == 0 {
				continue
			}
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				f.Close()
				_ = lock.release()
				return nil, fmt.Errorf("mcpml: evidence log %s: %w", path, err)
			}
			recs = append(recs, r)
		}
		f.Close()
		if err := sc.Err(); err != nil {
			_ = lock.release()
			return nil, err
		}
		if err := VerifyChain(recs, key.PublicKey()); err != nil {
			_ = lock.release()
			return nil, fmt.Errorf("mcpml: evidence log %s does not verify: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = lock.release()
		return nil, err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = lock.release()
		return nil, err
	}
	l := NewLedger(key)
	l.records = recs
	l.closer = &lockedCloser{file: out, lock: lock}
	l.SetSink(func(r Record) error {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := out.Write(append(b, '\n')); err != nil {
			return err
		}
		return out.Sync()
	})
	return l, nil
}
