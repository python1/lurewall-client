// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The entry format, domains and hash chain are Lurewall's, so
// `lurewall verify` can check this log as well as our own verifier.
const (
	domainEvent      = "lurewall/event/v1"
	domainCheckpoint = "lurewall/checkpoint/v1"
	maxLine          = 1 << 20
)

var zeroHash = strings.Repeat("0", 64)

type EventLog struct {
	mu   sync.Mutex
	f    *os.File
	dir  string
	key  ed25519.PrivateKey
	seq  int64
	head string
}

func sign(key ed25519.PrivateKey, domain string, body map[string]any) (string, error) {
	c, err := canonical(body)
	if err != nil {
		return "", err
	}
	msg := append(append([]byte(domain), 0), c...)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)), nil
}

func checkSig(pub ed25519.PublicKey, domain, sig string, body map[string]any) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(sig)
	if err != nil || len(raw) != 64 {
		return false
	}
	c, err := canonical(body)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, append(append([]byte(domain), 0), c...), raw)
}

func loadKey(dir string) (ed25519.PrivateKey, error) {
	p := filepath.Join(dir, "signing.key")
	b, err := os.ReadFile(p)
	if err == nil {
		seed, e := hex.DecodeString(strings.TrimSpace(string(b)))
		if e != nil || len(seed) != 32 {
			return nil, fmt.Errorf("%s is not a valid key", p)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, []byte(hex.EncodeToString(key.Seed())+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, os.WriteFile(filepath.Join(dir, "public.key"), []byte(hex.EncodeToString(pub)+"\n"), 0o644)
}

// openLog verifies the existing log before extending it. A damaged log is
// moved aside, never repaired silently; the returned string says why.
func openLog(dir string) (*EventLog, string, error) {
	key, err := loadKey(dir)
	if err != nil {
		return nil, "", err
	}
	l := &EventLog{dir: dir, key: key, head: zeroHash}
	path := filepath.Join(dir, "events.jsonl")
	damaged := ""
	if _, err := os.Stat(path); err == nil {
		r := verifyLog(dir, key.Public().(ed25519.PublicKey))
		if r.OK {
			l.seq, l.head = r.Entries, r.Head
		} else {
			damaged = r.Problem
			aside := filepath.Join(dir, fmt.Sprintf("events.damaged-%d.jsonl", time.Now().Unix()))
			if err := os.Rename(path, aside); err != nil {
				return nil, "", err
			}
			_ = os.Rename(filepath.Join(dir, "checkpoint.json"), aside+".checkpoint.json")
		}
	} else if _, err := os.Stat(filepath.Join(dir, "checkpoint.json")); err == nil {
		damaged = "the log file is missing but its checkpoint is not"
		_ = os.Rename(filepath.Join(dir, "checkpoint.json"), filepath.Join(dir, fmt.Sprintf("checkpoint.orphan-%d.json", time.Now().Unix())))
	}
	l.f, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, "", err
	}
	if damaged != "" {
		if err := l.Append("log_damaged", "", map[string]any{"problem": damaged}); err != nil {
			return nil, "", err
		}
	}
	return l, damaged, nil
}

// Append writes one signed entry and syncs it to disk before returning.
func (l *EventLog) Append(typ, source string, detail map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("log is closed")
	}
	if detail == nil {
		detail = map[string]any{}
	}
	var src any
	if source != "" {
		r := []rune(strings.ToValidUTF8(source, "\uFFFD"))
		if len(r) > 200 {
			r = r[:200]
		}
		src = string(r)
	}
	body := map[string]any{"seq": l.seq + 1, "ts": time.Now().UnixMilli(), "type": typ,
		"source": src, "detail": detail, "prev_hash": l.head}
	sig, err := sign(l.key, domainEvent, body)
	if err != nil {
		return err
	}
	body["sig"] = sig
	line, err := canonical(body)
	if err != nil {
		return err
	}
	if len(line) > maxLine {
		return errors.New("entry too long")
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	h := sha256.Sum256(line)
	l.seq++
	l.head = hex.EncodeToString(h[:])
	return l.checkpoint()
}

func (l *EventLog) checkpoint() error {
	cp := map[string]any{"seq": l.seq, "head_hash": l.head, "ts": time.Now().UnixMilli()}
	sig, err := sign(l.key, domainCheckpoint, cp)
	if err != nil {
		return err
	}
	cp["sig"] = sig
	b, err := canonical(cp)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(l.dir, "checkpoint.json"), append(b, '\n'), 0o600)
}

func (l *EventLog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// Verify holds the writer so it never sees half an entry.
func (l *EventLog) Verify() VerifyResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	return verifyLog(l.dir, l.key.Public().(ed25519.PublicKey))
}

type VerifyResult struct {
	OK      bool   `json:"ok"`
	Entries int64  `json:"entries"`
	Head    string `json:"head"`
	Problem string `json:"problem"`
	Key     string `json:"key"`
}

func decodeCanon(line []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	v, err := intify(m)
	if err != nil {
		return nil, err
	}
	m = v.(map[string]any)
	c, err := canonical(m)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(c, line) {
		return nil, errors.New("not in canonical form")
	}
	return m, nil
}

func intify(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		return x.Int64()
	case map[string]any:
		for k, i := range x {
			n, err := intify(i)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
	case []any:
		for k, i := range x {
			n, err := intify(i)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
	}
	return v, nil
}

func verifyLog(dir string, pub ed25519.PublicKey) VerifyResult {
	r := VerifyResult{Head: zeroHash, Key: hex.EncodeToString(pub)}
	fail := func(f string, a ...any) VerifyResult { r.Problem = fmt.Sprintf(f, a...); return r }
	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		return fail("cannot open the log: %v", err)
	}
	defer f.Close()
	hashes := map[int64]string{}
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF {
			if len(line) > 0 {
				return fail("the log ends in an incomplete entry after %d", r.Entries)
			}
			break
		}
		if err != nil {
			return fail("read error: %v", err)
		}
		line = line[:len(line)-1]
		n := r.Entries + 1
		m, err := decodeCanon(line)
		if err != nil {
			return fail("entry %d is not valid: %v", n, err)
		}
		sig, _ := m["sig"].(string)
		delete(m, "sig")
		if !checkSig(pub, domainEvent, sig, m) {
			return fail("entry %d has a bad signature", n)
		}
		if s, _ := m["seq"].(int64); s != n {
			return fail("entry %d is missing or out of order", n)
		}
		if p, _ := m["prev_hash"].(string); p != r.Head {
			return fail("entry %d does not follow the one before it", n)
		}
		h := sha256.Sum256(line)
		r.Head, r.Entries = hex.EncodeToString(h[:]), n
		hashes[n] = r.Head
	}
	b, err := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
	if err != nil {
		if r.Entries == 0 {
			r.OK = true
			return r
		}
		return fail("the checkpoint is missing")
	}
	cp, err := decodeCanon(bytes.TrimSpace(b))
	if err != nil {
		return fail("the checkpoint is not valid")
	}
	sig, _ := cp["sig"].(string)
	delete(cp, "sig")
	if !checkSig(pub, domainCheckpoint, sig, cp) {
		return fail("the checkpoint has a bad signature")
	}
	seq, _ := cp["seq"].(int64)
	if hh, _ := cp["head_hash"].(string); hashes[seq] != hh {
		return fail("the log was cut short or replaced: checkpoint %d does not match", seq)
	}
	r.OK = true
	return r
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
