// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"sync"
	"time"
)

// bucket is a small rate limiter: a burst, then one more every so often.
type bucket struct {
	mu    sync.Mutex
	burst float64
	every time.Duration
	used  float64
	last  time.Time
}

func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = max(0, b.used-float64(now.Sub(b.last))/float64(b.every))
	b.last = now
	if b.used+1 > b.burst {
		return false
	}
	b.used++
	return true
}

// wait holds the caller until it is allowed. A program that hammers a decoy is
// slowed down this way, and every one of its reads is still identified.
func (b *bucket) wait(stop func() bool) {
	for !b.allow(time.Now()) && !stop() {
		time.Sleep(50 * time.Millisecond)
	}
}

// notifier limits notifications and says how many it held back.
type notifier struct {
	mu   sync.Mutex
	b    bucket
	held int
}

func (n *notifier) take(now time.Time) (ok bool, held int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.b.allow(now) {
		n.held++
		return false, 0
	}
	held, n.held = n.held, 0
	return true, held
}
