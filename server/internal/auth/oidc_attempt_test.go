package auth

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOIDCAttempts(t *testing.T) {
	var attempts OIDCAttempts
	now := time.Now()
	for range oidcAttemptCapacity {
		if _, _, ok := attempts.Start(now, "/workspace"); !ok {
			t.Fatal("store was filled before reaching capacity")
		}
	}
	if _, _, ok := attempts.Start(now, ""); ok {
		t.Fatal("accepted an attempt above capacity")
	}
	later := now.Add(OIDCAttemptTTL)
	state, attempt, ok := attempts.Start(later, "/workspace")
	if !ok {
		t.Fatal("expired records were not recovered")
	}
	if _, ok := attempts.Consume(later, state, "wrong-browser"); ok {
		t.Fatal("accepted a mismatched browser")
	}
	var successes atomic.Int32
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if got, ok := attempts.Consume(later, state, attempt.Binding); ok {
				if got.Next != "/workspace" {
					t.Errorf("unexpected destination %q", got.Next)
				}
				successes.Add(1)
			}
		})
	}
	group.Wait()
	if got := successes.Load(); got != 1 {
		t.Errorf("attempt was consumed %d times", got)
	}
	state, attempt, _ = attempts.Start(later, "")
	if _, ok := attempts.Consume(later.Add(OIDCAttemptTTL), state, attempt.Binding); ok {
		t.Fatal("accepted an expired attempt")
	}
}
