package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	OIDCAttemptTTL      = 10 * time.Minute
	oidcAttemptCapacity = 4096
)

type OIDCAttempt struct {
	Binding, Verifier, Nonce, Next string
	expires                        time.Time
}

type OIDCAttempts struct {
	mu      sync.Mutex
	pending map[string]OIDCAttempt
}

func (s *OIDCAttempts) Start(now time.Time, next string) (string, OIDCAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.pending == nil {
		s.pending = make(map[string]OIDCAttempt)
	}
	for state, attempt := range s.pending {
		if !now.Before(attempt.expires) {
			delete(s.pending, state)
		}
	}
	if len(s.pending) >= oidcAttemptCapacity {
		return "", OIDCAttempt{}, false
	}
	state := rand.Text()
	attempt := OIDCAttempt{
		Binding: rand.Text(), Verifier: oauth2.GenerateVerifier(),
		Nonce: rand.Text(), Next: next, expires: now.Add(OIDCAttemptTTL),
	}
	s.pending[state] = attempt
	return state, attempt, true
}

func (s *OIDCAttempts) Consume(now time.Time, state, binding string) (OIDCAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	attempt, ok := s.pending[state]
	if !ok {
		return OIDCAttempt{}, false
	}
	if !now.Before(attempt.expires) {
		delete(s.pending, state)
		return OIDCAttempt{}, false
	}
	if subtle.ConstantTimeCompare([]byte(attempt.Binding), []byte(binding)) != 1 {
		return OIDCAttempt{}, false
	}
	delete(s.pending, state)
	return attempt, true
}
