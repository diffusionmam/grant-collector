package core

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// SourceState is everything remembered about one source between checks.
type SourceState struct {
	ETag                string               `json:"etag,omitempty"`
	LastModified        string               `json:"last_modified,omitempty"`
	BodyHash            string               `json:"body_hash,omitempty"`
	Initialized         bool                 `json:"initialized"`
	LastCheck           time.Time            `json:"last_check"`
	LastSuccess         time.Time            `json:"last_success"`
	LastError           string               `json:"last_error,omitempty"`
	ConsecutiveFailures int                  `json:"consecutive_failures"`
	RobotsChecked       time.Time            `json:"robots_checked"`
	RobotsAllowed       bool                 `json:"robots_allowed"`
	RobotsNote          string               `json:"robots_note,omitempty"`
	Seen                map[string]time.Time `json:"seen,omitempty"` // canonical link -> first seen
}

type Validators struct {
	ETag, LastModified, BodyHash string
	Initialized                  bool
}

// Links that have vanished from a page are forgotten after this long, which
// keeps the state small enough for a single Redis value.
const forgetAfter = 120 * 24 * time.Hour

type Store struct {
	mu      sync.Mutex
	saveMu  sync.Mutex
	backend Backend
	src     map[string]*SourceState
}

func OpenStore(ctx context.Context, b Backend) (*Store, error) {
	raw, err := b.LoadState(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading state from %s: %w", b.Name(), err)
	}
	s := &Store{backend: b, src: map[string]*SourceState{}}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s.src); err != nil {
			return nil, fmt.Errorf("state in %s is corrupt: %w", b.Name(), err)
		}
	}
	return s, nil
}

func (s *Store) state(name string) *SourceState { // caller holds s.mu
	st := s.src[name]
	if st == nil {
		st = &SourceState{}
		s.src[name] = st
	}
	if st.Seen == nil {
		st.Seen = map[string]time.Time{}
	}
	return st
}

func (s *Store) Validators(name string) Validators {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(name)
	return Validators{st.ETag, st.LastModified, st.BodyHash, st.Initialized}
}

// Observe records a successful parse and returns the links never seen before.
// Every link is remembered, not only keyword matches, so editing the keyword
// list later does not flood you with old documents.
func (s *Store) Observe(name string, v Validators, items []Item, now time.Time) (fresh []Item, firstRun bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(name)
	firstRun = !st.Initialized
	present := make(map[string]bool, len(items))
	for _, it := range items {
		k := canonicalKey(it.URL)
		present[k] = true
		if _, ok := st.Seen[k]; ok {
			continue
		}
		st.Seen[k] = now
		fresh = append(fresh, it)
	}
	for k, first := range st.Seen {
		if !present[k] && now.Sub(first) > forgetAfter {
			delete(st.Seen, k)
		}
	}
	st.ETag, st.LastModified, st.BodyHash = v.ETag, v.LastModified, v.BodyHash
	st.Initialized = true
	st.LastCheck, st.LastSuccess, st.LastError, st.ConsecutiveFailures = now, now, "", 0
	return fresh, firstRun
}

// Touch records a check that needed no parsing (errMsg == "") or that failed,
// and returns the number of consecutive failures.
func (s *Store) Touch(name string, now time.Time, errMsg string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(name)
	st.LastCheck, st.LastError = now, errMsg
	if errMsg == "" {
		st.LastSuccess, st.ConsecutiveFailures = now, 0
	} else {
		st.ConsecutiveFailures++
	}
	return st.ConsecutiveFailures
}

func (s *Store) Robots(name string) (checked time.Time, allowed bool, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(name)
	return st.RobotsChecked, st.RobotsAllowed, st.RobotsNote
}

func (s *Store) SetRobots(name string, now time.Time, allowed bool, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(name)
	st.RobotsChecked, st.RobotsAllowed, st.RobotsNote = now, allowed, note
}

// Snapshot returns a copy of every source's status, without the link lists.
func (s *Store) Snapshot() map[string]SourceState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SourceState, len(s.src))
	for k, v := range s.src {
		c := *v
		c.Seen = nil
		out[k] = c
	}
	return out
}

// Save writes the whole state. saveMu is held across marshal and write so a
// slower, older write can never land after a newer one.
func (s *Store) Save(ctx context.Context) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	raw, err := json.Marshal(s.src)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.backend.SaveState(ctx, raw)
}
