package management

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Password hashing: PBKDF2-HMAC-SHA256 with a per-user random salt.
//
// The standard library has no password KDF, and this project takes no external
// dependencies (internal/archtest: go.mod has no requires and no replace
// directives), so PBKDF2 is implemented here from crypto/hmac + crypto/sha256.
// The iteration count follows OWASP's PBKDF2-SHA256 floor. Argon2id is the
// intended Phase-1 upgrade; the scheme prefix in the stored hash makes that
// migration possible without invalidating existing hashes.
const (
	pbkdf2Scheme  = "pbkdf2-sha256"
	pbkdf2Iter    = 210_000
	pbkdf2KeyLen  = 32
	pbkdf2SaltLen = 16
)

// ErrBadPasswordHash means the stored hash is malformed. It is an integrity
// error, not a credential mismatch, and must be logged as such.
var ErrBadPasswordHash = errors.New("management: malformed password hash")

// HashPassword derives a storable hash: "pbkdf2-sha256$iter$saltHex$keyHex".
func HashPassword(password string) (string, error) {
	if strings.TrimSpace(password) == "" {
		return "", errors.New("management: password must not be empty")
	}
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("management: read salt: %w", err)
	}
	key := pbkdf2SHA256([]byte(password), salt, pbkdf2Iter, pbkdf2KeyLen)
	return fmt.Sprintf("%s$%d$%s$%s", pbkdf2Scheme, pbkdf2Iter, hex.EncodeToString(salt), hex.EncodeToString(key)), nil
}

// VerifyPassword reports whether password matches hash. The comparison is
// constant time; the work is done whether or not the user exists (see login).
func VerifyPassword(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != pbkdf2Scheme {
		return false, ErrBadPasswordHash
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 || iter > 10_000_000 {
		return false, ErrBadPasswordHash
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false, ErrBadPasswordHash
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false, ErrBadPasswordHash
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// pbkdf2SHA256 is RFC 8018 PBKDF2 with HMAC-SHA256 as the PRF.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	var idx [4]byte
	u := make([]byte, hashLen)
	acc := make([]byte, hashLen)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		prf.Write(idx[:])
		u = prf.Sum(u[:0])
		copy(acc, u)
		for n := 1; n < iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range acc {
				acc[i] ^= u[i]
			}
		}
		out = append(out, acc...)
	}
	return out[:keyLen]
}

// Session is an authenticated management-plane session. The CSRF token is bound
// to it, so a stolen cookie alone cannot drive a state-changing request.
type Session struct {
	UserID    string
	Username  string
	Role      Role
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SessionStore persists sessions by token. Implementations store only a hash of
// the token: a database dump must not yield usable cookies.
type SessionStore interface {
	Create(ctx context.Context, token string, s Session) error
	Get(ctx context.Context, token string) (Session, error)
	Delete(ctx context.Context, token string) error
	// DeleteByUser revokes every session of one account and reports how many were
	// dropped. Role changes and disables call it so authority cannot outlive the
	// decision that removed it.
	DeleteByUser(ctx context.Context, userID string) (int, error)
}

// MemorySessions is the in-process session store. It is correct for a single
// management node and for tests; a multi-node deployment must back sessions with
// PostgreSQL so a load balancer can route to any node.
type MemorySessions struct {
	mu       sync.Mutex
	sessions map[string]Session
	now      func() time.Time
}

// NewMemorySessions builds an empty store. now may be nil (time.Now).
func NewMemorySessions(now func() time.Time) *MemorySessions {
	if now == nil {
		now = time.Now
	}
	return &MemorySessions{sessions: make(map[string]Session), now: now}
}

func sessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Create implements SessionStore.
func (m *MemorySessions) Create(_ context.Context, token string, s Session) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("management: empty session token")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked()
	m.sessions[sessionKey(token)] = s
	return nil
}

// Get implements SessionStore.
func (m *MemorySessions) Get(_ context.Context, token string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sessionKey(token)
	s, ok := m.sessions[key]
	if !ok {
		return Session{}, ErrUnauthenticated
	}
	if !m.now().Before(s.ExpiresAt) {
		delete(m.sessions, key)
		return Session{}, ErrUnauthenticated
	}
	return s, nil
}

// Delete implements SessionStore.
func (m *MemorySessions) Delete(_ context.Context, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sessionKey(token))
	return nil
}

// DeleteByUser implements SessionStore.
func (m *MemorySessions) DeleteByUser(_ context.Context, userID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, k)
			n++
		}
	}
	return n, nil
}

func (m *MemorySessions) sweepLocked() {
	now := m.now()
	for k, s := range m.sessions {
		if !now.Before(s.ExpiresAt) {
			delete(m.sessions, k)
		}
	}
}

// newSessionToken returns a 32-byte random token, hex encoded.
func newSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("management: read session token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// newCSRFToken returns a 32-byte random CSRF token, hex encoded.
func newCSRFToken() (string, error) { return newSessionToken() }

// timingEqualizer is verified against a throwaway password when the username does
// not exist, so login latency does not reveal which accounts are real.
var timingEqualizer = mustHash("crossguard-timing-equalizer")

func mustHash(pw string) string {
	h, err := HashPassword(pw)
	if err != nil {
		panic("management: cannot build the timing equalizer hash: " + err.Error())
	}
	return h
}
