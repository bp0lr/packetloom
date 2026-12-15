package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

const (
	// minTokenBytes is the minimum accepted token file length.
	minTokenBytes = 16
	// maxTokenFileBytes bounds the token file to discard configuration errors
	// (for example pointing at a binary).
	maxTokenFileBytes = 4096
)

// Principal is the authenticated identity derived from a credential.
// The project comes from the credential, never from the URL or request.
type Principal struct {
	AgentID     string        `json:"agent_id"`
	ProjectID   string        `json:"project_id"`
	Permissions PermissionSet `json:"permissions"`
	// Identity is the explicit HTTP identity declared by the credential, or ""
	// if none. It is never derived from AgentID.
	Identity string `json:"identity,omitempty"`
	// Session is the session/run label the agent declares as the proxy
	// username. Empty if it did not declare a valid one. Only the proxy sets
	// it; the API does not use it for authorization.
	Session string `json:"session,omitempty"`
	// TokenID identifies a dynamic token (issued by admin); empty for static
	// config identities.
	TokenID string `json:"token_id,omitempty"`
	// Internal marks the in-memory principal used by replay to go out through
	// the proxy. Only it can set agent/session/replay_of via headers.
	Internal bool `json:"-"`
	// Owner marks only the principal created by the owner key (never static
	// identities or dynamic tokens with that name).
	Owner bool `json:"-"`
}

// Permits reports whether the principal includes all requested permissions.
func (p Principal) Permits(perm PermissionSet) bool {
	perms := p.Permissions
	if rawForReaders.Load() && perms.Has(PermissionRead) {
		perms |= PermissionRaw
	}
	return perms.Has(perm)
}

// rawForReaders makes every principal with read also have raw (config
// "redaction": "off"): bodies, view=raw, FTS, url_contains and unredacted
// replay become available to any reader agent.
var rawForReaders atomic.Bool

// SetRawForReaders enables or disables implicit raw for readers.
func SetRawForReaders(on bool) { rawForReaders.Store(on) }

type credentialEntry struct {
	digest    [sha256.Size]byte
	principal Principal
}

// Authenticator verifies tokens against in-memory hashes. It does not store
// plaintext tokens and is not serializable. All verifications use constant-time
// comparison over SHA-256 and scan the full set without early exit.
type Authenticator struct {
	credentials []credentialEntry

	// Dynamic (admin-issued) and internal (replay) tokens. They are looked up
	// by digest; the static set is still scanned in constant time.
	mu       sync.RWMutex
	dynamic  map[[sha256.Size]byte]dynamicEntry
	internal map[[sha256.Size]byte]Principal
	// anonymous, if non-nil, enables the credential-less proxy (ProxyAuth
	// false): it is the Principal for connections without a valid token.
	anonymous *Principal
	// openAccess, if non-nil, enables auth OFF: unknown/missing credentials
	// fall back to this principal, while only an internal replay token keeps
	// the Internal principal.
	openAccess *Principal
	onRevoke   []func(tokenID string)
	now        func() time.Time
}

type dynamicEntry struct {
	principal Principal
	expiresAt time.Time
}

// DynamicToken describes a runtime-issued token. Digest is the SHA-256 of the
// plaintext token, which is never stored.
type DynamicToken struct {
	ID          string
	Digest      [sha256.Size]byte
	AgentID     string
	ProjectID   string
	Permissions PermissionSet
	ExpiresAt   time.Time
}

// TokenDigest returns the SHA-256 of a plaintext token.
func TokenDigest(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }

// NewRandomToken generates an opaque 32-byte hex token.
func NewRandomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("config: generate token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// StaticDigestInUse reports whether the digest matches a static token; a
// dynamic token can never collide with them.
func (a *Authenticator) StaticDigestInUse(digest [sha256.Size]byte) bool {
	for i := range a.credentials {
		if subtle.ConstantTimeCompare(digest[:], a.credentials[i].digest[:]) == 1 {
			return true
		}
	}
	return false
}

// HasStaticAgent reports whether any static config identity uses that
// AgentID (case-insensitive). Read-only: credentials is immutable after
// buildAuthenticator.
func (a *Authenticator) HasStaticAgent(agentID string) bool {
	for i := range a.credentials {
		if strings.EqualFold(a.credentials[i].principal.AgentID, agentID) {
			return true
		}
	}
	return false
}

// PutDynamic registers (or replaces) a dynamic token. An expired token is
// ignored during authentication.
func (a *Authenticator) PutDynamic(t DynamicToken) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dynamic == nil {
		a.dynamic = make(map[[sha256.Size]byte]dynamicEntry)
	}
	a.dynamic[t.Digest] = dynamicEntry{
		principal: Principal{AgentID: t.AgentID, ProjectID: t.ProjectID, Permissions: t.Permissions, TokenID: t.ID},
		expiresAt: t.ExpiresAt,
	}
}

// RemoveDynamic revokes a dynamic token by ID and notifies observers
// (the proxy closes open connections using that token).
func (a *Authenticator) RemoveDynamic(id string) {
	a.mu.Lock()
	for digest, entry := range a.dynamic {
		if entry.principal.TokenID == id {
			delete(a.dynamic, digest)
		}
	}
	hooks := append([]func(string){}, a.onRevoke...)
	a.mu.Unlock()
	for _, hook := range hooks {
		hook(id)
	}
}

// OnRevoke registers a revocation observer.
func (a *Authenticator) OnRevoke(fn func(tokenID string)) {
	a.mu.Lock()
	a.onRevoke = append(a.onRevoke, fn)
	a.mu.Unlock()
}

// RemoveExpiredDynamic removes dynamic tokens whose expiry is at or before now
// and returns their token IDs so the integrator can close open connections.
func (a *Authenticator) RemoveExpiredDynamic(now time.Time) []string {
	a.mu.Lock()
	var expired []string
	for digest, entry := range a.dynamic {
		if entry.expiresAt.IsZero() || now.Before(entry.expiresAt) {
			continue
		}
		delete(a.dynamic, digest)
		if entry.principal.TokenID != "" {
			expired = append(expired, entry.principal.TokenID)
		}
	}
	a.mu.Unlock()
	return expired
}

// RegisterInternal creates an in-memory internal token for the project, with
// capture permission. Replay uses it to go out through the proxy; it is never
// persisted or exposed.
func (a *Authenticator) RegisterInternal(projectID string) (string, error) {
	token, err := NewRandomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.internal == nil {
		a.internal = make(map[[sha256.Size]byte]Principal)
	}
	a.internal[TokenDigest(token)] = Principal{
		AgentID:     "packetloom-replay",
		ProjectID:   projectID,
		Permissions: PermissionCapture,
		Internal:    true,
	}
	return token, nil
}

// RegisterPanel creates the web panel's in-memory token (read+raw on the
// project). It is regenerated on every startup and never persisted.
func (a *Authenticator) RegisterPanel(projectID string) (string, error) {
	token, err := NewRandomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.internal == nil {
		a.internal = make(map[[sha256.Size]byte]Principal)
	}
	a.internal[TokenDigest(token)] = Principal{
		AgentID:     "panel",
		ProjectID:   projectID,
		Permissions: PermissionRead | PermissionRaw,
	}
	return token, nil
}

func (a *Authenticator) nowUTC() time.Time {
	if a.now != nil {
		return a.now().UTC()
	}
	return time.Now().UTC()
}

// buildAuthenticator reads each token_file once, validates permissions/content,
// hashes and discards the buffer. Repeated tokens are a configuration error.
func buildAuthenticatorWithKey(cfg *Config, ownerKey []byte) (*Authenticator, error) {
	auth := &Authenticator{}
	if !cfg.HasFeature(FeatureAuth) {
		return auth, nil
	}
	seen := make(map[[sha256.Size]byte]string, len(cfg.Identities)+1)
	for _, cred := range cfg.Identities {
		token, err := readTokenFile(cred.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("config: identity %q: %w", cred.AgentID, err)
		}
		digest := sha256.Sum256(token)
		zeroBytes(token)
		if other, ok := seen[digest]; ok {
			return nil, fmt.Errorf("config: identities %q and %q share the same token", other, cred.AgentID)
		}
		seen[digest] = cred.AgentID
		auth.credentials = append(auth.credentials, credentialEntry{
			digest: digest,
			principal: Principal{
				AgentID:     cred.AgentID,
				ProjectID:   cred.ProjectID,
				Permissions: cred.Permissions,
				Identity:    cred.Identity,
			},
		})
	}
	if len(ownerKey) > 0 {
		digest := sha256.Sum256(ownerKey)
		if other, ok := seen[digest]; ok {
			return nil, fmt.Errorf("config: owner key shares a token with identity %q", other)
		}
		seen[digest] = "owner"
		auth.credentials = append(auth.credentials, credentialEntry{
			digest: digest,
			principal: Principal{
				AgentID:     "owner",
				ProjectID:   cfg.OwnerProjectID,
				Permissions: PermissionAll,
				Owner:       true,
			},
		})
	}
	return auth, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// readTokenFile returns the trimmed token (no outer whitespace) and validates
// file permissions and printable ASCII content. The returned buffer must be
// hashed and cleared with zeroBytes.
func readTokenFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("token file path is empty")
	}
	raw, err := readRegularFile(path, maxTokenFileBytes, true)
	if err != nil {
		return nil, fmt.Errorf("token file: %w", err)
	}
	token := bytes.TrimSpace(raw)
	if len(token) < minTokenBytes {
		zeroBytes(raw)
		return nil, fmt.Errorf("token file %q must contain at least %d token characters", path, minTokenBytes)
	}
	for _, b := range token {
		if b < 0x21 || b > 0x7e {
			zeroBytes(raw)
			return nil, fmt.Errorf("token file %q must contain printable ASCII without spaces", path)
		}
	}
	return token, nil
}

// AuthenticateBearer verifies the raw Authorization header value with Bearer
// scheme. Any failure returns model.ErrUnauthenticated without distinguishing
// malformation from an unknown token.
func (a *Authenticator) AuthenticateBearer(headerValue string) (Principal, error) {
	token, ok := bearerToken(headerValue)
	if !ok {
		return Principal{}, model.ErrUnauthenticated
	}
	return a.authenticate(token)
}

// AuthenticateProxy verifies the raw Proxy-Authorization value with Basic
// scheme: the password is the token and the username is ignored. The agent
// identity comes from the token, never from the URL or username.
//
// With the anonymous proxy enabled (SetAnonymousProxy), a missing header,
// invalid header or unknown token is not rejected: the connection uses the
// anonymous Principal (capture only) and the Basic username, if present, sets
// the session. A valid token retains its identity.
// AuthenticateBasic verifies Basic Authorization using the password as
// token (no anonymous fallback). It is used to protect /docs and /openapi.json
// in remote mode, where the browser may show its native Basic prompt.
func (a *Authenticator) AuthenticateBasic(headerValue string) (Principal, error) {
	_, token, ok := basicCredentials(headerValue)
	if !ok {
		return Principal{}, model.ErrUnauthenticated
	}
	return a.authenticate(token)
}

func (a *Authenticator) AuthenticateProxy(headerValue string) (Principal, error) {
	a.mu.RLock()
	open := a.openAccess
	a.mu.RUnlock()
	if open != nil {
		username, token, ok := basicCredentials(headerValue)
		if ok {
			digest := sha256.Sum256(token)
			a.mu.RLock()
			internal, isInternal := a.internal[digest]
			a.mu.RUnlock()
			if isInternal && internal.Internal {
				internal.Session = NormalizeSession(username)
				return internal, nil
			}
		} else {
			username = basicUsername(headerValue)
		}
		principal := *open
		principal.Session = NormalizeSession(username)
		return principal, nil
	}
	username, token, ok := basicCredentials(headerValue)
	var err error = model.ErrUnauthenticated
	if ok {
		var principal Principal
		if principal, err = a.authenticate(token); err == nil {
			principal.Session = NormalizeSession(username)
			return principal, nil
		}
	}
	a.mu.RLock()
	anonymous := a.anonymous
	a.mu.RUnlock()
	if anonymous == nil {
		return Principal{}, err
	}
	principal := *anonymous
	if !ok {
		username = basicUsername(headerValue)
	}
	principal.Session = NormalizeSession(username)
	return principal, nil
}

// SetAnonymousProxy enables the credential-less proxy: connections without a
// valid token capture into projectID with capture permission only.
func (a *Authenticator) SetAnonymousProxy(projectID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.anonymous = &Principal{AgentID: "anonymous", ProjectID: projectID, Permissions: PermissionCapture}
}

// SetOpenAccess enables auth OFF: all requests fall back to principal p, but a
// verified internal replay token retains its Internal identity.
func (a *Authenticator) SetOpenAccess(p Principal) {
	a.mu.Lock()
	defer a.mu.Unlock()
	copy := p
	a.openAccess = &copy
}

// OpenAccessPrincipal builds the anonymous principal for auth OFF.
func OpenAccessPrincipal(projectID string, features Features) Principal {
	perms := PermissionCapture | PermissionRead | PermissionRaw
	if features.Has(FeatureActive) {
		perms |= PermissionActive
	}
	return Principal{
		AgentID:     "anonymous",
		ProjectID:   projectID,
		Permissions: perms,
	}
}

// basicUsername extracts the username from a Basic header without password
// (e.g. "session:").
func basicUsername(headerValue string) string {
	scheme, credentials, ok := splitScheme(headerValue)
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return ""
	}
	if idx := bytes.IndexByte(decoded, ':'); idx >= 0 {
		return string(decoded[:idx])
	}
	return ""
}

// MaxSessionLen is the maximum length of a session label.
const MaxSessionLen = 64

// NormalizeSession converts a proxy username into a session label:
// lowercase, [a-z0-9._-], 1..64. Empty, "packetloom" or invalid → "".
func NormalizeSession(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || v == "packetloom" || v == "packetloom-replay" || v == "panel" || v == "anonymous" || v == "owner" || len(v) > MaxSessionLen {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return ""
		}
	}
	return v
}

func (a *Authenticator) authenticate(token []byte) (Principal, error) {
	if a == nil || len(token) == 0 {
		return Principal{}, model.ErrUnauthenticated
	}
	digest := sha256.Sum256(token)
	var found Principal
	matched := false
	for i := range a.credentials {
		if subtle.ConstantTimeCompare(digest[:], a.credentials[i].digest[:]) == 1 {
			found = a.credentials[i].principal
			matched = true
		}
	}
	if matched {
		return found, nil
	}
	a.mu.RLock()
	entry, dyn := a.dynamic[digest]
	internal, isInternal := a.internal[digest]
	a.mu.RUnlock()
	if isInternal {
		return internal, nil
	}
	if dyn && (entry.expiresAt.IsZero() || a.nowUTC().Before(entry.expiresAt)) {
		return entry.principal, nil
	}
	return Principal{}, model.ErrUnauthenticated
}

// splitScheme splits "Scheme credentials" rejecting empty credentials or ones
// with inner spaces.
func splitScheme(value string) (scheme, credentials string, ok bool) {
	trimmed := strings.TrimSpace(value)
	idx := strings.IndexByte(trimmed, ' ')
	if idx <= 0 {
		return "", "", false
	}
	scheme = trimmed[:idx]
	credentials = strings.TrimLeft(trimmed[idx+1:], " ")
	if credentials == "" || strings.ContainsAny(credentials, " \t\r\n") {
		return "", "", false
	}
	return scheme, credentials, true
}

func bearerToken(headerValue string) ([]byte, bool) {
	scheme, credentials, ok := splitScheme(headerValue)
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	return []byte(credentials), true
}

func basicCredentials(headerValue string) (string, []byte, bool) {
	scheme, credentials, ok := splitScheme(headerValue)
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return "", nil, false
	}
	idx := bytes.IndexByte(decoded, ':')
	if idx < 0 {
		return "", nil, false
	}
	password := decoded[idx+1:]
	if len(password) == 0 {
		return "", nil, false
	}
	return string(decoded[:idx]), password, true
}
