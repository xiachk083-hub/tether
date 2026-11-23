// Package oauth implements tether's small OAuth 2.1 authorization server:
// RFC 9728 resource metadata, RFC 8414 authorization-server metadata,
// RFC 7591 dynamic client registration, PKCE S256 authorization codes,
// refresh tokens, and bearer validation for /mcp.
package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAccessTokenTTL is seven days.
	DefaultAccessTokenTTL = 7 * 24 * time.Hour
	// DefaultRefreshTokenTTL is thirty days.
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
	// AuthorizationCodeTTL is five minutes.
	AuthorizationCodeTTL = 5 * time.Minute
)

// Error is an OAuth protocol error safe to expose to the client.
type Error struct {
	Code        string
	Description string
	Status      int
}

func (e *Error) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

func oauthErr(code, description string) *Error {
	return &Error{Code: code, Description: description, Status: 400}
}

// Client is a dynamically registered OAuth client.
type Client struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	CreatedAt               int64    `json:"created_at"`
}

// TokenRecord is persisted under a SHA-256 key of the opaque token.
type TokenRecord struct {
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type authCode struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Scope               string `json:"scope"`
	CreatedAt           int64  `json:"created_at"`
	ExpiresAt           int64  `json:"expires_at"`
}

type storeFile struct {
	Version       int                    `json:"version"`
	Clients       map[string]Client      `json:"clients"`
	AccessTokens  map[string]TokenRecord `json:"access_tokens"`
	RefreshTokens map[string]TokenRecord `json:"refresh_tokens"`
}

// Store owns oauth.json and the in-memory authorization-code table.
type Store struct {
	mu         sync.RWMutex
	path       string
	accessTTL  time.Duration
	refreshTTL time.Duration
	data       storeFile
	codes      map[string]authCode
	now        func() time.Time
}

// OpenStore loads or creates the OAuth state file at path.
func OpenStore(path string, accessTTL, refreshTTL time.Duration) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("absolute oauth path: %w", err)
	}
	if accessTTL <= 0 {
		accessTTL = DefaultAccessTokenTTL
	}
	if refreshTTL <= 0 {
		refreshTTL = DefaultRefreshTokenTTL
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	s := &Store{
		path:       abs,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		codes:      map[string]authCode{},
		now:        time.Now,
		data: storeFile{
			Version:       1,
			Clients:       map[string]Client{},
			AccessTokens:  map[string]TokenRecord{},
			RefreshTokens: map[string]TokenRecord{},
		},
	}
	raw, readErr := os.ReadFile(abs)
	switch {
	case readErr == nil:
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &s.data); err != nil {
				return nil, fmt.Errorf("parse oauth state %s: %w", abs, err)
			}
		}
	case os.IsNotExist(readErr):
		// Created below.
	default:
		return nil, fmt.Errorf("read oauth state %s: %w", abs, readErr)
	}
	s.normalizeLocked()
	s.mu.Lock()
	defer s.mu.Unlock()
	if readErr != nil {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Path returns the absolute oauth.json path.
func (s *Store) Path() string { return s.path }

// AccessTTL returns the configured access-token lifetime.
func (s *Store) AccessTTL() time.Duration { return s.accessTTL }

// RefreshTTL returns the configured refresh-token lifetime.
func (s *Store) RefreshTTL() time.Duration { return s.refreshTTL }

func (s *Store) normalizeLocked() {
	if s.data.Version == 0 {
		s.data.Version = 1
	}
	if s.data.Clients == nil {
		s.data.Clients = map[string]Client{}
	}
	if s.data.AccessTokens == nil {
		s.data.AccessTokens = map[string]TokenRecord{}
	}
	if s.data.RefreshTokens == nil {
		s.data.RefreshTokens = map[string]TokenRecord{}
	}
}

// RegisterClient implements RFC 7591 dynamic client registration.
func (s *Store) RegisterClient(redirectURIs []string, clientName string) (Client, error) {
	if len(redirectURIs) == 0 {
		return Client{}, oauthErr("invalid_redirect_uri", "redirect_uris is required and must not be empty")
	}
	if len(redirectURIs) > 10 {
		return Client{}, oauthErr("invalid_redirect_uri", "at most 10 redirect_uris are allowed")
	}
	clean := make([]string, 0, len(redirectURIs))
	for _, uri := range redirectURIs {
		if err := ValidateRedirectURI(uri); err != nil {
			return Client{}, oauthErr("invalid_redirect_uri", err.Error())
		}
		clean = append(clean, uri)
	}
	name := strings.TrimSpace(clientName)
	if name == "" {
		name = "MCP client"
	}
	name = truncateRunes(name, 120)
	clientID, err := randomToken("tether_client_", 16)
	if err != nil {
		return Client{}, err
	}
	client := Client{
		ClientID:                clientID,
		ClientName:              name,
		RedirectURIs:            clean,
		TokenEndpointAuthMethod: "none",
		CreatedAt:               s.now().Unix(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.data.Clients[clientID] = client
	if err := s.saveLocked(); err != nil {
		delete(s.data.Clients, clientID)
		return Client{}, err
	}
	return client, nil
}

// ValidateRedirectURI applies the redirect URI policy used by registration.
func ValidateRedirectURI(raw string) error {
	if raw == "" {
		return fmt.Errorf("redirect_uri must not be empty")
	}
	if len(raw) > 2000 {
		return fmt.Errorf("redirect_uri is too long")
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return fmt.Errorf("redirect_uri contains a control character")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("redirect_uri is not an absolute URI: %q", raw)
	}
	if u.Fragment != "" {
		return fmt.Errorf("redirect_uri must not contain a fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "javascript", "data", "file", "vbscript", "about", "blob":
		return fmt.Errorf("redirect_uri scheme %q is forbidden", scheme)
	case "https":
		if u.Host == "" {
			return fmt.Errorf("https redirect_uri requires a host")
		}
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return fmt.Errorf("http redirect_uri is only allowed for loopback addresses")
		}
		return nil
	default:
		if u.Host == "" && u.Opaque == "" && u.Path == "" {
			return fmt.Errorf("redirect_uri has no target")
		}
		return nil
	}
}

// GetClient returns a copy of a registered client.
func (s *Store) GetClient(clientID string) (Client, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	client, ok := s.data.Clients[clientID]
	if !ok {
		return Client{}, false
	}
	client.RedirectURIs = append([]string(nil), client.RedirectURIs...)
	return client, true
}

// IssueCode creates a one-time authorization code.
func (s *Store) IssueCode(clientID, redirectURI, codeChallenge, scope string) (string, error) {
	code, err := randomToken("tether_code_", 32)
	if err != nil {
		return "", err
	}
	now := s.now()
	if scope == "" {
		scope = "mcp"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.codes[hashSecret(code)] = authCode{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		Scope:               scope,
		CreatedAt:           now.Unix(),
		ExpiresAt:           now.Add(AuthorizationCodeTTL).Unix(),
	}
	return code, nil
}

// Tokens is the token-endpoint response payload.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// ExchangeCode validates an authorization code plus PKCE verifier and issues
// access/refresh tokens. The code is consumed only on success.
func (s *Store) ExchangeCode(code, clientID, redirectURI, verifier string) (Tokens, error) {
	if code == "" || verifier == "" {
		return Tokens{}, oauthErr("invalid_request", "code and code_verifier are required")
	}
	if clientID == "" {
		return Tokens{}, oauthErr("invalid_request", "client_id is required")
	}
	if redirectURI == "" {
		return Tokens{}, oauthErr("invalid_request", "redirect_uri is required")
	}
	key := hashSecret(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.codes[key]
	if !ok {
		return Tokens{}, oauthErr("invalid_grant", "authorization code is invalid, already used, or expired")
	}
	if record.ExpiresAt < s.now().Unix() {
		delete(s.codes, key)
		return Tokens{}, oauthErr("invalid_grant", "authorization code has expired")
	}
	if record.ClientID != clientID {
		return Tokens{}, oauthErr("invalid_grant", "client_id does not match the authorization code")
	}
	if record.RedirectURI != redirectURI {
		return Tokens{}, oauthErr("invalid_grant", "redirect_uri does not match the authorization code")
	}
	if record.CodeChallengeMethod != "S256" {
		return Tokens{}, oauthErr("invalid_grant", "unsupported PKCE method")
	}
	challenge := pkceS256(verifier)
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(record.CodeChallenge)) != 1 {
		return Tokens{}, oauthErr("invalid_grant", "PKCE code_verifier verification failed")
	}
	delete(s.codes, key)
	tokens, err := s.issueTokensLocked(record.ClientID, record.Scope)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.saveLocked(); err != nil {
		return Tokens{}, err
	}
	return tokens, nil
}

// Refresh rotates a refresh token and issues a fresh pair.
func (s *Store) Refresh(refreshToken, clientID string) (Tokens, error) {
	if refreshToken == "" {
		return Tokens{}, oauthErr("invalid_request", "refresh_token is required")
	}
	if clientID == "" {
		return Tokens{}, oauthErr("invalid_request", "client_id is required")
	}
	key := hashSecret(refreshToken)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	record, ok := s.data.RefreshTokens[key]
	if !ok {
		return Tokens{}, oauthErr("invalid_grant", "refresh_token is invalid or expired")
	}
	if record.ClientID != clientID {
		return Tokens{}, oauthErr("invalid_grant", "client_id does not match the refresh_token")
	}
	delete(s.data.RefreshTokens, key)
	tokens, err := s.issueTokensLocked(record.ClientID, record.Scope)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.saveLocked(); err != nil {
		return Tokens{}, err
	}
	return tokens, nil
}

// ValidateAccessToken returns the token record for a live bearer token.
func (s *Store) ValidateAccessToken(token string) (TokenRecord, bool) {
	if token == "" {
		return TokenRecord{}, false
	}
	s.mu.RLock()
	record, ok := s.data.AccessTokens[hashSecret(token)]
	s.mu.RUnlock()
	if !ok || record.ExpiresAt < s.now().Unix() {
		return TokenRecord{}, false
	}
	return record, true
}

func (s *Store) issueTokensLocked(clientID, scope string) (Tokens, error) {
	access, err := randomToken("tether_at_", 32)
	if err != nil {
		return Tokens{}, err
	}
	refresh, err := randomToken("tether_rt_", 32)
	if err != nil {
		return Tokens{}, err
	}
	if scope == "" {
		scope = "mcp"
	}
	now := s.now()
	s.data.AccessTokens[hashSecret(access)] = TokenRecord{
		ClientID:  clientID,
		Scope:     scope,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(s.accessTTL).Unix(),
	}
	s.data.RefreshTokens[hashSecret(refresh)] = TokenRecord{
		ClientID:  clientID,
		Scope:     scope,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(s.refreshTTL).Unix(),
	}
	return Tokens{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTTL / time.Second),
		RefreshToken: refresh,
		Scope:        scope,
	}, nil
}

func (s *Store) pruneLocked() {
	now := s.now().Unix()
	for key, code := range s.codes {
		if code.ExpiresAt < now {
			delete(s.codes, key)
		}
	}
	for key, token := range s.data.AccessTokens {
		if token.ExpiresAt < now {
			delete(s.data.AccessTokens, key)
		}
	}
	for key, token := range s.data.RefreshTokens {
		if token.ExpiresAt < now {
			delete(s.data.RefreshTokens, key)
		}
	}
}

// saveLocked writes oauth.json atomically via a 0600 temp file and rename.
func (s *Store) saveLocked() error {
	s.pruneLocked()
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal oauth state: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create oauth directory: %w", err)
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create oauth temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod oauth temp file: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write oauth temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync oauth temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close oauth temp file: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace oauth state: %w", err)
	}
	cleanup = false
	return nil
}

func randomToken(prefix string, nbytes int) (string, error) {
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return prefix + hex.EncodeToString(buf), nil
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// PKCES256 returns base64url-without-padding of SHA-256(verifier).
func PKCES256(verifier string) string {
	return pkceS256(verifier)
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func truncateRunes(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}
