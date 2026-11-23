package oauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type testEnv struct {
	store *Store
	h     *Handler
	srv   *httptest.Server
	path  string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "oauth.json")
	store, err := OpenStore(path, time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	h := NewHandler(store, "", func() []WorkspaceInfo {
		return []WorkspaceInfo{{Name: "main", Description: "main workspace"}, {Name: "ro", ReadOnly: true}}
	})
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &testEnv{store: store, h: h, srv: srv, path: path}
}

func TestDiscoveryMetadata(t *testing.T) {
	env := newTestEnv(t)
	for _, suffix := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		resp, err := http.Get(env.srv.URL + suffix)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || body["resource"] != env.srv.URL+"/mcp" {
			t.Fatalf("%s => %d %+v", suffix, resp.StatusCode, body)
		}
		if servers, _ := body["authorization_servers"].([]any); len(servers) != 1 || servers[0] != env.srv.URL {
			t.Fatalf("authorization_servers = %+v", body["authorization_servers"])
		}
	}
	resp, err := http.Get(env.srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var meta map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta["issuer"] != env.srv.URL || meta["authorization_endpoint"] != env.srv.URL+"/oauth/authorize" {
		t.Fatalf("unexpected AS metadata: %+v", meta)
	}
	methods, _ := meta["code_challenge_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("PKCE methods = %+v", meta["code_challenge_methods_supported"])
	}
}

func TestDiscoveryUsesForwardedHeaders(t *testing.T) {
	env := newTestEnv(t)
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/.well-known/oauth-protected-resource", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "tunnel.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["resource"] != "https://tunnel.example.com/mcp" {
		t.Fatalf("resource = %v", body["resource"])
	}
}

func TestDynamicClientRegistration(t *testing.T) {
	env := newTestEnv(t)
	client := registerClient(t, env.srv.URL, "http://127.0.0.1:7777/callback", "Test MCP Client")
	if !strings.HasPrefix(client.ClientID, "tether_client_") {
		t.Fatalf("client_id = %s", client.ClientID)
	}
	if len(client.RedirectURIs) != 1 || client.TokenEndpointAuthMethod != "none" {
		t.Fatalf("client = %+v", client)
	}
	raw, err := os.ReadFile(env.path)
	if err != nil {
		t.Fatalf("oauth.json was not persisted: %v", err)
	}
	if !strings.Contains(string(raw), client.ClientID) {
		t.Fatal("oauth.json does not contain client_id")
	}
	// Invalid registration.
	resp, err := http.Post(env.srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty redirect_uris status = %d", resp.StatusCode)
	}
	// Dangerous redirect scheme.
	resp2, err := http.Post(env.srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"redirect_uris":["javascript:alert(1)"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("javascript redirect status = %d", resp2.StatusCode)
	}
}

func TestPKCEFlowRefreshAndPersistence(t *testing.T) {
	env := newTestEnv(t)
	client := registerClient(t, env.srv.URL, "http://127.0.0.1:7777/callback", "Flow Client")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
	challenge := PKCES256(verifier)
	code := authorize(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", challenge, "state-123")
	if !strings.HasPrefix(code, "tether_code_") {
		t.Fatalf("code = %s", code)
	}
	tokens := exchangeCode(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", code, verifier)
	if !strings.HasPrefix(tokens.AccessToken, "tether_at_") || !strings.HasPrefix(tokens.RefreshToken, "tether_rt_") {
		t.Fatalf("tokens = %+v", tokens)
	}
	if tokens.ExpiresIn != 3600 || tokens.TokenType != "Bearer" {
		t.Fatalf("token metadata = %+v", tokens)
	}
	// Reusing the code must fail.
	if status, _ := exchangeCodeRaw(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", code, verifier); status != http.StatusBadRequest {
		t.Fatalf("reused code status = %d", status)
	}
	// Refresh rotates the refresh token.
	refreshed := refreshToken(t, env.srv.URL, client.ClientID, tokens.RefreshToken)
	if refreshed.AccessToken == tokens.AccessToken || refreshed.RefreshToken == tokens.RefreshToken {
		t.Fatal("refresh token rotation did not produce new tokens")
	}
	if status, _ := refreshTokenRaw(t, env.srv.URL, client.ClientID, tokens.RefreshToken); status != http.StatusBadRequest {
		t.Fatalf("old refresh token status = %d", status)
	}
	// New store instance must load the same client and live access token.
	reopened, err := OpenStore(env.path, time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if _, ok := reopened.GetClient(client.ClientID); !ok {
		t.Fatal("client did not survive restart")
	}
	if _, ok := reopened.ValidateAccessToken(refreshed.AccessToken); !ok {
		t.Fatal("access token did not survive restart")
	}
	if _, ok := reopened.ValidateAccessToken("bogus"); ok {
		t.Fatal("bogus token validated")
	}
}

func TestPKCEFailureAndNonceOneTime(t *testing.T) {
	env := newTestEnv(t)
	client := registerClient(t, env.srv.URL, "http://127.0.0.1:7777/callback", "PKCE Client")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
	challenge := PKCES256(verifier)
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {client.ClientID},
		"redirect_uri":          {"http://127.0.0.1:7777/callback"},
		"state":                 {"state-abc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"mcp"},
	}
	resp, err := http.Get(env.srv.URL + "/oauth/authorize?" + params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize page status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(page), "PKCE Client") || !strings.Contains(string(page), "read-only") {
		t.Fatal("authorize page is missing client/workspace details")
	}
	if strings.Contains(strings.ToLower(string(page)), "passphrase") {
		t.Fatal("authorize page still asks for a passphrase")
	}
	nonce := extractNonce(t, string(page))
	form := url.Values{"nonce": {nonce}, "allow": {"1"}}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	postResp, err := noRedirect.PostForm(env.srv.URL+"/oauth/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	location := postResp.Header.Get("Location")
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize POST status = %d", postResp.StatusCode)
	}
	redirect, _ := url.Parse(location)
	code := redirect.Query().Get("code")
	if code == "" || redirect.Query().Get("state") != "state-abc" {
		t.Fatalf("redirect = %s", location)
	}
	// The CSRF nonce is single-use.
	postResp2, err := noRedirect.PostForm(env.srv.URL+"/oauth/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	postResp2.Body.Close()
	if postResp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("reused nonce status = %d", postResp2.StatusCode)
	}
	// Wrong verifier fails without consuming the code, then the correct one works.
	if status, _ := exchangeCodeRaw(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", code, "wrong-verifier-value"); status != http.StatusBadRequest {
		t.Fatalf("wrong verifier status = %d", status)
	}
	tokens := exchangeCode(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", code, verifier)
	if tokens.AccessToken == "" {
		t.Fatal("correct verifier did not issue tokens")
	}
}

func TestBearerMiddleware(t *testing.T) {
	env := newTestEnv(t)
	client := registerClient(t, env.srv.URL, "http://127.0.0.1:7777/callback", "Bearer Client")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
	code := authorize(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", PKCES256(verifier), "")
	tokens := exchangeCode(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", code, verifier)

	mux := http.NewServeMux()
	protected := env.h.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	mux.Handle("/mcp", protected)
	protectedSrv := httptest.NewServer(mux)
	defer protectedSrv.Close()

	resp, err := http.Post(protectedSrv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", resp.StatusCode)
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	want := `Bearer resource_metadata="` + protectedSrv.URL + `/.well-known/oauth-protected-resource"`
	if challenge != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", challenge, want)
	}
	req, _ := http.NewRequest(http.MethodPost, protectedSrv.URL+"/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated status = %d", authResp.StatusCode)
	}
}

func TestAuthorizeRejectsUnknownClientAndBadPKCE(t *testing.T) {
	env := newTestEnv(t)
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {"missing"},
		"redirect_uri":          {"http://127.0.0.1:7777/callback"},
		"code_challenge":        {"abc"},
		"code_challenge_method": {"S256"},
	}
	resp, err := http.Get(env.srv.URL + "/oauth/authorize?" + params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown client status = %d", resp.StatusCode)
	}
	params.Set("client_id", "whatever")
	params.Set("code_challenge_method", "plain")
	resp2, err := http.Get(env.srv.URL + "/oauth/authorize?" + params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("plain PKCE status = %d", resp2.StatusCode)
	}
}

func TestTokenEndpointAcceptsJSON(t *testing.T) {
	env := newTestEnv(t)
	client := registerClient(t, env.srv.URL, "http://127.0.0.1:7777/callback", "JSON Client")
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc"
	code := authorize(t, env.srv.URL, client.ClientID, "http://127.0.0.1:7777/callback", PKCES256(verifier), "")
	payload, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"client_id":     client.ClientID,
		"redirect_uri":  "http://127.0.0.1:7777/callback",
		"code_verifier": verifier,
	})
	resp, err := http.Post(env.srv.URL+"/oauth/token", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("JSON token status = %d: %s", resp.StatusCode, body)
	}
	var tokens Tokens
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" {
		t.Fatal("no access token")
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

type registeredClient struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func registerClient(t *testing.T, baseURL, redirectURI, name string) registeredClient {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"redirect_uris": []string{redirectURI},
		"client_name":   name,
	})
	resp, err := http.Post(baseURL+"/oauth/register", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("register status = %d: %s", resp.StatusCode, data)
	}
	var client registeredClient
	if err := json.NewDecoder(resp.Body).Decode(&client); err != nil {
		t.Fatal(err)
	}
	return client
}

func authorize(t *testing.T, baseURL, clientID, redirectURI, challenge, state string) string {
	t.Helper()
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"mcp"},
	}
	resp, err := http.Get(baseURL + "/oauth/authorize?" + params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize GET status = %d: %s", resp.StatusCode, page)
	}
	nonce := extractNonce(t, string(page))
	form := url.Values{"nonce": {nonce}, "allow": {"1"}}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	postResp, err := noRedirect.PostForm(baseURL+"/oauth/authorize", form)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize POST status = %d", postResp.StatusCode)
	}
	location, err := url.Parse(postResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if state != "" && location.Query().Get("state") != state {
		t.Fatalf("state was not preserved: %s", postResp.Header.Get("Location"))
	}
	code := location.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in redirect: %s", postResp.Header.Get("Location"))
	}
	return code
}

func exchangeCode(t *testing.T, baseURL, clientID, redirectURI, code, verifier string) Tokens {
	t.Helper()
	status, body := exchangeCodeRaw(t, baseURL, clientID, redirectURI, code, verifier)
	if status != http.StatusOK {
		t.Fatalf("token exchange status = %d: %s", status, body)
	}
	var tokens Tokens
	if err := json.Unmarshal(body, &tokens); err != nil {
		t.Fatal(err)
	}
	return tokens
}

func exchangeCodeRaw(t *testing.T, baseURL, clientID, redirectURI, code, verifier string) (int, []byte) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	resp, err := http.PostForm(baseURL+"/oauth/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func refreshToken(t *testing.T, baseURL, clientID, refresh string) Tokens {
	t.Helper()
	status, body := refreshTokenRaw(t, baseURL, clientID, refresh)
	if status != http.StatusOK {
		t.Fatalf("refresh status = %d: %s", status, body)
	}
	var tokens Tokens
	if err := json.Unmarshal(body, &tokens); err != nil {
		t.Fatal(err)
	}
	return tokens
}

func refreshTokenRaw(t *testing.T, baseURL, clientID, refresh string) (int, []byte) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {clientID},
	}
	resp, err := http.PostForm(baseURL+"/oauth/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

var nonceRE = regexp.MustCompile(`name="nonce" value="([0-9a-f]+)"`)

func extractNonce(t *testing.T, page string) string {
	t.Helper()
	match := nonceRE.FindStringSubmatch(page)
	if len(match) != 2 {
		t.Fatalf("could not find CSRF nonce in page")
	}
	return match[1]
}
