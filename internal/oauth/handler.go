package oauth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	protectedResourcePath = "/.well-known/oauth-protected-resource"
	authServerPath        = "/.well-known/oauth-authorization-server"
	authorizePath         = "/oauth/authorize"
	tokenPath             = "/oauth/token"
	registerPath          = "/oauth/register"
	maxBodyBytes          = 1 << 20
	pendingAuthTTL        = 10 * time.Minute
)

// WorkspaceInfo is the small public view of a workspace shown on the consent
// page. It intentionally does not expose the absolute host path.
type WorkspaceInfo struct {
	Name        string
	Description string
	ReadOnly    bool
}

// Handler serves all OAuth discovery, registration, authorization, token and
// bearer-authentication endpoints.
type Handler struct {
	store      *Store
	publicURL  string
	workspaces func() []WorkspaceInfo

	pendingMu sync.Mutex
	pending   map[string]pendingAuth
	now       func() time.Time
}

type pendingAuth struct {
	Params    authorizeParams
	ExpiresAt time.Time
}

type authorizeParams struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
}

// NewHandler builds an OAuth HTTP handler. workspaces may be nil in tests.
func NewHandler(store *Store, publicURL string, workspaces func() []WorkspaceInfo) *Handler {
	if workspaces == nil {
		workspaces = func() []WorkspaceInfo { return nil }
	}
	return &Handler{
		store:      store,
		publicURL:  strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		workspaces: workspaces,
		pending:    map[string]pendingAuth{},
		now:        time.Now,
	}
}

// Register mounts every OAuth endpoint on mux. The caller is responsible for
// wrapping /mcp with RequireBearer.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc(protectedResourcePath, h.handleProtectedResource)
	mux.HandleFunc(protectedResourcePath+"/mcp", h.handleProtectedResource)
	mux.HandleFunc(authServerPath, h.handleAuthServerMetadata)
	mux.HandleFunc(authServerPath+"/mcp", h.handleAuthServerMetadata)
	mux.HandleFunc(registerPath, h.handleRegister)
	mux.HandleFunc(authorizePath, h.handleAuthorize)
	mux.HandleFunc(tokenPath, h.handleToken)
}

// RequireBearer protects a handler with a valid OAuth access token and emits
// the RFC 9728 WWW-Authenticate challenge on failure.
func (h *Handler) RequireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			h.unauthorized(w, r, "missing bearer token")
			return
		}
		if _, ok := h.store.ValidateAccessToken(token); !ok {
			h.unauthorized(w, r, "invalid or expired bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) unauthorized(w http.ResponseWriter, r *http.Request, detail string) {
	origin := BaseURL(r, h.publicURL)
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s%s"`, origin, protectedResourcePath))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"error":             "unauthorized",
		"error_description": detail,
	})
}

func bearerToken(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		return ""
	}
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return ""
	}
	return fields[1]
}

func (h *Handler) handleProtectedResource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	base := BaseURL(r, h.publicURL)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 base + "/mcp",
		"authorization_servers":    []string{base},
		"bearer_methods_supported": []string{"header"},
	})
}

func (h *Handler) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	base := BaseURL(r, h.publicURL)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + authorizePath,
		"token_endpoint":                        base + tokenPath,
		"registration_endpoint":                 base + registerPath,
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	payload, err := readPayload(r)
	if err != nil {
		writeOAuthError(w, oauthErr("invalid_request", err.Error()))
		return
	}
	redirectURIs := stringList(payload["redirect_uris"])
	clientName := stringValue(payload["client_name"])
	client, err := h.store.RegisterClient(redirectURIs, clientName)
	if err != nil {
		writeOAuthError(w, asOAuthError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  client.ClientID,
		"client_id_issued_at":        client.CreatedAt,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

func (h *Handler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.authorizePage(w, r)
	case http.MethodPost:
		h.authorizeDecision(w, r)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (h *Handler) authorizePage(w http.ResponseWriter, r *http.Request) {
	params, err := parseAuthorizeQuery(r.URL.Query())
	if err != nil {
		writeHTML(w, http.StatusBadRequest, renderErrorPage(err.Error()))
		return
	}
	client, ok := h.store.GetClient(params.ClientID)
	if !ok {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("unknown client_id"))
		return
	}
	if !containsString(client.RedirectURIs, params.RedirectURI) {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("redirect_uri is not registered for this client"))
		return
	}
	nonce, err := randomNonce()
	if err != nil {
		writeHTML(w, http.StatusInternalServerError, renderErrorPage("could not create an authorization nonce"))
		return
	}
	h.pendingMu.Lock()
	h.purgePendingLocked()
	h.pending[nonce] = pendingAuth{Params: params, ExpiresAt: h.now().Add(pendingAuthTTL)}
	h.pendingMu.Unlock()

	data := authorizePageData{
		ClientName:  client.ClientName,
		ClientID:    client.ClientID,
		RedirectURI: params.RedirectURI,
		State:       params.State,
		Nonce:       nonce,
		Workspaces:  h.workspaces(),
	}
	w.Header().Set("Cache-Control", "no-store")
	writeHTML(w, http.StatusOK, renderAuthorizePage(data))
}

func (h *Handler) authorizeDecision(w http.ResponseWriter, r *http.Request) {
	payload, err := readPayload(r)
	if err != nil {
		writeHTML(w, http.StatusBadRequest, renderErrorPage(err.Error()))
		return
	}
	nonce := stringValue(payload["nonce"])
	if nonce == "" {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("missing or expired CSRF nonce"))
		return
	}
	h.pendingMu.Lock()
	pending, ok := h.pending[nonce]
	delete(h.pending, nonce)
	h.pendingMu.Unlock()
	if !ok || h.now().After(pending.ExpiresAt) {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("authorization request expired; reopen the authorization link"))
		return
	}
	params := pending.Params
	client, ok := h.store.GetClient(params.ClientID)
	if !ok {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("unknown client_id"))
		return
	}
	if !containsString(client.RedirectURIs, params.RedirectURI) {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("redirect_uri is no longer registered"))
		return
	}
	if stringValue(payload["deny"]) != "" {
		redirectWithQuery(w, params.RedirectURI, map[string]string{
			"error": "access_denied",
			"state": params.State,
		})
		return
	}
	if !truthy(payload["allow"]) {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("the authorization decision was not submitted"))
		return
	}
	code, err := h.store.IssueCode(params.ClientID, params.RedirectURI, params.CodeChallenge, params.Scope)
	if err != nil {
		writeHTML(w, http.StatusInternalServerError, renderErrorPage("could not issue an authorization code"))
		return
	}
	redirectWithQuery(w, params.RedirectURI, map[string]string{
		"code":  code,
		"state": params.State,
	})
}

func (h *Handler) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	payload, err := readPayload(r)
	if err != nil {
		writeOAuthError(w, oauthErr("invalid_request", err.Error()))
		return
	}
	grantType := stringValue(payload["grant_type"])
	clientID := stringValue(payload["client_id"])
	if clientID == "" {
		clientID = basicClientID(r)
	}
	switch grantType {
	case "authorization_code":
		tokens, err := h.store.ExchangeCode(
			stringValue(payload["code"]),
			clientID,
			stringValue(payload["redirect_uri"]),
			stringValue(payload["code_verifier"]),
		)
		if err != nil {
			writeOAuthError(w, asOAuthError(err))
			return
		}
		writeTokens(w, tokens)
	case "refresh_token":
		tokens, err := h.store.Refresh(stringValue(payload["refresh_token"]), clientID)
		if err != nil {
			writeOAuthError(w, asOAuthError(err))
			return
		}
		writeTokens(w, tokens)
	default:
		writeOAuthError(w, oauthErr("unsupported_grant_type", "only authorization_code and refresh_token are supported"))
	}
}

func writeTokens(w http.ResponseWriter, tokens Tokens) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, tokens)
}

// BaseURL derives the externally visible origin for metadata URLs.
func BaseURL(r *http.Request, publicURL string) string {
	if v := strings.TrimRight(strings.TrimSpace(publicURL), "/"); v != "" {
		return v
	}
	proto := ""
	if v := firstHeaderValue(r.Header.Get("X-Forwarded-Proto")); v != "" {
		v = strings.ToLower(v)
		if v == "http" || v == "https" {
			proto = v
		}
	}
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := firstHeaderValue(r.Header.Get("X-Forwarded-Host"))
	if !validHost(host) {
		host = r.Host
	}
	if !validHost(host) {
		host = "127.0.0.1:8795"
	}
	return proto + "://" + host
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9._:\-\[\]]+$`)

func validHost(host string) bool {
	return host != "" && len(host) <= 255 && hostRE.MatchString(host) && !strings.ContainsAny(host, "\r\n ")
}

func firstHeaderValue(value string) string {
	if i := strings.IndexByte(value, ','); i >= 0 {
		value = value[:i]
	}
	return strings.TrimSpace(value)
}

func basicClientID(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(auth), "basic ") {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:]))
	if err != nil {
		return ""
	}
	id, _, _ := strings.Cut(string(raw), ":")
	decoded, err := url.QueryUnescape(id)
	if err != nil {
		return id
	}
	return decoded
}

func parseAuthorizeQuery(values url.Values) (authorizeParams, error) {
	params := authorizeParams{
		ResponseType:        values.Get("response_type"),
		ClientID:            values.Get("client_id"),
		RedirectURI:         values.Get("redirect_uri"),
		State:               values.Get("state"),
		CodeChallenge:       values.Get("code_challenge"),
		CodeChallengeMethod: strings.ToUpper(values.Get("code_challenge_method")),
		Scope:               values.Get("scope"),
	}
	if params.ResponseType != "code" {
		return params, fmt.Errorf("unsupported response_type (only code is supported)")
	}
	if params.ClientID == "" {
		return params, fmt.Errorf("client_id is required")
	}
	if params.RedirectURI == "" {
		return params, fmt.Errorf("redirect_uri is required")
	}
	if params.CodeChallenge == "" {
		return params, fmt.Errorf("code_challenge is required (PKCE S256)")
	}
	if params.CodeChallengeMethod != "S256" {
		return params, fmt.Errorf("code_challenge_method must be S256")
	}
	return params, nil
}

func readPayload(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("request body unreadable")
	}
	if len(raw) > maxBodyBytes {
		return nil, fmt.Errorf("request body too large")
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	trimmed := strings.TrimSpace(string(raw))
	if strings.Contains(contentType, "application/json") || strings.HasPrefix(trimmed, "{") {
		if trimmed == "" {
			return map[string]any{}, nil
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, fmt.Errorf("invalid JSON body")
		}
		if payload == nil {
			payload = map[string]any{}
		}
		return payload, nil
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid form body")
	}
	payload := make(map[string]any, len(form))
	for key, values := range form {
		if len(values) == 1 {
			payload[key] = values[0]
		} else {
			payload[key] = append([]string(nil), values...)
		}
	}
	return payload, nil
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	case []string:
		if len(value) > 0 {
			return value[0]
		}
	case []any:
		if len(value) > 0 {
			return stringValue(value[0])
		}
	case json.Number:
		return value.String()
	}
	return ""
}

func stringList(v any) []string {
	switch value := v.(type) {
	case string:
		if value == "" {
			return nil
		}
		return []string{value}
	case []string:
		return append([]string(nil), value...)
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func truthy(v any) bool {
	switch value := v.(type) {
	case bool:
		return value
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "on":
			return true
		}
	case float64:
		return value != 0
	}
	return false
}

func randomNonce() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (h *Handler) purgePendingLocked() {
	now := h.now()
	for key, item := range h.pending {
		if now.After(item.ExpiresAt) {
			delete(h.pending, key)
		}
	}
}

func redirectWithQuery(w http.ResponseWriter, target string, values map[string]string) {
	u, err := url.Parse(target)
	if err != nil {
		writeHTML(w, http.StatusBadRequest, renderErrorPage("invalid redirect_uri"))
		return
	}
	query := u.Query()
	for key, value := range values {
		if value != "" {
			query.Set(key, value)
		}
	}
	u.RawQuery = query.Encode()
	u.Fragment = ""
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", u.String())
	w.WriteHeader(http.StatusFound)
}

func containsString(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}

func asOAuthError(err error) *Error {
	if typed, ok := err.(*Error); ok {
		return typed
	}
	return oauthErr("server_error", err.Error())
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func writeOAuthError(w http.ResponseWriter, err *Error) {
	status := err.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, map[string]any{
		"error":             err.Code,
		"error_description": err.Description,
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// ---------------------------------------------------------------------------
// Consent page
// ---------------------------------------------------------------------------

type authorizePageData struct {
	ClientName  string
	ClientID    string
	RedirectURI string
	State       string
	Nonce       string
	Workspaces  []WorkspaceInfo
}

var authorizeTemplate = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>tether · Authorize MCP access</title>
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
       background: radial-gradient(1200px 600px at 20% 0%, #16233a 0%, #0a0f18 55%, #070a10 100%);
       color: #e6edf7; font: 14px/1.55 "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; padding: 24px; }
.card { width: 100%; max-width: 560px; background: #111827; border: 1px solid #243044;
        border-radius: 18px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,.55); }
.brand { font-weight: 700; letter-spacing: .16em; font-size: 12px; color: #7dd3fc; text-transform: uppercase; }
h1 { font-size: 22px; margin: 10px 0 6px; }
p { margin: 10px 0; color: #c3cfdf; }
code { font-size: 12px; word-break: break-all; background: #0b1220; border: 1px solid #243044;
       padding: 2px 6px; border-radius: 6px; color: #a5f3fc; }
dl { display: grid; grid-template-columns: 120px 1fr; gap: 8px 12px; margin: 18px 0; }
dt { color: #8b9bb4; }
dd { margin: 0; overflow-wrap: anywhere; }
.workspaces { margin: 16px 0 6px; padding: 12px 14px; background: #0b1220; border: 1px solid #243044;
              border-radius: 12px; }
.workspaces h2 { font-size: 12px; text-transform: uppercase; letter-spacing: .12em; color: #8b9bb4; margin: 0 0 8px; }
.workspaces ul { margin: 0; padding-left: 18px; }
.workspaces li { margin: 5px 0; }
.ro { color: #fbbf24; font-size: 11px; margin-left: 6px; }
.actions { display: flex; gap: 10px; margin-top: 20px; }
button { flex: 1; padding: 12px 14px; border-radius: 10px; border: 1px solid transparent;
         font: inherit; font-weight: 600; cursor: pointer; }
.allow { background: linear-gradient(135deg, #2563eb, #7c3aed); color: white; }
.deny { background: #1b2433; border-color: #334155; color: #cbd5e1; }
button:hover { filter: brightness(1.08); }
.hint { font-size: 12px; color: #7f8da5; margin-top: 16px; }
</style>
</head>
<body>
<main class="card">
  <div class="brand">tether · local agent harness</div>
  <h1>Authorize MCP access</h1>
  <p><strong>{{.ClientName}}</strong> is requesting access to this machine through tether.</p>
  <dl>
    <dt>Client</dt><dd><strong>{{.ClientName}}</strong></dd>
    <dt>Client ID</dt><dd><code>{{.ClientID}}</code></dd>
    <dt>Redirect URI</dt><dd><code>{{.RedirectURI}}</code></dd>
    {{if .State}}<dt>State</dt><dd><code>{{.State}}</code></dd>{{end}}
  </dl>
  <section class="workspaces">
    <h2>Workspaces exposed</h2>
    {{if .Workspaces}}<ul>
      {{range .Workspaces}}<li><code>{{.Name}}</code>{{if .Description}} — {{.Description}}{{end}}{{if .ReadOnly}}<span class="ro">read-only</span>{{end}}</li>{{end}}
    </ul>{{else}}<p>No workspaces configured.</p>{{end}}
  </section>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="nonce" value="{{.Nonce}}">
    <div class="actions">
      <button class="allow" type="submit" name="allow" value="1">Allow access</button>
      <button class="deny" type="submit" name="deny" value="1">Deny</button>
    </div>
  </form>
  <p class="hint">Only approve clients you recognize. The authorization code is single-use and expires in 5 minutes.
     This page uses a one-time CSRF nonce and does not ask for any password.</p>
</main>
</body>
</html>
`))

func renderAuthorizePage(data authorizePageData) string {
	var b strings.Builder
	if err := authorizeTemplate.Execute(&b, data); err != nil {
		return renderErrorPage("could not render authorization page")
	}
	return b.String()
}

func renderErrorPage(message string) string {
	escaped := template.HTMLEscapeString(message)
	return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark">
<title>tether · Authorization error</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0f18;
color:#e6edf7;font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif;padding:24px}
.card{max-width:520px;width:100%;background:#111827;border:1px solid #243044;border-radius:16px;padding:28px}
h1{font-size:20px;margin:0 0 10px}.brand{color:#7dd3fc;font-size:12px;letter-spacing:.16em;text-transform:uppercase}
p{color:#c3cfdf}code{color:#fca5a5}</style></head>
<body><main class="card"><div class="brand">tether</div><h1>Authorization request failed</h1>
<p><code>` + escaped + `</code></p><p>Return to your MCP client and start the connection again.</p></main></body></html>`
}
