package sbharness

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/server/config"
	mgmt "github.com/netbirdio/netbird/management/server"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

// NBH_SSO: a minimal OIDC provider that management advertises for both the
// PKCE and the device flow (mirroring the fake IdP of the fork's
// client/embed/login_test.go). Management accepts the JWTs it issues as the
// account's regular user, like testJWT.
const (
	ssoClientID = "nbh-client"
	ssoAudience = "nbh-audience"
	ssoSubject  = "nbh-sso-user"
)

type fakeIdP struct {
	url string
	key *rsa.PrivateKey

	access  sync.Mutex
	codes   map[string]pkceGrant
	devices map[string]*deviceGrant
	issued  map[string]bool
}

type pkceGrant struct {
	challenge   string
	redirectURI string
}

type deviceGrant struct {
	userCode string
	approved bool
}

// passThroughFlowValidator answers ValidateFlowResponse, which
// mgmt.MockIntegratedValidator leaves unimplemented (it panics), with the PKCE
// flow unchanged, as in the fork's client/embed tests.
type passThroughFlowValidator struct {
	mgmt.MockIntegratedValidator
}

func (passThroughFlowValidator) ValidateFlowResponse(_ context.Context, _ string, flow *mgmtProto.PKCEAuthorizationFlow) *mgmtProto.PKCEAuthorizationFlow {
	return flow
}

// ssoIdP is set in TestServe with NBH_SSO, before management starts.
var ssoIdP *fakeIdP

func startFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	idp := &fakeIdP{
		key:     key,
		codes:   map[string]pkceGrant{},
		devices: map[string]*deviceGrant{},
		issued:  map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", idp.authorize)
	mux.HandleFunc("/token", idp.token)
	mux.HandleFunc("/device/authorize", idp.deviceAuthorize)
	mux.HandleFunc("/device", idp.deviceVerify)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	idp.url = "http://" + listener.Addr().String()
	return idp
}

// configure makes management advertise the IdP's PKCE flow, redirecting to
// http://localhost:<redirectPort>/, and its device flow.
func (f *fakeIdP) configure(cfg *config.Config, redirectPort int) {
	cfg.PKCEAuthorizationFlow = &config.PKCEAuthorizationFlow{ProviderConfig: config.ProviderConfig{
		ClientID:              ssoClientID,
		Audience:              ssoAudience,
		AuthorizationEndpoint: f.url + "/authorize",
		TokenEndpoint:         f.url + "/token",
		Scope:                 "openid email",
		RedirectURLs:          []string{fmt.Sprintf("http://localhost:%d/", redirectPort)},
	}}
	cfg.DeviceAuthorizationFlow = &config.DeviceAuthorizationFlow{Provider: "hosted", ProviderConfig: config.ProviderConfig{
		ClientID:           ssoClientID,
		Audience:           ssoAudience,
		DeviceAuthEndpoint: f.url + "/device/authorize",
		TokenEndpoint:      f.url + "/token",
		Scope:              "openid email",
	}}
}

// accepts reports whether token is a JWT this IdP issued.
func (f *fakeIdP) accepts(token string) bool {
	if f == nil {
		return false
	}
	f.access.Lock()
	defer f.access.Unlock()
	return f.issued[token]
}

func randomString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *fakeIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	if q.Get("response_type") != "code" || q.Get("client_id") != ssoClientID ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("state") == "" || redirectURI == "" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	code := randomString()
	f.access.Lock()
	f.codes[code] = pkceGrant{challenge: q.Get("code_challenge"), redirectURI: redirectURI}
	f.access.Unlock()
	targetQuery := target.Query()
	targetQuery.Set("code", code)
	targetQuery.Set("state", q.Get("state"))
	target.RawQuery = targetQuery.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request")
		return
	}
	clientID := r.PostForm.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok {
		clientID, _ = url.QueryUnescape(user)
	}
	if clientID != ssoClientID {
		writeOAuthError(w, "invalid_client")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		f.access.Lock()
		grant, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.access.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || grant.redirectURI != r.PostForm.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge {
			writeOAuthError(w, "invalid_grant")
			return
		}
	case "urn:ietf:params:oauth:grant-type:device_code":
		f.access.Lock()
		grant, ok := f.devices[r.PostForm.Get("device_code")]
		approved := ok && grant.approved
		f.access.Unlock()
		if !ok {
			writeOAuthError(w, "invalid_grant")
			return
		}
		if !approved {
			writeOAuthError(w, "authorization_pending")
			return
		}
	default:
		writeOAuthError(w, "unsupported_grant_type")
		return
	}
	accessToken, err := f.signToken()
	if err != nil {
		writeOAuthError(w, "server_error")
		return
	}
	idToken, err := f.signToken()
	if err != nil {
		writeOAuthError(w, "server_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": accessToken,
		"id_token":     idToken,
		"token_type":   "Bearer",
		"expires_in":   300,
	})
}

func writeOAuthError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": code})
}

func (f *fakeIdP) deviceAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != ssoClientID {
		writeOAuthError(w, "invalid_client")
		return
	}
	deviceCode := randomString()
	userCode := strings.ToUpper(randomString()[:8])
	f.access.Lock()
	f.devices[deviceCode] = &deviceGrant{userCode: userCode}
	f.access.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          f.url + "/device",
		"verification_uri_complete": f.url + "/device?user_code=" + userCode,
		"expires_in":                120,
		"interval":                  1,
	})
}

// deviceVerify plays the user on the verification page: opening it with the
// user code approves that device grant.
func (f *fakeIdP) deviceVerify(w http.ResponseWriter, r *http.Request) {
	userCode := r.URL.Query().Get("user_code")
	f.access.Lock()
	defer f.access.Unlock()
	for _, grant := range f.devices {
		if userCode != "" && grant.userCode == userCode {
			grant.approved = true
			_, _ = w.Write([]byte("approved"))
			return
		}
	}
	http.Error(w, "unknown user code", http.StatusNotFound)
}

func (f *fakeIdP) signToken() (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": f.url,
		"sub": ssoSubject,
		"aud": ssoAudience,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": randomString(),
	})
	signed, err := token.SignedString(f.key)
	if err != nil {
		return "", err
	}
	f.access.Lock()
	f.issued[signed] = true
	f.access.Unlock()
	return signed, nil
}
