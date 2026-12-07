package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/auth"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/mock_store"
	"github.com/tinode/chat/server/store/types"
)

const (
	testIssuer   = "https://idp.example.com"
	testAudience = "itango-app"
	testSub      = "google-oauth2|1087356421"
)

// idp is a miniature identity provider: RSA and EC keys, a JWKS endpoint
// and a token mint.
type idp struct {
	t        *testing.T
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	server   *httptest.Server
	jwksPath string
	jwksHits int
}

func newIdp(t *testing.T) *idp {
	t.Helper()
	p := &idp{t: t}
	var err error
	if p.rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if p.ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	p.jwksPath = "/.well-known/jwks.json"
	mux := http.NewServeMux()
	mux.HandleFunc(p.jwksPath, func(w http.ResponseWriter, r *http.Request) {
		p.jwksHits++
		if r.URL.Path != p.jwksPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"keys": p.jwks()})
	})
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not json"))
	})
	mux.HandleFunc("/empty", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"keys":[]}`))
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *idp) jwks() []map[string]string {
	pub := p.rsaKey.Public().(*rsa.PublicKey)
	e := big.NewInt(int64(pub.E)).Bytes()
	ec := &p.ecKey.PublicKey
	return []map[string]string{
		{"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256", "n": b64(pub.N.Bytes()), "e": b64(e)},
		{"kty": "EC", "kid": "ec-1", "use": "sig", "crv": "P-256", "x": b64(ec.X.Bytes()), "y": b64(ec.Y.Bytes())},
	}
}

// token mints a signed token. 'claims' overrides or adds claims.
func (p *idp) token(kid, alg string, claims map[string]any) string {
	p.t.Helper()
	head := map[string]any{"alg": alg, "kid": kid, "typ": "JWT"}
	now := time.Now()
	body := map[string]any{"iss": testIssuer, "sub": testSub, "aud": testAudience,
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "name": "Alice Example"}
	for k, v := range claims {
		if v == nil {
			delete(body, k)
			continue
		}
		body[k] = v
	}
	hb, _ := json.Marshal(head)
	bb, _ := json.Marshal(body)
	signed := b64(hb) + "." + b64(bb)
	var sig []byte
	digest := sha256.Sum256([]byte(signed))
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, p.rsaKey, crypto.SHA256, digest[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, p.ecKey, digest[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "none":
		sig = []byte{}
	default:
		p.t.Fatalf("unknown alg %s", alg)
	}
	return signed + "." + b64(sig)
}

// newAuth builds an authenticator backed by the provider and a mock user store.
func newAuth(t *testing.T, p *idp, configTweaks ...func(map[string]any)) (*authenticator, *mock_store.MockUsersPersistenceInterface) {
	t.Helper()
	cfg := map[string]any{"issuer": testIssuer, "audience": testAudience, "jwks_url": p.server.URL + p.jwksPath}
	for _, f := range configTweaks {
		f(cfg)
	}
	raw, _ := json.Marshal(cfg)
	ctrl := gomock.NewController(t)
	uu := mock_store.NewMockUsersPersistenceInterface(ctrl)
	store.Users = uu
	t.Cleanup(func() { store.Users = nil })
	a := &authenticator{}
	if err := a.Init(raw, "oidc"); err != nil {
		t.Fatal(err)
	}
	return a, uu
}

var validToken = func(p *idp) string { return p.token("rsa-1", "RS256", nil) }

func TestInit(t *testing.T) {
	p := newIdp(t)
	for name, cfg := range map[string]map[string]any{
		"no issuer":      {"audience": "a", "jwks_url": "u"},
		"no audience":    {"issuer": "i", "jwks_url": "u"},
		"bad algorithm":  {"issuer": "i", "audience": "a", "jwks_url": "u", "algorithms": []string{"HS256"}},
		"negative skew":  {"issuer": "i", "audience": "a", "jwks_url": "u", "clock_skew": -1},
		"malformed json": nil,
	} {
		raw, _ := json.Marshal(cfg)
		if cfg == nil {
			raw = []byte(`{"issuer":`)
		}
		if err := (&authenticator{}).Init(raw, "oidc"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if err := (&authenticator{}).Init([]byte(`{"issuer":"i","audience":"a","jwks_url":"u"}`), ""); err == nil {
		t.Error("blank name: expected an error")
	}
	// Defaults: jwks_url derived from the issuer.
	a, _ := newAuth(t, p, func(c map[string]any) { delete(c, "jwks_url") })
	if a.jwksURL != testIssuer+"/.well-known/jwks.json" || !a.algs["RS256"] || !a.algs["ES256"] || a.skew != time.Minute {
		t.Errorf("defaults not applied: %+v", a)
	}
}

func TestAuthenticate(t *testing.T) {
	p := newIdp(t)
	uid := types.Uid(123)
	loginFor(testIssuer, testSub)

	for _, tc := range []struct {
		name string
		kid  string
		alg  string
	}{
		{"RSA", "rsa-1", "RS256"}, {"EC", "ec-1", "ES256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, uu := newAuth(t, p)
			tok := p.token(tc.kid, tc.alg, nil)
			uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(uid, auth.LevelAuth, nil, time.Time{}, nil)
			rec, challenge, err := a.Authenticate([]byte(tok), "10.0.0.1")
			if err != nil || challenge != nil {
				t.Fatalf("unexpected error %v (challenge %v)", err, challenge)
			}
			if rec.Uid != uid || rec.AuthLevel != auth.LevelAuth ||
				rec.Features&auth.FeatureValidated == 0 || rec.Lifetime <= auth.Duration(55*time.Minute) {
				t.Errorf("wrong record %+v", rec)
			}
		})
	}
}

func TestAuthenticateRejects(t *testing.T) {
	p := newIdp(t)
	a, _ := newAuth(t, p)
	now := time.Now()
	other := newIdp(t) // a different provider's keys sign a token with our issuer
	for name, tok := range map[string]string{
		"expired":            p.token("rsa-1", "RS256", map[string]any{"exp": now.Add(-2 * time.Minute).Unix()}),
		"no exp":             p.token("rsa-1", "RS256", map[string]any{"exp": nil}),
		"not yet valid":      p.token("rsa-1", "RS256", map[string]any{"nbf": now.Add(time.Hour).Unix()}),
		"issued in future":   p.token("rsa-1", "RS256", map[string]any{"iat": now.Add(time.Hour).Unix()}),
		"wrong issuer":       p.token("rsa-1", "RS256", map[string]any{"iss": "https://evil.example.com"}),
		"wrong audience":     p.token("rsa-1", "RS256", map[string]any{"aud": "another-app"}),
		"no subject":         p.token("rsa-1", "RS256", map[string]any{"sub": nil}),
		"unknown kid":        p.token("rsa-9", "RS256", nil),
		"unsigned":           p.token("rsa-1", "none", nil),
		"alg not allowed":    hs256(p),
		"signed by stranger": other.token("rsa-1", "RS256", nil),
		"not a jwt":          "hello",
		"two parts":          "a.b",
		"garbage header":     "!!!.e30.A",
	} {
		if _, _, err := a.Authenticate([]byte(tok), ""); err == nil {
			t.Errorf("%s: expected the token to be rejected", name)
		}
	}
	// Tampered payload: valid signature over other claims.
	tok := validToken(p)
	parts := split(tok)
	payload, _ := b64urlDecode(parts[1])
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	claims["sub"] = "somebody-else"
	b, _ := json.Marshal(claims)
	if _, _, err := a.Authenticate([]byte(parts[0]+"."+b64(b)+"."+parts[2]), ""); err == nil {
		t.Error("tampered payload: expected the token to be rejected")
	}
}

// hs256 returns a syntactically valid token whose header asks for an algorithm
// this server does not accept.
func hs256(p *idp) string {
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "rsa-1"})
	bb, _ := json.Marshal(map[string]any{"iss": testIssuer, "sub": testSub, "aud": testAudience,
		"exp": time.Now().Add(time.Hour).Unix()})
	return b64(hb) + "." + b64(bb) + "." + b64(make([]byte, 32))
}

func split(tok string) []string {
	var out []string
	start := 0
	for i := 0; i < len(tok); i++ {
		if tok[i] == '.' {
			out = append(out, tok[start:i])
			start = i + 1
		}
	}
	return append(out, tok[start:])
}

func b64urlDecode(s string) ([]byte, error) { return b64url(s) }

func TestAuthenticateUnknownSubject(t *testing.T) {
	p := newIdp(t)
	a, uu := newAuth(t, p)
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).
		Return(types.ZeroUid, auth.LevelNone, nil, time.Time{}, nil)
	if _, _, err := a.Authenticate([]byte(validToken(p)), ""); err != types.ErrFailed {
		t.Errorf("valid token of an unknown subject: expected ErrFailed, got %v", err)
	}
}

func TestIsUniqueAndAddRecord(t *testing.T) {
	p := newIdp(t)
	a, uu := newAuth(t, p)
	uid := types.Uid(7)
	loginFor(testIssuer, testSub)

	tok := validToken(p)
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(types.ZeroUid, auth.LevelNone, nil, time.Time{}, nil)
	if uniq, err := a.IsUnique([]byte(tok), ""); err != nil || !uniq {
		t.Errorf("unknown subject must be unique, got %v %v", uniq, err)
	}

	digest := sha256.Sum256([]byte(tok))
	uu.EXPECT().AddAuthRecord(uid, auth.LevelAuth, "oidc", loginFor(testIssuer, testSub), []byte(hex.EncodeToString(digest[:])), gomock.Any()).Return(nil)
	rec, err := a.AddRecord(&auth.Rec{Uid: uid}, []byte(tok), "")
	if err != nil || rec.AuthLevel != auth.LevelAuth {
		t.Fatalf("AddRecord: %v %+v", err, rec)
	}

	// The same subject again: not unique any more.
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(uid, auth.LevelAuth, nil, time.Time{}, nil)
	if _, err := a.IsUnique([]byte(validToken(p)), ""); err != types.ErrDuplicate {
		t.Errorf("known subject: expected ErrDuplicate, got %v", err)
	}

	// An invalid token never reaches the store.
	if _, err := a.IsUnique([]byte("junk"), ""); err == nil {
		t.Error("invalid token must be rejected before any lookup")
	}
	uu.EXPECT().DelAuthRecords(uid, "oidc").Return(nil)
	if err := a.DelRecords(uid); err != nil {
		t.Error(err)
	}
}

func TestUnsupportedOperations(t *testing.T) {
	p := newIdp(t)
	a, _ := newAuth(t, p)
	if _, _, err := a.GenSecret(&auth.Rec{}); err == nil {
		t.Error("GenSecret must not be supported")
	}
	if _, err := a.UpdateRecord(&auth.Rec{}, nil, ""); err == nil {
		t.Error("UpdateRecord must not be supported")
	}
	if tags, _ := a.RestrictedTags(); len(tags) != 0 {
		t.Error("no restricted tags expected")
	}
	if a.AsTag("x") != "" || a.GetRealName() == "" || !a.IsInitialized() {
		t.Error("unexpected handler state")
	}
}

func TestJwksCacheAndRefetch(t *testing.T) {
	p := newIdp(t)
	a, uu := newAuth(t, p, func(c map[string]any) { c["jwks_cache"] = 3600 })
	loginFor(testIssuer, testSub)
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(types.Uid(1), auth.LevelAuth, nil, time.Time{}, nil).Times(2)
	// Two known-kid tokens: one fetch, served from the cache the second time.
	a.Authenticate([]byte(validToken(p)), "")
	a.Authenticate([]byte(validToken(p)), "")
	if p.jwksHits != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", p.jwksHits)
	}
	// An unknown kid triggers one forced refetch, then the token is rejected.
	if _, _, err := a.Authenticate([]byte(p.token("rsa-9", "RS256", nil)), ""); err == nil {
		t.Fatal("unknown kid must be rejected")
	}
	if p.jwksHits != 2 {
		t.Fatalf("expected a forced refetch, got %d fetches", p.jwksHits)
	}
}

func TestJwksEndpointFailures(t *testing.T) {
	p := newIdp(t)
	for name, path := range map[string]string{"malformed document": "/broken", "no keys": "/empty", "404": "/nope"} {
		a, _ := newAuth(t, p, func(c map[string]any) { c["jwks_url"] = p.server.URL + path })
		if _, _, err := a.Authenticate([]byte(validToken(p)), ""); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// Unreachable endpoint.
	a, _ := newAuth(t, p, func(c map[string]any) { c["jwks_url"] = "http://127.0.0.1:1/keys" })
	if _, _, err := a.Authenticate([]byte(validToken(p)), ""); err == nil {
		t.Error("unreachable JWKS endpoint: expected an error")
	}
}

// A key rotation at the provider: a new kid is served after the forced refetch.
func TestProviderKeyRotation(t *testing.T) {
	p := newIdp(t)
	a, uu := newAuth(t, p)
	loginFor(testIssuer, testSub)
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(types.Uid(1), auth.LevelAuth, nil, time.Time{}, nil)
	if _, _, err := a.Authenticate([]byte(validToken(p)), ""); err != nil {
		t.Fatal(err)
	}
	if p.jwksHits != 1 {
		t.Fatalf("expected 1 fetch, got %d", p.jwksHits)
	}
	// The provider now publishes the EC key under a new id only.
	mux := http.NewServeMux()
	mux.HandleFunc(p.jwksPath, func(w http.ResponseWriter, r *http.Request) {
		p.jwksHits++
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "EC", "kid": "ec-2", "crv": "P-256",
			"x": b64(p.ecKey.PublicKey.X.Bytes()), "y": b64(p.ecKey.PublicKey.Y.Bytes())}}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	a.jwksURL = srv.URL + p.jwksPath
	uu.EXPECT().GetAuthUniqueRecord("oidc", loginFor(testIssuer, testSub)).Return(types.Uid(1), auth.LevelAuth, nil, time.Time{}, nil)
	tok := p.token("ec-2", "ES256", nil)
	if _, _, err := a.Authenticate([]byte(tok), ""); err != nil {
		t.Fatalf("token signed with a rotated key must be accepted: %v", err)
	}
}

// A JWK without 'alg' is accepted for the algorithm matching its key type, and
// an EC key of the wrong curve is refused.
func TestKeyMatchingRules(t *testing.T) {
	p := newIdp(t)
	doc := jwksDoc{Keys: []jwk{
		{Kty: "RSA", Kid: "r"},
		{Kty: "EC", Kid: "e", Crv: "P-384"},
		{Kty: "EC", Kid: "ok", Crv: "P-256", Alg: "ES256"},
	}}
	if doc.find("RS256", "r") == nil || doc.find("ES256", "e") != nil || doc.find("ES256", "ok") == nil ||
		doc.find("RS256", "ok") != nil || doc.find("RS256", "missing") != nil {
		t.Error("unexpected key matching result")
	}
	_ = p
}

func TestAudienceForms(t *testing.T) {
	if !audienceHas(json.RawMessage(`"a"`), "a") || audienceHas(json.RawMessage(`"a"`), "b") ||
		!audienceHas(json.RawMessage(`["x","a"]`), "a") || audienceHas(json.RawMessage(`["x"]`), "a") ||
		audienceHas(json.RawMessage(`{"a":1}`), "a") {
		t.Error("unexpected audience matching result")
	}
}

func TestLoginFor(t *testing.T) {
	a := loginFor("https://accounts.google.com", "108735642189234567890")
	b := loginFor("https://accounts.google.com", "108735642189234567891")
	c := loginFor("https://other.example.com", "108735642189234567890")
	if len(a) != 25 || a[0] != 'o' {
		t.Errorf("login must leave room for the scheme prefix in a 32-character column: %q (%d)", a, len(a))
	}
	if a != loginFor("https://accounts.google.com", "108735642189234567890") || a == b || a == c {
		t.Error("login must be deterministic and distinct per issuer and subject")
	}
}
