// Package oidc authenticates users by an ID token issued by an external OpenID
// Connect provider (any JWT issuer with a published JWKS document works).
//
// The client obtains the token from the provider itself and presents it:
//
//	{acc user="new" scheme="oidc" secret=<token> login=true desc={...}}   // first time
//	{login scheme="oidc" secret=<token>}                                  // afterwards
//
// The server verifies the signature offline against the provider's JWKS and
// checks issuer, audience and validity period. The account is bound to the
// provider's (issuer, subject) pair, stored as the unique login of an ordinary
// auth record, so the same person always maps to the same account. Session
// tokens for later logins are issued by the "token" scheme as usual.
package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tinode/chat/server/auth"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/types"
)

type authenticator struct {
	name     string
	issuer   string
	audience string
	jwksURL  string
	algs     map[string]bool
	skew     time.Duration

	client *http.Client

	mu        sync.Mutex
	jwks      jwksDoc
	fetchedAt time.Time
	ttl       time.Duration
}

type configType struct {
	// Required: the expected "iss" claim. Also the prefix of the stored login.
	Issuer string `json:"issuer"`
	// Required: the token must list it in "aud".
	Audience string `json:"audience"`
	// Where to fetch the signing keys. Default: <issuer>/.well-known/jwks.json.
	JwksURL string `json:"jwks_url"`
	// Allowed signature algorithms. Default: RS256 and ES256.
	Algorithms []string `json:"algorithms"`
	// Accepted clock skew in seconds. Default: 60.
	ClockSkew int `json:"clock_skew"`
	// How long a fetched JWKS document is reused, in seconds. Default: 3600.
	JwksCache int `json:"jwks_cache"`
}

var defaultAlgorithms = []string{"RS256", "ES256"}

func (a *authenticator) Init(jsonconf json.RawMessage, name string) error {
	if name == "" {
		return errors.New("auth_oidc: authenticator name cannot be blank")
	}
	if a.name != "" {
		return errors.New("auth_oidc: already initialized as " + a.name)
	}
	var config configType
	if err := json.Unmarshal(jsonconf, &config); err != nil {
		return errors.New("auth_oidc: failed to parse config: " + err.Error())
	}
	config.Issuer = strings.TrimSuffix(strings.TrimSpace(config.Issuer), "/")
	if config.Issuer == "" {
		return errors.New("auth_oidc: issuer is required")
	}
	if config.Audience == "" {
		return errors.New("auth_oidc: audience is required")
	}
	if config.JwksURL == "" {
		config.JwksURL = config.Issuer + "/.well-known/jwks.json"
	}
	algs := config.Algorithms
	if len(algs) == 0 {
		algs = defaultAlgorithms
	}
	a.algs = map[string]bool{}
	for _, alg := range algs {
		if alg != "RS256" && alg != "ES256" {
			return fmt.Errorf("auth_oidc: unsupported algorithm %q", alg)
		}
		a.algs[alg] = true
	}
	if config.ClockSkew < 0 {
		return errors.New("auth_oidc: clock_skew must not be negative")
	}
	if config.ClockSkew == 0 {
		config.ClockSkew = 60
	}
	if config.JwksCache <= 0 {
		config.JwksCache = 3600
	}

	a.name = name
	a.issuer = config.Issuer
	a.audience = config.Audience
	a.jwksURL = config.JwksURL
	a.skew = time.Duration(config.ClockSkew) * time.Second
	a.ttl = time.Duration(config.JwksCache) * time.Second
	a.client = &http.Client{Timeout: 10 * time.Second}
	return nil
}

func (a *authenticator) IsInitialized() bool { return a.name != "" }

// loginFor returns the stored unique login of the token's subject: a digest
// of (issuer, subject). The stored name is "<scheme>:<login>" in a 32-character
// column, and issuers and subjects are longer than that; 12 bytes of SHA-256
// (96 bits) leave no realistic chance of a collision.
func loginFor(issuer, sub string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + sub))
	return "o" + hex.EncodeToString(sum[:12])
}

// subject validates the token and returns its subject claim and expiry.
func (a *authenticator) subject(secret []byte) (string, time.Time, error) {
	return a.validate(string(secret))
}

func (a *authenticator) AddRecord(rec *auth.Rec, secret []byte, remoteAddr string) (*auth.Rec, error) {
	sub, _, err := a.subject(secret)
	if err != nil {
		return nil, err
	}
	authLevel := rec.AuthLevel
	if authLevel == auth.LevelNone {
		authLevel = auth.LevelAuth
	}
	// The token itself is of no use once validated; keep only its digest. The
	// column is text (basic stores a bcrypt string there), hence hex.
	// The record has no expiry: the provider decides for how long a token is good.
	digest := sha256.Sum256(secret)
	stored := []byte(hex.EncodeToString(digest[:]))
	if err := store.Users.AddAuthRecord(rec.Uid, authLevel, a.name, loginFor(a.issuer, sub), stored, time.Time{}); err != nil {
		return nil, err
	}
	rec.AuthLevel = authLevel
	return rec, nil
}

func (a *authenticator) UpdateRecord(rec *auth.Rec, secret []byte, remoteAddr string) (*auth.Rec, error) {
	// The identity lives with the provider; there is nothing to update here.
	return nil, types.ErrUnsupported
}

func (a *authenticator) Authenticate(secret []byte, remoteAddr string) (*auth.Rec, []byte, error) {
	sub, exp, err := a.subject(secret)
	if err != nil {
		return nil, nil, err
	}
	uid, authLvl, _, _, err := store.Users.GetAuthUniqueRecord(a.name, loginFor(a.issuer, sub))
	if err != nil {
		return nil, nil, err
	}
	if uid.IsZero() {
		// Valid token, but nobody has signed up with it.
		return nil, nil, types.ErrFailed
	}
	return &auth.Rec{
		Uid:       uid,
		AuthLevel: authLvl,
		Lifetime:  auth.Duration(time.Until(exp)),
		Features:  auth.FeatureValidated,
		State:     types.StateUndefined,
	}, nil, nil
}

func (a *authenticator) IsUnique(secret []byte, remoteAddr string) (bool, error) {
	sub, _, err := a.subject(secret)
	if err != nil {
		return false, err
	}
	uid, _, _, _, err := store.Users.GetAuthUniqueRecord(a.name, loginFor(a.issuer, sub))
	if err != nil {
		return false, err
	}
	if uid.IsZero() {
		return true, nil
	}
	return false, types.ErrDuplicate
}

// GenSecret is not supported: sessions are authenticated with the "token" scheme.
func (a *authenticator) GenSecret(rec *auth.Rec) ([]byte, time.Time, error) {
	return nil, time.Time{}, types.ErrUnsupported
}

func (a *authenticator) DelRecords(uid types.Uid) error {
	return store.Users.DelAuthRecords(uid, a.name)
}

// RestrictedTags: no tags are derived from external identities.
func (a *authenticator) RestrictedTags() ([]string, error) { return nil, nil }

func (a *authenticator) AsTag(token string) string { return "" }

func (a *authenticator) GetResetParams(uid types.Uid) (map[string]any, error) {
	return nil, types.ErrUnsupported
}

func (a *authenticator) GetRealName() string { return "oidc" }

// ---- JWT verification -------------------------------------------------------

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Exp *int64          `json:"exp"`
	Nbf *int64          `json:"nbf"`
	Iat *int64          `json:"iat"`
}

// keys returns the cached JWKS document, fetching it when stale. With 'force'
// it refetches even when the cache is fresh (a token with an unknown kid).
func (a *authenticator) keys(force bool) (*jwksDoc, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !force && len(a.jwks.Keys) > 0 && time.Since(a.fetchedAt) < a.ttl {
		return &a.jwks, nil
	}
	resp, err := a.client.Get(a.jwksURL)
	if err != nil {
		return nil, fmt.Errorf("auth_oidc: cannot fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("auth_oidc: JWKS endpoint returned %s", resp.Status)
	}
	var doc jwksDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("auth_oidc: malformed JWKS document: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("auth_oidc: JWKS document has no keys")
	}
	a.jwks = doc
	a.fetchedAt = time.Now()
	return &a.jwks, nil
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// validate checks the token's signature and claims and returns (sub, exp).
func (a *authenticator) validate(token string) (string, time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", time.Time{}, types.ErrMalformed
	}
	headRaw, err := b64url(parts[0])
	if err != nil {
		return "", time.Time{}, types.ErrMalformed
	}
	var head jwtHeader
	if err := json.Unmarshal(headRaw, &head); err != nil || !a.algs[head.Alg] {
		return "", time.Time{}, types.ErrMalformed
	}
	bodyRaw, err := b64url(parts[1])
	if err != nil {
		return "", time.Time{}, types.ErrMalformed
	}
	sig, err := b64url(parts[2])
	if err != nil {
		return "", time.Time{}, types.ErrMalformed
	}

	key, err := a.findKey(head.Alg, head.Kid)
	if err != nil {
		return "", time.Time{}, err
	}
	// The signature covers the token's first two parts exactly as transmitted.
	if err := verifySignature(head.Alg, key, parts[0]+"."+parts[1], sig); err != nil {
		return "", time.Time{}, err
	}

	var claims jwtClaims
	if err := json.Unmarshal(bodyRaw, &claims); err != nil {
		return "", time.Time{}, types.ErrMalformed
	}
	if claims.Iss != a.issuer || claims.Sub == "" || !audienceHas(claims.Aud, a.audience) {
		return "", time.Time{}, types.ErrFailed
	}
	now := time.Now()
	if claims.Exp == nil || now.After(time.Unix(*claims.Exp, 0).Add(a.skew)) {
		return "", time.Time{}, types.ErrExpired
	}
	// "not before" and "issued at" may be at most 'skew' ahead of our clock.
	if claims.Nbf != nil && time.Unix(*claims.Nbf, 0).After(now.Add(a.skew)) {
		return "", time.Time{}, types.ErrFailed
	}
	if claims.Iat != nil && time.Unix(*claims.Iat, 0).After(now.Add(a.skew)) {
		return "", time.Time{}, types.ErrFailed
	}
	return claims.Sub, time.Unix(*claims.Exp, 0), nil
}

func audienceHas(raw json.RawMessage, audience string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == audience
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == audience {
				return true
			}
		}
	}
	return false
}

// findKey looks the key up by kid; an unknown kid triggers one forced refetch.
func (a *authenticator) findKey(alg, kid string) (*jwk, error) {
	doc, err := a.keys(false)
	if err != nil {
		return nil, err
	}
	key := doc.find(alg, kid)
	if key == nil {
		if doc, err = a.keys(true); err != nil {
			return nil, err
		}
		if key = doc.find(alg, kid); key == nil {
			return nil, types.ErrFailed
		}
	}
	return key, nil
}

func (d *jwksDoc) find(alg, kid string) *jwk {
	for i := range d.Keys {
		k := &d.Keys[i]
		// 'alg' is optional in a JWK; when present it must match.
		if (kid == "" || k.Kid == kid) && (k.Alg == "" || k.Alg == alg) &&
			((alg == "RS256" && k.Kty == "RSA") || (alg == "ES256" && k.Kty == "EC" && k.Crv == "P-256")) {
			return k
		}
	}
	return nil
}

func verifySignature(alg string, key *jwk, signed string, sig []byte) error {
	switch alg {
	case "RS256":
		n, err := b64url(key.N)
		if err != nil {
			return types.ErrMalformed
		}
		e, err := b64url(key.E)
		if err != nil {
			return types.ErrMalformed
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		var digest [sha256.Size]byte
		h := sha256.New()
		h.Write([]byte(signed)) // never fails
		copy(digest[:], h.Sum(nil))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return types.ErrFailed
		}
		return nil
	case "ES256":
		x, err := b64url(key.X)
		if err != nil {
			return types.ErrMalformed
		}
		y, err := b64url(key.Y)
		if err != nil {
			return types.ErrMalformed
		}
		curve := elliptic.P256()
		if len(x) > 32 || len(y) > 32 || !curve.IsOnCurve(new(big.Int).SetBytes(leftPad(x)), new(big.Int).SetBytes(leftPad(y))) {
			return types.ErrMalformed
		}
		// Coordinates shorter than 32 bytes lost their leading zeros.
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(leftPad(x)), Y: new(big.Int).SetBytes(leftPad(y))}
		if len(sig) != 64 {
			return types.ErrFailed
		}
		h := sha256.New()
		h.Write([]byte(signed)) // never fails
		if !ecdsa.Verify(pub, h.Sum(nil), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return types.ErrFailed
		}
		return nil
	}
	return types.ErrMalformed
}

// leftPad pads an EC coordinate to the 32 bytes of P-256.
func leftPad(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	return append(make([]byte, 32-len(b)), b...)
}

func init() {
	store.RegisterAuthScheme("oidc", &authenticator{})
}
