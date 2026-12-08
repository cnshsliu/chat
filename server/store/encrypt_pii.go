package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Encryption at rest of searchable personal data: logins, credential values, the
// tags derived from them and the profile blobs. Design note: docs/ITANGO-C5.md.
//
// Message content can use a fresh random nonce per row because it is never
// looked up. Logins, credential values and tags are: exact-match lookups and
// unique indexes must keep working on the sealed value, so the same value has
// to seal to the same string. These values use a synthetic-IV construction on
// top of AES-256-GCM: the nonce is HMAC(key, value), so equal values give equal
// ciphertexts and different values reveal nothing. Every column gets its own
// key, so one value sealed in two columns does not seal the same way, and the
// column name is bound as associated data: a ciphertext moved to another
// column does not open.
//
// Stored form: enc1:<key id>:<base64url(nonce|ciphertext|tag)>. The key id is
// part of the string because a lookup must recognise rows sealed with a key
// that is no longer active (see FieldForms). Values without the prefix are rows
// written before encryption was enabled; they are read as they are and sealed
// on the next write.
//
// Sealing happens where a value meets SQL: the adapter seals on write and
// opens on read. While some rows are still plaintext or sealed with a retired
// key, a lookup has to try every stored form of the value (FieldForms).

const (
	// PiiPrefix marks a sealed value.
	PiiPrefix = "enc1"
	// Binary overhead of a sealed value: 12-byte nonce and 16-byte tag.
	piiOverhead = 28

	// FieldAuthUname is auth.uname, which holds "<scheme>:<login>".
	FieldAuthUname = "auth.uname"
	// FieldCredValue is credentials.value. credentials.synthetic is not a
	// field of its own: the adapter composes it from the method and the
	// stored (sealed) value.
	FieldCredValue = "credentials.value"
	// FieldUserTag is a tag of a user, in usertags.tag and in the users.tags array.
	FieldUserTag = "usertags.tag"
	// FieldTopicTag is a tag of a group topic, in topictags.tag and in the topics.tags array.
	FieldTopicTag = "topictags.tag"
)

// DefaultPiiTagNamespaces are the tag namespaces whose values are personal
// data and are sealed. The list can be changed with "tag_namespaces" in the
// "encryption" block.
var DefaultPiiTagNamespaces = []string{"alias", "basic", "email", "tel"}

// ProtectField seals a value for storage in the given column. With encryption
// off, or for an empty value, the value is returned unchanged.
func ProtectField(field, value string) (string, error) {
	if msgCipher == nil || value == "" {
		return value, nil
	}
	return protectFieldWith(msgCipher.active, field, value)
}

func protectFieldWith(kid, field, value string) (string, error) {
	key := piiKey(msgCipher.keys[kid], field)
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := piiNonce(key, value)
	sealed := gcm.Seal(nil, nonce, []byte(value), piiAAD(field))
	buf := make([]byte, 0, piiOverhead+len(value))
	buf = append(buf, nonce...)
	buf = append(buf, sealed...)
	return PiiPrefix + ":" + kid + ":" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// RestoreField opens a value read from the given column. A value without the
// prefix (a row written before encryption was enabled) is returned as is.
func RestoreField(field, stored string) (string, error) {
	if msgCipher == nil || !strings.HasPrefix(stored, PiiPrefix+":") {
		return stored, nil
	}
	kid, blob, ok := splitSealed(stored)
	if !ok {
		// Starts like a sealed value but is not one: a plaintext that happens
		// to begin with the prefix.
		return stored, nil
	}
	key, ok := msgCipher.keys[kid]
	if !ok {
		return "", fmt.Errorf("encryption: %s is sealed with unknown key '%s'", field, kid)
	}
	raw, err := base64.RawURLEncoding.DecodeString(blob)
	if err != nil || len(raw) < piiOverhead {
		return "", fmt.Errorf("encryption: %s is malformed", field)
	}
	gcm, err := newGCM(piiKey(key, field))
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, raw[:12], raw[12:], piiAAD(field))
	if err != nil {
		return "", fmt.Errorf("encryption: %s failed to authenticate", field)
	}
	return string(plain), nil
}

// splitSealed takes "enc1:<kid>:<blob>" apart.
func splitSealed(stored string) (kid, blob string, ok bool) {
	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 || parts[0] != PiiPrefix || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// SealedWith returns the key id a stored value is sealed with, "" for plaintext.
func SealedWith(stored string) string {
	kid, _, ok := splitSealed(stored)
	if !ok {
		return ""
	}
	return kid
}

// FieldForms returns every stored form under which a lookup of value in field
// may find a row: sealed with the active key, sealed with every other key of
// the ring (rows written before a rotation), then the plaintext (rows written
// before encryption was enabled). With encryption off it returns nil.
func FieldForms(field, value string) []string {
	if msgCipher == nil {
		return nil
	}
	forms := make([]string, 0, len(msgCipher.keys)+1)
	for _, kid := range msgCipher.order {
		f, err := protectFieldWith(kid, field, value)
		if err != nil {
			continue
		}
		forms = append(forms, f)
	}
	return append(forms, value)
}

// PiiTag reports whether a tag carries personal data and must be sealed.
func PiiTag(tag string) bool {
	if msgCipher == nil {
		return false
	}
	ns, _, found := strings.Cut(tag, ":")
	return found && msgCipher.piiTags[ns]
}

// ProtectTags seals the personal-data tags of a list; other tags are kept as
// they are. The list belongs to the caller and is not modified: a new list is
// returned only if something was sealed.
func ProtectTags(field string, tags []string) ([]string, error) {
	if msgCipher == nil || len(tags) == 0 {
		return tags, nil
	}
	out := tags
	for i, tag := range tags {
		if !PiiTag(tag) {
			continue
		}
		sealed, err := ProtectField(field, tag)
		if err != nil {
			return nil, err
		}
		if &out[0] == &tags[0] {
			out = make([]string, len(tags))
			copy(out, tags)
		}
		out[i] = sealed
	}
	return out, nil
}

// RestoreTags opens the sealed tags of a list. The list is not modified.
func RestoreTags(field string, tags []string) ([]string, error) {
	if msgCipher == nil || len(tags) == 0 {
		return tags, nil
	}
	out := make([]string, len(tags))
	for i, tag := range tags {
		plain, err := RestoreField(field, tag)
		if err != nil {
			return nil, err
		}
		out[i] = plain
	}
	return out, nil
}

// TagForms expands every tag of a query into all of its stored forms, in the
// order of the query. The map gives the plaintext of every form, so that tags
// read back from the database can be reported to the caller.
func TagForms(field string, tags []string) ([][]string, map[string]string) {
	forms := make([][]string, len(tags))
	plain := make(map[string]string)
	for i, tag := range tags {
		f := FieldForms(field, tag)
		if f == nil {
			f = []string{tag}
		}
		forms[i] = f
		for _, s := range f {
			plain[s] = tag
		}
	}
	return forms, plain
}

// ProtectPublic seals the profile of a user or topic (users.public,
// topics.public) with the random-nonce envelope of message content.
func ProtectPublic(public any) (any, error) {
	return protectContent(public)
}

// RestorePublic opens the profile of a user or topic denormalized into a
// subscription; a nil or plaintext profile is returned as is.
func RestorePublic(public any) (any, error) {
	return restoreContent(public)
}

// EncryptionEnabled reports whether encryption at rest is configured.
func EncryptionEnabled() bool {
	return msgCipher != nil
}

// ReencryptPiiString returns a stored value of the given column sealed with
// the active key: plaintext rows and rows sealed with another key of the ring
// are sealed again, rows that are already current are returned unchanged. It
// is the one-shot conversion of tinode-db -encrypt-pii; the server must be
// stopped while it runs.
func ReencryptPiiString(field, stored string) (string, error) {
	if msgCipher == nil {
		return "", errors.New("encryption: not configured")
	}
	if SealedWith(stored) == msgCipher.active {
		return stored, nil
	}
	plain, err := RestoreField(field, stored)
	if err != nil {
		return "", err
	}
	return ProtectField(field, plain)
}

// ReencryptPiiJSON is ReencryptPiiString for a profile blob (users.public,
// topics.public).
func ReencryptPiiJSON(stored any) (any, error) {
	if msgCipher == nil {
		return nil, errors.New("encryption: not configured")
	}
	if env, ok := stored.(map[string]any); ok && env[envelopeMark] != nil {
		if kid, _ := env["kid"].(string); kid == msgCipher.active {
			return stored, nil
		}
	}
	plain, err := restoreContent(stored)
	if err != nil {
		return nil, err
	}
	return protectContent(plain)
}

// piiKey derives the key of a column from the master key.
func piiKey(master []byte, field string) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte("itango-pii/v1/key\x00"))
	mac.Write([]byte(field))
	return mac.Sum(nil)
}

// piiNonce derives the synthetic IV from the column key and the value.
func piiNonce(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("itango-pii/v1/iv\x00"))
	mac.Write([]byte(value))
	return mac.Sum(nil)[:12]
}

// piiAAD is the associated data that binds a ciphertext to its column.
func piiAAD(field string) []byte {
	return []byte("itango-pii/v1\x00" + field)
}
