package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/tinode/chat/server/logs"
)

// Encryption at rest for message content and personal data.
//
// Messages are sealed with AES-256-GCM before they reach the database and
// opened after they leave it, so that a database dump holds no plaintext.
// The plaintext is the JSON encoding of the content, exactly what the adapters
// would have stored. The same envelope seals the profile blobs (users.public,
// topics.public). Logins, credential values and the tags derived from them
// must stay searchable, so they use a deterministic construction instead
// (encrypt_pii.go). Everything else (sender, time, seq, the message head with
// its mime/webrtc/replace keys, subscriptions, timestamps) stays as it is.
//
// Keys form a ring identified by a key id ("kid"): every value is sealed
// with the active key and carries its kid; any key still in the ring opens
// old rows. Rotating the master key means adding a new key, making it active
// and keeping the old one until every row sealed with it is gone (for the
// deterministic fields, until tinode-db -encrypt-pii has sealed them again).
// Removing a key makes the rows sealed with it unreadable (restoreContent and
// restoreField fail).

// envelopeMark identifies an encrypted content in the database.
const envelopeMark = "itango.enc"

// envKeyVar holds a single master key (base64, 32 bytes) for deployments that
// keep secrets out of the config file. Keys in the config take precedence.
const envKeyVar = "TINODE_MASTER_KEY"

// msgCipher seals and opens stored data; nil means encryption is off.
var msgCipher *contentCipher

type contentCipher struct {
	active string
	keys   map[string][]byte
	// Key ids, the active one first and the rest sorted: the order in which
	// lookups try the keys.
	order []string
	// Tag namespaces whose values are sealed.
	piiTags map[string]bool
}

type encryptionConfig struct {
	ActiveKey string            `json:"active_key"`
	Keys      map[string]string `json:"keys"`
	// Tag namespaces whose values are personal data; default alias, basic,
	// email and tel.
	TagNamespaces []string `json:"tag_namespaces"`
}

// SetEncryptionConfig configures encryption at rest from the "encryption"
// config block: {"active_key": "k1", "keys": {"k1": "<base64 32 bytes>"},
// "tag_namespaces": ["email", "tel"]}.
//
// An absent block disables encryption, unless TINODE_MASTER_KEY is set in the
// environment. On an invalid block the previous state is kept and an error is
// returned.
func SetEncryptionConfig(jsonconf json.RawMessage) error {
	c, err := parseEncryptionConfig(jsonconf)
	if err != nil {
		return err
	}
	msgCipher = c
	// The loggers may not be initialized yet (tinode-db does not initialize them).
	if logs.Info == nil {
		return nil
	}
	if c == nil {
		logs.Warn.Println("Encryption at rest of message content and personal data is DISABLED")
	} else {
		logs.Info.Printf("Encryption at rest of message content and personal data enabled, active key '%s', %d key(s) in the ring, sealed tag namespaces %v",
			c.active, len(c.keys), c.tagNamespaces())
	}
	return nil
}

func (c *contentCipher) tagNamespaces() []string {
	ns := make([]string, 0, len(c.piiTags))
	for n := range c.piiTags {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ns
}

func parseEncryptionConfig(jsonconf json.RawMessage) (*contentCipher, error) {
	if len(strings.TrimSpace(string(jsonconf))) == 0 || string(jsonconf) == "null" {
		if env := strings.TrimSpace(os.Getenv(envKeyVar)); env != "" {
			key, err := decodeKey(env)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", envKeyVar, err)
			}
			return newContentCipher("env", map[string][]byte{"env": key}, DefaultPiiTagNamespaces)
		}
		return nil, nil
	}

	var config encryptionConfig
	if err := json.Unmarshal(jsonconf, &config); err != nil {
		return nil, errors.New("encryption: malformed config: " + err.Error())
	}
	if config.ActiveKey == "" {
		return nil, errors.New("encryption: active_key is required")
	}
	if len(config.Keys) == 0 {
		return nil, errors.New("encryption: keys is empty")
	}
	keys := make(map[string][]byte, len(config.Keys))
	for kid, b64 := range config.Keys {
		if !validKeyId(kid) {
			return nil, fmt.Errorf("encryption: invalid key id '%s': use up to 64 letters, digits, '_', '-' or '.', starting with a letter or digit", kid)
		}
		key, err := decodeKey(b64)
		if err != nil {
			return nil, fmt.Errorf("encryption: key '%s': %w", kid, err)
		}
		keys[kid] = key
	}
	if _, ok := keys[config.ActiveKey]; !ok {
		return nil, fmt.Errorf("encryption: active_key '%s' is not in keys", config.ActiveKey)
	}
	var tags []string
	if config.TagNamespaces == nil {
		tags = DefaultPiiTagNamespaces
	} else {
		tags = config.TagNamespaces
	}
	return newContentCipher(config.ActiveKey, keys, tags)
}

// newContentCipher builds the key ring: the key ids in lookup order and the
// set of sealed tag namespaces.
func newContentCipher(active string, keys map[string][]byte, tagNamespaces []string) (*contentCipher, error) {
	c := &contentCipher{active: active, keys: keys, piiTags: make(map[string]bool, len(tagNamespaces))}
	for kid := range keys {
		if kid != active {
			c.order = append(c.order, kid)
		}
	}
	sort.Strings(c.order)
	c.order = append([]string{active}, c.order...)
	for _, ns := range tagNamespaces {
		if !validTagNamespace(ns) {
			return nil, fmt.Errorf("encryption: invalid tag namespace '%s': use 2 to 16 letters, digits or '_', starting with a letter", ns)
		}
		c.piiTags[ns] = true
	}
	return c, nil
}

// validKeyId accepts ids that can be written between the colons of the stored
// form enc1:<kid>:<blob>.
func validKeyId(kid string) bool {
	if len(kid) == 0 || len(kid) > 64 {
		return false
	}
	for i, r := range kid {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case (r == '_' || r == '-' || r == '.') && i > 0:
		default:
			return false
		}
	}
	return true
}

// validTagNamespace matches a tag prefix as the server validates it: a letter
// then up to 15 letters, digits or underscores, no colon.
func validTagNamespace(ns string) bool {
	if len(ns) < 2 || len(ns) > 16 {
		return false
	}
	for i, r := range ns {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && i > 0, r == '_' && i > 0:
		default:
			return false
		}
	}
	return true
}

func decodeKey(b64 string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("not standard base64")
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("must be 32 bytes for AES-256, got %d", len(key))
	}
	return key, nil
}

// protectContent seals the content for storage. With encryption off, or when
// there is nothing to seal, the content is returned unchanged.
func protectContent(content any) (any, error) {
	if msgCipher == nil || content == nil {
		return content, nil
	}
	plain, err := json.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("encryption: cannot encode content: %w", err)
	}
	key := msgCipher.keys[msgCipher.active]
	// A fresh random data key per message: no message can be decrypted with
	// material derived from another one, and the master key itself is never
	// used to seal bulk data.
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	wrapped, err := wrapKey(key, dek, msgCipher.active)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return map[string]any{
		envelopeMark: 1,
		"ver":        1,
		"kid":        msgCipher.active,
		"dek":        base64.StdEncoding.EncodeToString(wrapped),
		"n":          base64.StdEncoding.EncodeToString(nonce),
		"ct":         base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, dek)),
	}, nil
}

// restoreContent opens a content read from storage. Content that is not an
// envelope (rows written before encryption was enabled) is returned as is.
func restoreContent(content any) (any, error) {
	if msgCipher == nil || content == nil {
		return content, nil
	}
	env, ok := content.(map[string]any)
	if !ok || env[envelopeMark] == nil {
		return content, nil
	}
	kid, _ := env["kid"].(string)
	key, ok := msgCipher.keys[kid]
	if !ok {
		return nil, fmt.Errorf("encryption: content sealed with unknown key '%s'", kid)
	}
	str := func(name string) ([]byte, bool) {
		s, ok := env[name].(string)
		if !ok {
			return nil, false
		}
		b, err := base64.StdEncoding.DecodeString(s)
		return b, err == nil
	}
	wrapped, ok := str("dek")
	if !ok {
		return nil, errors.New("encryption: malformed envelope (dek)")
	}
	nonce, ok := str("n")
	if !ok {
		return nil, errors.New("encryption: malformed envelope (n)")
	}
	ct, ok := str("ct")
	if !ok {
		return nil, errors.New("encryption: malformed envelope (ct)")
	}
	dek, err := unwrapKey(key, wrapped, kid)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, dek)
	if err != nil {
		return nil, errors.New("encryption: content failed to authenticate")
	}
	var out any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("encryption: cannot decode content: %w", err)
	}
	return out, nil
}

// wrapKey seals a data key with a master key, bound to the key id.
func wrapKey(master, dek []byte, kid string) ([]byte, error) {
	gcm, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, dek, []byte("itango-dek:"+kid)), nil
}

func unwrapKey(master, wrapped []byte, kid string) ([]byte, error) {
	gcm, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < gcm.NonceSize() {
		return nil, errors.New("encryption: malformed wrapped key")
	}
	dek, err := gcm.Open(nil, wrapped[:gcm.NonceSize()], wrapped[gcm.NonceSize():], []byte("itango-dek:"+kid))
	if err != nil {
		return nil, errors.New("encryption: content failed to authenticate")
	}
	return dek, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("encryption: %w", err)
	}
	return cipher.NewGCM(block)
}
