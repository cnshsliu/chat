package store

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/tinode/chat/server/logs"
)

// repeat builds a deterministic 32-byte key out of a name.
func repeat(name string) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = name[i%len(name)]
	}
	return string(b)
}

func testKey(name string) string { return base64.StdEncoding.EncodeToString([]byte(repeat(name))) }

// testConfig returns an encryption config with the given keys; all rows are
// sealed with 'active' from then on.
func testConfig(t *testing.T, active string, names ...string) json.RawMessage {
	t.Helper()
	keys := map[string]string{}
	for _, n := range names {
		keys[n] = testKey(n)
	}
	raw, err := json.Marshal(map[string]any{"active_key": active, "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resetCipher(t *testing.T) {
	t.Helper()
	logs.Init(os.Stderr, "stdFlags")
	msgCipher = nil
	t.Cleanup(func() { msgCipher = nil })
}

func TestEncryptionDisabledByDefault(t *testing.T) {
	resetCipher(t)
	content := any("hello")
	got, err := protectContent(content)
	if err != nil || got != content {
		t.Errorf("with encryption disabled content must pass through unchanged, got %v (%v)", got, err)
	}
	if _, err := restoreContent(content); err != nil {
		t.Errorf("with encryption disabled restore must pass content through, got %v", err)
	}
}

func TestEncryptionRoundTrip(t *testing.T) {
	resetCipher(t)
	if err := SetEncryptionConfig(testConfig(t, "k1", "k1")); err != nil {
		t.Fatal(err)
	}
	for _, content := range []any{
		"plain text",
		map[string]any{"txt": "hi there", "fmt": []any{map[string]any{"at": 2, "len": 5}}},
		[]any{"a", 1.0, true},
	} {
		sealed, err := protectContent(content)
		if err != nil {
			t.Fatal(err)
		}
		// As the adapter would store it and read it back.
		raw, _ := json.Marshal(sealed)
		var stored any
		if err := json.Unmarshal(raw, &stored); err != nil {
			t.Fatal(err)
		}
		if s, _ := stored.(map[string]any); s[envelopeMark] != float64(1) {
			t.Fatalf("stored content is not an envelope: %s", raw)
		}
		if strings.Contains(string(raw), "hi there") {
			t.Fatalf("plaintext leaked into the stored envelope: %s", raw)
		}
		opened, err := restoreContent(stored)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(content)
		b, _ := json.Marshal(opened)
		if string(a) != string(b) {
			t.Errorf("round trip changed the content:\n got %s\nwant %s", b, a)
		}
	}
}

func TestEncryptionIsNonDeterministic(t *testing.T) {
	resetCipher(t)
	if err := SetEncryptionConfig(testConfig(t, "k1", "k1")); err != nil {
		t.Fatal(err)
	}
	a, _ := protectContent("same")
	b, _ := protectContent("same")
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	if string(ra) == string(rb) {
		t.Error("two encryptions of the same content produced identical envelopes")
	}
}

func TestEncryptionRestoresLegacyPlaintext(t *testing.T) {
	resetCipher(t)
	if err := SetEncryptionConfig(testConfig(t, "k1", "k1")); err != nil {
		t.Fatal(err)
	}
	for _, content := range []any{"old row", map[string]any{"txt": "old", "enc": "x", "ct": "y"}} {
		got, err := restoreContent(content)
		a, _ := json.Marshal(content)
		b, _ := json.Marshal(got)
		if err != nil || string(a) != string(b) {
			t.Errorf("legacy content %s must pass through, got %s (%v)", a, b, err)
		}
	}
}

func TestEncryptionKeyRotation(t *testing.T) {
	resetCipher(t)
	// Rows written under k1 are read after k2 became active.
	if err := SetEncryptionConfig(testConfig(t, "k1", "k1", "k2")); err != nil {
		t.Fatal(err)
	}
	sealed, _ := protectContent("written under k1")
	raw, _ := json.Marshal(sealed)
	var stored any
	json.Unmarshal(raw, &stored)
	if s := stored.(map[string]any); s["kid"] != "k1" {
		t.Fatalf("new rows must use the active key, got kid %v", s["kid"])
	}

	if err := SetEncryptionConfig(testConfig(t, "k2", "k1", "k2")); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreContent(stored); err != nil {
		t.Fatalf("row written under a retired key must still decrypt: %v", err)
	}
	sealed, _ = protectContent("written under k2")
	raw, _ = json.Marshal(sealed)
	json.Unmarshal(raw, &stored)
	if s := stored.(map[string]any); s["kid"] != "k2" {
		t.Fatalf("new rows must use the new active key, got kid %v", s["kid"])
	}
}

func TestEncryptionRetiredKeyRemoved(t *testing.T) {
	resetCipher(t)
	SetEncryptionConfig(testConfig(t, "k1", "k1"))
	sealed, _ := protectContent("secret")
	raw, _ := json.Marshal(sealed)
	var stored any
	json.Unmarshal(raw, &stored)

	SetEncryptionConfig(testConfig(t, "k2", "k2"))
	if _, err := restoreContent(stored); err == nil {
		t.Fatal("content written under a key that is gone must not decrypt silently")
	}
}

func TestEncryptionWrongKeyDoesNotDecrypt(t *testing.T) {
	resetCipher(t)
	SetEncryptionConfig(testConfig(t, "k1", "k1"))
	sealed, _ := protectContent("secret")
	raw, _ := json.Marshal(sealed)
	var stored any
	json.Unmarshal(raw, &stored)

	// Same key id, different key material.
	tampered := map[string]any{}
	for k, v := range stored.(map[string]any) {
		tampered[k] = v
	}
	tampered["kid"] = "k9"
	SetEncryptionConfig(testConfig(t, "k9", "k9"))
	if _, err := restoreContent(tampered); err == nil {
		t.Fatal("content sealed with another key must not decrypt")
	}
}

func TestEncryptionTamperedCiphertextFails(t *testing.T) {
	resetCipher(t)
	SetEncryptionConfig(testConfig(t, "k1", "k1"))
	sealed, _ := protectContent("secret")
	m := sealed.(map[string]any)
	ct, _ := m["ct"].(string)
	b, _ := base64.StdEncoding.DecodeString(ct)
	b[0] ^= 0x01
	m["ct"] = base64.StdEncoding.EncodeToString(b)
	if _, err := restoreContent(any(m)); err == nil {
		t.Fatal("tampered ciphertext must not decrypt")
	}
}

func TestEncryptionRejectsBadConfig(t *testing.T) {
	resetCipher(t)
	for name, raw := range map[string]string{
		"no active key":      `{"keys":{"k1":"` + testKey("k1") + `"}}`,
		"unknown active":     `{"active_key":"nope","keys":{"k1":"` + testKey("k1") + `"}}`,
		"no keys":            `{"active_key":"k1","keys":{}}`,
		"short key":          `{"active_key":"k1","keys":{"k1":"c2hvcnQ="}}`,
		"not base64":         `{"active_key":"k1","keys":{"k1":"not*base64*"}}`,
		"key is a number":    `{"active_key":"k1","keys":{"k1":42}}`,
		"active is a map":    `{"active_key":{"a":"b"},"keys":{"k1":"` + testKey("k1") + `"}}`,
		"not an object":      `["k1"]`,
		"bad json":           `{"active_key":`,
		"empty key material": `{"active_key":"k1","keys":{"k1":""}}`,
	} {
		if err := SetEncryptionConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestEncryptionFromEnvironment(t *testing.T) {
	resetCipher(t)
	t.Setenv("TINODE_MASTER_KEY", base64.StdEncoding.EncodeToString([]byte(repeat("env"))))
	if err := SetEncryptionConfig(nil); err != nil {
		t.Fatal(err)
	}
	sealed, _ := protectContent("x")
	if s := sealed.(map[string]any); s["kid"] != "env" {
		t.Fatalf("expected the environment key to be used, got %v", s)
	}
	// A configured key wins over the environment.
	if err := SetEncryptionConfig(testConfig(t, "k1", "k1")); err != nil {
		t.Fatal(err)
	}
	sealed, _ = protectContent("x")
	if s := sealed.(map[string]any); s["kid"] != "k1" {
		t.Fatalf("configured keys must win over the environment, got %v", s)
	}
}

func TestEncryptionNilContent(t *testing.T) {
	resetCipher(t)
	SetEncryptionConfig(testConfig(t, "k1", "k1"))
	sealed, err := protectContent(nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := restoreContent(sealed)
	if err != nil || opened != nil {
		t.Errorf("nil content must round trip to nil, got %v (%v)", opened, err)
	}
}
