package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func enablePii(t *testing.T, active string, names ...string) {
	t.Helper()
	resetCipher(t)
	if len(names) == 0 {
		names = []string{active}
	}
	if err := SetEncryptionConfig(testConfig(t, active, names...)); err != nil {
		t.Fatal(err)
	}
}

// seal seals with the given config and returns the stored string.
func seal(t *testing.T, active, name string, field, value string) string {
	t.Helper()
	enablePii(t, active, active)
	s, err := ProtectField(field, value)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPiiRoundTrip(t *testing.T) {
	enablePii(t, "k1")
	for _, field := range []string{FieldAuthUname, FieldCredValue, FieldUserTag, FieldTopicTag} {
		for _, value := range []string{"basic:alice", "email:jdoe@example.com", "tel:+18003287448",
			"甲:乙", "with:colons:a:b", strings.Repeat("x", 4000)} {
			stored, err := ProtectField(field, value)
			if err != nil {
				t.Fatalf("%s %q: %v", field, value, err)
			}
			if !strings.HasPrefix(stored, "enc1:k1:") {
				t.Fatalf("%s %q: not sealed: %q", field, value, stored)
			}
			if strings.Contains(stored, value) && len(value) > 8 {
				t.Fatalf("%s: plaintext leaked: %q", field, stored)
			}
			got, err := RestoreField(field, stored)
			if err != nil {
				t.Fatalf("%s %q: %v", field, value, err)
			}
			if got != value {
				t.Fatalf("%s: got %q want %q", field, got, value)
			}
		}
	}
}

func TestPiiDeterministic(t *testing.T) {
	enablePii(t, "k1", "k1", "k2")
	a, _ := ProtectField(FieldAuthUname, "basic:alice")
	b, _ := ProtectField(FieldAuthUname, "basic:alice")
	if a != b {
		t.Fatal("equal values must seal to equal strings")
	}
	c, _ := ProtectField(FieldAuthUname, "basic:bob")
	if c == b {
		t.Fatal("different values sealed the same")
	}
	d, _ := ProtectField(FieldCredValue, "basic:alice")
	if d == b {
		t.Fatal("one value sealed in two fields must differ")
	}
	// A ciphertext moved to another column does not open.
	if _, err := RestoreField(FieldCredValue, b); err == nil {
		t.Fatal("ciphertext opened in another field")
	}
}

func TestPiiPlaintextPassthrough(t *testing.T) {
	resetCipher(t)
	// Encryption off: nothing is sealed, sealed rows are returned as they are.
	s, err := ProtectField(FieldAuthUname, "basic:alice")
	if err != nil || s != "basic:alice" {
		t.Fatalf("with encryption off ProtectField must not change the value: %q %v", s, err)
	}
	sealed := seal(t, "k1", "k1", FieldAuthUname, "basic:alice")
	resetCipher(t)
	if got, _ := RestoreField(FieldAuthUname, sealed); got != sealed {
		t.Fatal("with encryption off a sealed row must be returned unchanged")
	}
	if EncryptionEnabled() {
		t.Fatal("EncryptionEnabled with no config")
	}

	// Encryption on: plaintext rows are read as they are.
	enablePii(t, "k1")
	for _, plain := range []string{"basic:alice", "enc1:not-a-sealed-value", "enc1:", "enc1::", "enc1:k1"} {
		if got, err := RestoreField(FieldAuthUname, plain); err != nil || got != plain {
			t.Fatalf("plaintext %q: got %q %v", plain, got, err)
		}
	}
	// Empty values are never sealed.
	if s, _ := ProtectField(FieldAuthUname, ""); s != "" {
		t.Fatal("empty value sealed")
	}
}

func TestPiiRotation(t *testing.T) {
	sealed := seal(t, "k1", "k1", FieldAuthUname, "basic:alice")

	// Rotate to k2, keep k1: old rows still open, lookups try both keys.
	enablePii(t, "k2", "k1", "k2")
	if got, err := RestoreField(FieldAuthUname, sealed); err != nil || got != "basic:alice" {
		t.Fatalf("row sealed with a retired key does not open: %q %v", got, err)
	}
	forms := FieldForms(FieldAuthUname, "basic:alice")
	if len(forms) != 3 {
		t.Fatalf("expected 3 forms, got %v", forms)
	}
	newK2, _ := ProtectField(FieldAuthUname, "basic:alice")
	if forms[0] != newK2 || forms[1] != sealed || forms[2] != "basic:alice" {
		t.Fatalf("forms in the wrong order: %v", forms)
	}

	// Sealed again with the active key.
	re, err := ReencryptPiiString(FieldAuthUname, sealed)
	if err != nil || re != newK2 {
		t.Fatalf("ReencryptPiiString: %q %v", re, err)
	}
	if again, err := ReencryptPiiString(FieldAuthUname, re); err != nil || again != re {
		t.Fatal("a current row must be returned unchanged")
	}
	if fromPlain, err := ReencryptPiiString(FieldAuthUname, "basic:alice"); err != nil || fromPlain != newK2 {
		t.Fatalf("plaintext row not sealed: %q %v", fromPlain, err)
	}

	// k1 removed: its rows are unreadable.
	enablePii(t, "k2", "k2")
	if _, err := RestoreField(FieldAuthUname, sealed); err == nil || !strings.Contains(err.Error(), "unknown key 'k1'") {
		t.Fatalf("a row sealed with a removed key must not open: %v", err)
	}
	if _, err := ReencryptPiiString(FieldAuthUname, sealed); err == nil {
		t.Fatal("ReencryptPiiString must fail on a row sealed with a removed key")
	}
	if len(FieldForms(FieldAuthUname, "basic:alice")) != 2 {
		t.Fatal("forms must list only the keys in the ring and the plaintext")
	}
}

func TestPiiDamaged(t *testing.T) {
	enablePii(t, "k1", "k1")
	sealed, _ := ProtectField(FieldCredValue, "email:jdoe@example.com")
	cases := map[string]string{
		"unknown key id": "enc1:zz:" + strings.SplitN(sealed, ":", 3)[2],
		"not base64":     "enc1:k1:not*base64",
		"too short":      "enc1:k1:AAAA",
		"wrong field":    sealed,
	}
	for name, s := range cases {
		if _, err := RestoreField(FieldUserTag, s); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := RestoreField(FieldCredValue, tampered); err == nil {
		t.Error("tampered ciphertext opened")
	}
	if SealedWith(sealed) != "k1" || SealedWith("basic:alice") != "" || SealedWith("enc1:x") != "" {
		t.Error("SealedWith")
	}
}

func TestPiiTags(t *testing.T) {
	resetCipher(t)
	in := []string{"email:jdoe@example.com", "city:sf", "basic:alice"}
	out, err := ProtectTags(FieldUserTag, in)
	if err != nil || &out[0] != &in[0] {
		t.Fatal("with encryption off the list must be returned as is")
	}

	enablePii(t, "k1")
	in = []string{"email:jdoe@example.com", "city:sf", "basic:alice"}
	out, err = ProtectTags(FieldUserTag, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 || out[1] != "city:sf" {
		t.Fatalf("non-personal tags must stay plaintext: %v", out)
	}
	for _, i := range []int{0, 2} {
		if out[i] == in[i] || !strings.HasPrefix(out[i], "enc1:k1:") {
			t.Fatalf("tag %d not sealed: %v", i, out)
		}
	}
	if in[0] != "email:jdoe@example.com" || in[2] != "basic:alice" {
		t.Fatal("the caller's list was modified")
	}
	back, err := RestoreTags(FieldUserTag, out)
	if err != nil || strings.Join(back, "|") != strings.Join(in, "|") {
		t.Fatalf("RestoreTags: %v %v", back, err)
	}
	// A list without personal tags is returned as is.
	plain := []string{"city:sf"}
	if same, _ := ProtectTags(FieldUserTag, plain); &same[0] != &plain[0] {
		t.Fatal("a list with nothing to seal must be returned as is")
	}

	// User tags and topic tags are sealed with different keys.
	u, _ := ProtectTags(FieldUserTag, in)
	tp, _ := ProtectTags(FieldTopicTag, in)
	if u[0] == tp[0] {
		t.Fatal("the same tag sealed alike in two tables")
	}
	if _, err := RestoreTags(FieldTopicTag, out); err == nil {
		t.Fatal("user tag opened as a topic tag")
	}
}

func TestPiiTagForms(t *testing.T) {
	sealed := seal(t, "k1", "k1", FieldUserTag, "email:jdoe@example.com")
	resetCipher(t)
	forms, plain := TagForms(FieldUserTag, []string{"email:a@x", "city:sf"})
	if len(forms) != 2 || len(forms[0]) != 1 || forms[0][0] != "email:a@x" || plain["city:sf"] != "city:sf" {
		t.Fatalf("with encryption off every tag is its only form: %v", forms)
	}

	enablePii(t, "k2", "k1", "k2")
	query := [][]string{{"email:jdoe@example.com", "city:sf"}, {"tel:+18003287448"}}
	var tags []string
	for _, g := range query {
		tags = append(tags, g...)
	}
	forms, plain = TagForms(FieldUserTag, tags)
	if len(forms) != 3 || len(forms[0]) != 3 || forms[0][1] != sealed || forms[0][2] != "email:jdoe@example.com" {
		t.Fatalf("forms: %v", forms)
	}
	if len(forms[1]) != 3 || len(forms[2]) != 3 {
		t.Fatalf("non-personal tags must have every form too: %v", forms)
	}
	for _, f := range forms[0] {
		if plain[f] != "email:jdoe@example.com" {
			t.Fatal("every form must map back to its plaintext")
		}
	}
}

func TestPiiPublic(t *testing.T) {
	resetCipher(t)
	profile := map[string]any{"fn": "Alice Doe", "photo": map[string]any{"data": "…"}}
	if got, _ := ProtectPublic(profile); got.(map[string]any)["fn"] != "Alice Doe" {
		t.Fatal("with encryption off the profile must be returned as is")
	}
	resetCipher(t)
	enablePii(t, "k1")
	stored, err := ProtectPublic(profile)
	if err != nil {
		t.Fatal(err)
	}
	if env, ok := stored.(map[string]any); !ok || env[envelopeMark] == nil {
		t.Fatalf("profile not sealed: %v", stored)
	}
	raw, _ := json.Marshal(stored)
	if strings.Contains(string(raw), "Alice") {
		t.Fatal("profile plaintext leaked")
	}
	// What comes back from the database is the decoded JSON of the envelope.
	var roundtripped any
	json.Unmarshal(raw, &roundtripped)
	got, err := RestorePublic(roundtripped)
	if err != nil {
		t.Fatal(err)
	}
	if got.(map[string]any)["fn"] != "Alice Doe" {
		t.Fatalf("RestorePublic: %v", got)
	}
	if nilOut, _ := ProtectPublic(nil); nilOut != nil {
		t.Fatal("nil profile")
	}
	if same, _ := RestorePublic(profile); same.(map[string]any)["fn"] != "Alice Doe" {
		t.Fatal("plaintext profile must pass through")
	}
	if nilOut, _ := RestorePublic(nil); nilOut != nil {
		t.Fatal("nil profile from storage")
	}

	// Re-encryption seals a plaintext blob and leaves a current one alone.
	re, err := ReencryptPiiJSON(profile)
	if err != nil {
		t.Fatal(err)
	}
	if same, _ := ReencryptPiiJSON(re); same.(map[string]any)["dek"] != re.(map[string]any)["dek"] {
		t.Fatal("a current blob must be returned unchanged")
	}
	enablePii(t, "k2", "k1", "k2")
	re2, err := ReencryptPiiJSON(re)
	if err != nil {
		t.Fatal(err)
	}
	if re2.(map[string]any)["kid"] != "k2" {
		t.Fatal("blob sealed with a retired key was not sealed again")
	}
}

func TestPiiConfigValidation(t *testing.T) {
	enablePii(t, "k1")
	if !PiiTag("email:a@x") || !PiiTag("alias:alice") || PiiTag("city:sf") || PiiTag("nosuchns:x") || PiiTag("email") {
		t.Fatal("default namespaces: alias, basic, email, tel")
	}
	resetCipher(t)
	if PiiTag("email:a@x") {
		t.Fatal("with encryption off nothing is personal")
	}
	enablePii(t, "k1")

	bad := []map[string]any{
		{"active_key": "a:b", "keys": map[string]string{"a:b": testKey("k1")}},
		{"active_key": "_x", "keys": map[string]string{"_x": testKey("k1")}},
		{"active_key": "k1", "keys": map[string]string{"k1": testKey("k1")}, "tag_namespaces": []string{"em:ail"}},
		{"active_key": "k1", "keys": map[string]string{"k1": testKey("k1")}, "tag_namespaces": []string{"e"}},
		{"active_key": "k1", "keys": map[string]string{"k1": testKey("k1")}, "tag_namespaces": []string{"17chars_toolong7"}},
	}
	for i, c := range bad {
		raw, _ := json.Marshal(c)
		if err := SetEncryptionConfig(raw); err == nil {
			t.Errorf("case %d accepted: %s", i, raw)
		}
	}

	// An invalid block keeps the previous state.
	if !EncryptionEnabled() {
		t.Fatal("a failed config must keep the previous cipher")
	}
	// An empty list seals no tag; an explicit list replaces the default one.
	raw, _ := json.Marshal(map[string]any{"active_key": "k1", "keys": map[string]string{"k1": testKey("k1")},
		"tag_namespaces": []string{"email"}})
	if err := SetEncryptionConfig(raw); err != nil {
		t.Fatal(err)
	}
	if !PiiTag("email:a@x") || PiiTag("tel:+1") || PiiTag("basic:alice") {
		t.Fatal("tag_namespaces was not applied")
	}
	raw, _ = json.Marshal(map[string]any{"active_key": "k1", "keys": map[string]string{"k1": testKey("k1")},
		"tag_namespaces": []string{}})
	if err := SetEncryptionConfig(raw); err != nil {
		t.Fatal(err)
	}
	if PiiTag("email:a@x") {
		t.Fatal("an empty tag_namespaces must seal nothing")
	}
	// The key ring accepts ids usable in the stored form.
	raw, _ = json.Marshal(map[string]any{"active_key": "prod-2026.12", "keys": map[string]string{"prod-2026.12": testKey("k1")}})
	if err := SetEncryptionConfig(raw); err != nil {
		t.Fatal(err)
	}
	if s, _ := ProtectField(FieldAuthUname, "basic:alice"); !strings.HasPrefix(s, "enc1:prod-2026.12:") {
		t.Fatalf("key id not in the stored form: %q", s)
	}

	// With no config and no variable the tool refuses to run.
	resetCipher(t)
	if _, err := ReencryptPiiString(FieldAuthUname, "x"); err == nil {
		t.Fatal("ReencryptPiiString without config")
	}
}
