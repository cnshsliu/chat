package tests

// The file name makes it run after postgres_test.go, which creates the database.
//
// Personal data at rest, through the store layer (store.Users, store.Topics),
// with encryption off and on. server/store/encrypt_pii.go has the design.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tinode/chat/server/auth"
	backend "github.com/tinode/chat/server/db/postgres"
	"github.com/tinode/chat/server/logs"
	_ "github.com/tinode/chat/server/media/fs"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/types"
)

// piiEmailOf is the validated email of the user with the given login.
func piiEmailOf(login string) string { return login + "@pii.example.com" }

const piiTopic = "grpPiiTest"

// piiUsers are the users created by piiUser since the last piiCleanup.
var piiUsers []types.Uid

// piiCaller is a user that only searches.
var piiCaller types.Uid

// piiKey is a config block with the given key ring; "" switches encryption off.
func piiConfig(t *testing.T, active string, names ...string) {
	t.Helper()
	if active == "" {
		if err := store.SetEncryptionConfig(nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	keys := map[string]string{}
	for _, n := range names {
		b := make([]byte, 32)
		for i := range b {
			b[i] = n[i%len(n)]
		}
		keys[n] = base64.StdEncoding.EncodeToString(b)
	}
	raw, _ := json.Marshal(map[string]any{"active_key": active, "keys": keys})
	if err := store.SetEncryptionConfig(raw); err != nil {
		t.Fatal(err)
	}
}

// piiStore opens the store on the registered adapter, the way the server does.
func piiStore(t *testing.T) {
	t.Helper()
	if !store.Store.IsOpen() {
		raw, _ := json.Marshal(map[string]any{"use_adapter": "postgres", "adapters": config.Adapters})
		logs.Init(os.Stderr, "stdFlags")
		if err := store.Store.Open(1, raw); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { store.Store.Close() })
}

func piiCleanup(t *testing.T) {
	t.Helper()
	db.Exec(ctx, "DELETE FROM topics WHERE name=$1", piiTopic)
	piiDelete()
	t.Cleanup(func() {
		piiDelete()
		piiConfig(t, "")
	})
}

func piiDelete() {
	// The store does the hard delete the way the server does it.
	if store.Store.IsOpen() {
		for _, uid := range piiUsers {
			if err := store.Users.Delete(uid, true); err != nil {
				logs.Info.Printf("pii: deleting %s: %v", uid, err)
			}
		}
	}
	ids := make([]int64, 0, len(piiUsers))
	for _, uid := range piiUsers {
		ids = append(ids, store.DecodeUid(uid))
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, strconv.FormatInt(id, 10))
	}
	// Rows left behind (the store was closed, or the user was never created).
	db.Exec(ctx, `DELETE FROM fileuploads WHERE userid = ANY($1)`, ids)
	db.Exec(ctx, `DELETE FROM devices WHERE userid = ANY($1)`, ids)
	db.Exec(ctx, `DELETE FROM subscriptions WHERE userid = ANY($1) OR topic = ANY($2)`, ids, names)
	db.Exec(ctx, `DELETE FROM topics WHERE name=$1 OR owner = ANY($1)`, []any{piiTopic, ids})
	db.Exec(ctx, `DELETE FROM credentials WHERE userid = ANY($1)`, ids)
	db.Exec(ctx, `DELETE FROM usertags WHERE userid = ANY($1)`, ids)
	db.Exec(ctx, `DELETE FROM auth WHERE userid = ANY($1)`, ids)
	db.Exec(ctx, `DELETE FROM users WHERE id = ANY($1)`, ids)
	piiUsers = nil
}

// piiOne reads one value from the database.
func piiOne(t *testing.T, query string, args ...any) string {
	t.Helper()
	var out string
	if err := db.QueryRow(ctx, query, args...).Scan(&out); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return out
}

// piiUser creates a user with a login, a validated email and tags.
func piiUser(t *testing.T, login string) types.Uid {
	t.Helper()
	user := &types.User{State: types.StateOK,
		Public: map[string]any{"fn": "Alice " + login},
		Tags:   []string{"email:" + piiEmailOf(login), "basic:" + login, "city:sf"}}
	created, err := store.Users.Create(user, nil)
	if err != nil {
		t.Fatalf("Create %s: %v", login, err)
	}
	uid := created.Uid()
	piiUsers = append(piiUsers, uid)
	if err = store.Users.AddAuthRecord(uid, auth.LevelAuth, "basic", login, []byte("secret"), types.TimeNow()); err != nil {
		t.Fatalf("AddAuthRecord %s: %v", login, err)
	}
	if _, err = store.Users.UpsertCred(&types.Credential{User: uid.String(), Method: "email", Value: piiEmailOf(login)}); err != nil {
		t.Fatalf("UpsertCred %s: %v", login, err)
	}
	if err = store.Users.ConfirmCred(uid, "email"); err != nil {
		t.Fatal(err)
	}
	return uid
}

func piiCheckReads(t *testing.T, uid types.Uid, login string, wantTags ...string) {
	t.Helper()
	// Profile and tags.
	user, err := store.Users.Get(uid)
	if err != nil || user == nil {
		t.Fatalf("Users.Get: %v %v", user, err)
	}
	if fn, _ := user.Public.(map[string]any)["fn"].(string); fn != "Alice "+login {
		t.Errorf("Public: %v", user.Public)
	}
	if len(wantTags) == 0 {
		wantTags = []string{"email:" + piiEmailOf(login), "basic:" + login, "city:sf"}
	}
	if strings.Join(user.Tags, "|") != strings.Join(wantTags, "|") {
		t.Errorf("Tags: %v", user.Tags)
	}
	all, err := store.Users.GetAll(uid)
	if err != nil || len(all) != 1 || all[0].Public == nil || len(all[0].Tags) != len(wantTags) {
		t.Errorf("Users.GetAll: %+v %v", all, err)
	}

	// Login.
	unique, _, _, _, err := store.Users.GetAuthRecord(uid, "basic")
	if err != nil || unique != login {
		t.Errorf("GetAuthRecord: %q %v", unique, err)
	}
	found, _, _, _, err := store.Users.GetAuthUniqueRecord("basic", login)
	if err != nil || found != uid {
		t.Errorf("GetAuthUniqueRecord: %v %v", found, err)
	}
	if found, _, _, _, err = store.Users.GetAuthUniqueRecord("basic", login+"-nope"); err != nil || !found.IsZero() {
		t.Errorf("unknown login must not be found: %v %v", found, err)
	}

	// Credential.
	if found, err = store.Users.GetByCred("email", piiEmailOf(login)); err != nil || found != uid {
		t.Errorf("GetByCred: %v %v", found, err)
	}
	if found, err = store.Users.GetByCred("email", "nobody@example.com"); err != nil || !found.IsZero() {
		t.Errorf("unknown credential must not be found: %v %v", found, err)
	}
	creds, err := store.Users.GetAllCreds(uid, "email", true)
	if err != nil || len(creds) != 1 || creds[0].Value != piiEmailOf(login) {
		t.Errorf("GetAllCreds: %+v %v", creds, err)
	}
	if active, err := store.Users.GetActiveCred(uid, "email"); err != nil || active != nil {
		t.Errorf("a validated credential is not active: %+v %v", active, err)
	}

	// Search by personal tag.
	caller := piiCaller
	subs, err := store.Users.FindSubs(caller, "", [][]string{{"email:" + piiEmailOf(login)}}, nil, false)
	if err != nil || len(subs) != 1 || subs[0].Topic != uid.UserId() {
		t.Fatalf("FindSubs by email: %+v %v", subs, err)
	}
	if fn, _ := subs[0].GetPublic().(map[string]any)["fn"].(string); fn != "Alice "+login {
		t.Errorf("FindSubs Public: %v", subs[0].GetPublic())
	}
	if len(subs[0].Private.([]string)) != 1 || subs[0].Private.([]string)[0] != "email:"+piiEmailOf(login) {
		t.Errorf("FindSubs matched tags: %v", subs[0].Private)
	}
	subs, err = store.Users.FindSubs(caller, "", [][]string{{"email:" + piiEmailOf(login)}, {wantTags[len(wantTags)-1]}}, []string{"basic:" + login}, false)
	if err != nil || len(subs) != 1 {
		t.Errorf("FindSubs required/optional: %+v %v", subs, err)
	}
	subs, err = store.Users.FindSubs(caller, "", [][]string{{"email:nobody@example.com"}}, nil, false)
	if err != nil || len(subs) != 0 {
		t.Errorf("unknown email found: %+v %v", subs, err)
	}
	if id, err := store.Users.FindOne("email:" + piiEmailOf(login)); err != nil || id != uid.UserId() {
		t.Errorf("FindOne: %q %v", id, err)
	}
	if id, err := store.Users.FindOne("basic:" + login); err != nil || id != uid.UserId() {
		t.Errorf("FindOne basic: %q %v", id, err)
	}
}

// piiCheckStored verifies that nothing personal is in plaintext.
func piiCheckStored(t *testing.T, uid types.Uid, login, kid string) {
	t.Helper()
	if v := piiOne(t, "SELECT uname FROM auth WHERE userid=$1", store.DecodeUid(uid)); !strings.HasPrefix(v, "enc1:"+kid+":") {
		t.Errorf("auth.uname not sealed: %q", v)
	}
	if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1 AND tag LIKE 'enc1:%'", store.DecodeUid(uid)); n != "2" {
		t.Errorf("personal tags sealed: %s, want 2", n)
	}
	if v := piiOne(t, "SELECT tag FROM usertags WHERE userid=$1 AND tag NOT LIKE 'enc1:%'", store.DecodeUid(uid)); v != "city:sf" {
		t.Errorf("other tags must stay plaintext: %q", v)
	}
	if v := piiOne(t, "SELECT tags::text FROM users WHERE id=$1", store.DecodeUid(uid)); !strings.Contains(v, "enc1:") || strings.Contains(v, piiEmailOf(login)) {
		t.Errorf("users.tags: %s", v)
	}
	if v := piiOne(t, "SELECT public::text FROM users WHERE id=$1", store.DecodeUid(uid)); !strings.Contains(v, "itango.enc") || strings.Contains(v, "Alice") {
		t.Errorf("users.public: %s", v)
	}
	if v := piiOne(t, "SELECT value FROM credentials WHERE userid=$1", store.DecodeUid(uid)); !strings.HasPrefix(v, "enc1:"+kid+":") {
		t.Errorf("credentials.value not sealed: %q", v)
	}
	if v := piiOne(t, "SELECT synthetic FROM credentials WHERE userid=$1", store.DecodeUid(uid)); !strings.HasPrefix(v, "email:enc1:") {
		t.Errorf("credentials.synthetic not sealed: %q", v)
	}
	// What the database holds for this user must not contain the personal data.
	var leaked int
	db.QueryRow(ctx, `SELECT
		(SELECT COUNT(*) FROM auth WHERE userid=$1 AND uname LIKE '%'+$2) +
		(SELECT COUNT(*) FROM usertags WHERE userid=$1 AND (tag LIKE '%'+$3 OR tag LIKE '%'+$2)) +
		(SELECT COUNT(*) FROM users WHERE id=$1 AND (tags::text LIKE '%'+$3 OR public::text LIKE '%Alice')) +
		(SELECT COUNT(*) FROM credentials WHERE userid=$1 AND (value LIKE '%'+$3 OR synthetic LIKE '%'+$3))`,
		store.DecodeUid(uid), login, piiEmailOf(login)).Scan(&leaked)
	if leaked != 0 {
		t.Errorf("%d column(s) still hold personal data in plaintext", leaked)
	}
}

// TestPiiStoreRoundTrip runs the whole path with encryption off (upstream
// behaviour: everything in plaintext) and on.
func TestPiiStoreRoundTrip(t *testing.T) {
	for _, enc := range []string{"off", "on"} {
		t.Run(enc, func(t *testing.T) {
			piiConfig(t, "")
			if enc == "on" {
				piiConfig(t, "k1", "k1")
			}
			piiStore(t)
			piiCleanup(t)
			piiCaller = piiUser(t, "pcaller")
			uid := piiUser(t, "pipii")
			email := piiEmailOf("pipii")
			if enc == "on" {
				piiCheckStored(t, uid, "pipii", "k1")
			} else if v := piiOne(t, "SELECT uname FROM auth WHERE userid=$1", store.DecodeUid(uid)); v != "basic:pipii" {
				t.Errorf("with encryption off the login must be plaintext: %q", v)
			}
			piiCheckReads(t, uid, "pipii")

			// Tags change: add, remove, reset.
			tags, err := store.Users.UpdateTags(uid, []string{"tel:+15550001111"}, []string{"city:sf"}, nil)
			if err != nil || strings.Join(tags, "|") != "email:"+email+"|basic:pipii|tel:+15550001111" {
				t.Errorf("UpdateTags: %v %v", tags, err)
			}
			piiCheckReads(t, uid, "pipii", "email:"+email, "basic:pipii", "tel:+15550001111")
			if _, err = store.Users.FindSubs(piiCaller, "", [][]string{{"city:sf"}}, nil, false); err != nil {
				t.Fatal(err)
			} else if subs, _ := store.Users.FindSubs(piiCaller, "", [][]string{{"city:sf"}}, nil, false); len(subs) != 0 {
				t.Errorf("removed tag still found: %+v", subs)
			}
			if tags, err = store.Users.UpdateTags(uid, nil, nil, []string{"email:" + email}); err != nil || len(tags) != 1 || tags[0] != "email:"+email {
				t.Errorf("UpdateTags reset: %v %v", tags, err)
			}
			if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1", store.DecodeUid(uid)); n != "1" {
				t.Errorf("rows in usertags after reset: %s", n)
			}

			// Profile update.
			err = store.Users.Update(uid, map[string]any{
				"Public": map[string]any{"fn": "Alice Renamed"},
				"Tags":   types.StringSlice{"email:" + email, "city:ny"}})
			if err != nil {
				t.Fatal(err)
			}
			if user, _ := store.Users.Get(uid); user == nil || user.Public.(map[string]any)["fn"] != "Alice Renamed" ||
				strings.Join(user.Tags, "|") != "email:"+email+"|city:ny" {
				t.Errorf("after Update: %+v", user)
			}
			if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1", store.DecodeUid(uid)); n != "2" {
				t.Errorf("usertags after Update: %s", n)
			}
			if subs, _ := store.Users.FindSubs(piiCaller, "", [][]string{{"email:" + email}}, nil, false); len(subs) != 1 ||
				subs[0].GetPublic().(map[string]any)["fn"] != "Alice Renamed" {
				t.Errorf("FindSubs after Update: %+v", subs)
			}

			// Topic with a personal tag and a profile.
			tpc := &types.Topic{ObjHeader: types.ObjHeader{Id: piiTopic}, State: types.StateOK,
				Public: map[string]any{"fn": "Pii Group"}, Tags: []string{"email:" + email, "travel"}}
			if err = store.Topics.Create(tpc, uid, nil); err != nil {
				t.Fatal(err)
			}
			got, err := store.Topics.Get(piiTopic)
			if err != nil || got == nil || got.Public.(map[string]any)["fn"] != "Pii Group" ||
				strings.Join(got.Tags, "|") != "email:"+email+"|travel" {
				t.Fatalf("Topics.Get: %+v %v", got, err)
			}
			if v := piiOne(t, "SELECT public::text FROM topics WHERE name=$1", piiTopic); enc == "on" && (!strings.Contains(v, "itango.enc") || strings.Contains(v, "Pii Group")) {
				t.Errorf("topics.public: %s", v)
			}
			members, err := store.Topics.GetUsers(piiTopic, nil)
			if err != nil || len(members) != 1 || members[0].GetPublic() == nil {
				t.Errorf("Topics.GetUsers: %+v %v", members, err)
			}
			if err = store.Topics.Update(piiTopic, map[string]any{"Public": map[string]any{"fn": "Pii Renamed"},
				"Tags": types.StringSlice{"email:" + email}}); err != nil {
				t.Fatal(err)
			}
			subs, err := store.Users.FindSubs(piiCaller, "", [][]string{{"email:" + email}}, nil, false)
			if err != nil || len(subs) != 2 {
				t.Fatalf("FindSubs user+topic: %+v %v", subs, err)
			}
			for _, s := range subs {
				if fn, _ := s.GetPublic().(map[string]any)["fn"].(string); fn == "" || strings.HasPrefix(fn, "enc1") {
					t.Errorf("sealed profile reported: %v", s.GetPublic())
				}
			}
			if err = store.Topics.Delete(piiTopic, false, true); err != nil {
				t.Fatal(err)
			}

			// Second credential, unvalidated, then deleted by value.
			if _, err = store.Users.UpsertCred(&types.Credential{User: uid.String(), Method: "tel", Value: "+15550002222", Resp: "1234"}); err != nil {
				t.Fatal(err)
			}
			if active, err := store.Users.GetActiveCred(uid, "tel"); err != nil || active == nil || active.Value != "+15550002222" {
				t.Errorf("GetActiveCred: %+v %v", active, err)
			}
			if creds, err := store.Users.GetAllCreds(uid, "", false); err != nil || len(creds) != 2 {
				t.Errorf("GetAllCreds all: %+v %v", creds, err)
			}
			// Upserting a value that is already validated is refused.
			if _, err = store.Users.UpsertCred(&types.Credential{User: uid.String(), Method: "email", Value: email}); err == nil {
				t.Error("validated credential upserted twice")
			}
			if err = store.Users.DelCred(uid, "tel", "+15550002222"); err != nil {
				t.Fatal(err)
			}
			if active, err := store.Users.GetActiveCred(uid, "tel"); err != nil || active != nil {
				t.Errorf("deleted credential is still active: %+v %v", active, err)
			}

			// Login and records are removed.
			if err = store.Users.DelAuthRecords(uid, "basic"); err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, err = store.Users.GetAuthUniqueRecord("basic", "pipii"); err != nil {
				t.Fatal(err)
			}
			if err = store.Users.Delete(uid, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestPiiLegacyPlaintextRows: rows written before encryption was enabled are
// read, found by lookup, and sealed when written again.
func TestPiiLegacyPlaintextRows(t *testing.T) {
	piiConfig(t, "")
	piiStore(t)
	piiCleanup(t)
	piiCaller = piiUser(t, "pcaller")
	uid := piiUser(t, "legacy")
	if v := piiOne(t, "SELECT uname FROM auth WHERE userid=$1", store.DecodeUid(uid)); v != "basic:legacy" {
		t.Fatalf("fixture must be plaintext: %q", v)
	}

	// Encryption is switched on.
	piiConfig(t, "k1", "k1")
	piiCheckReads(t, uid, "legacy")

	// A tag added now is sealed; the rows written earlier are untouched.
	if _, err := store.Users.UpdateTags(uid, []string{"tel:+15550003333"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1 AND tag LIKE 'enc1:k1:%'", store.DecodeUid(uid)); n != "1" {
		t.Errorf("rows sealed on write: %s, want 1", n)
	}
	if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1 AND tag NOT LIKE 'enc1:%'", store.DecodeUid(uid)); n != "3" {
		t.Errorf("rows written earlier must be left alone: %s", n)
	}
	piiCheckReads(t, uid, "legacy", "email:"+piiEmailOf("legacy"), "basic:legacy", "city:sf", "tel:+15550003333")

	// Resetting the tags writes every row again: all of them are sealed.
	tags, err := store.Users.UpdateTags(uid, nil, nil, []string{"email:" + piiEmailOf("legacy"), "basic:legacy", "city:sf"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tags, "|") != "email:"+piiEmailOf("legacy")+"|basic:legacy|city:sf" {
		t.Errorf("reset returned %v", tags)
	}
	if n := piiOne(t, "SELECT COUNT(*) FROM usertags WHERE userid=$1 AND tag NOT LIKE 'enc1:%' AND tag!='city:sf'", store.DecodeUid(uid)); n != "0" {
		t.Errorf("rows not sealed on write: %s", n)
	}
	piiCheckReads(t, uid, "legacy")

	// A login added for the same name as a legacy plaintext row does not
	// collide on the unique index; the lookup reports the sealed one first.
	other := piiUser(t, "pother")
	if err := store.Users.AddAuthRecord(other, auth.LevelAuth, "oidc", "legacy", []byte("s"), types.TimeNow()); err != nil {
		t.Fatal(err)
	}
	if found, _, _, _, err := store.Users.GetAuthUniqueRecord("oidc", "legacy"); err != nil || found != other {
		t.Errorf("GetAuthUniqueRecord prefers the sealed row: %v %v", found, err)
	}

	// An existing login is re-written through UpdateAuthRecord.
	piiConfig(t, "")
	uid2 := piiUser(t, "legacy2")
	_ = uid2
	piiConfig(t, "k1", "k1")
	if err := store.Users.UpdateAuthRecord(uid2, auth.LevelAuth, "basic", "legacy2", []byte("secret2"), types.TimeNow()); err != nil {
		t.Fatal(err)
	}
	if v := piiOne(t, "SELECT uname FROM auth WHERE userid=$1", store.DecodeUid(uid2)); !strings.HasPrefix(v, "enc1:k1:") {
		t.Errorf("auth row not sealed by UpdateAuthRecord: %q", v)
	}
	piiCheckReads(t, uid2, "legacy2")

	// A plaintext credential row is deleted by value.
	if err := store.Users.DelCred(uid, "email", piiEmailOf("legacy")); err != nil {
		t.Fatal(err)
	}
	if n := piiOne(t, "SELECT COUNT(*) FROM credentials WHERE userid=$1", store.DecodeUid(uid)); n != "0" {
		t.Errorf("plaintext credential not deleted: %s", n)
	}

	// Encryption switched off again: sealed rows are returned sealed, the
	// server does not crash.
	piiConfig(t, "")
	// The server splits the stored "<scheme>:<login>" on ':' and gets the key id
	// instead of a login: the account cannot log in until a key ring is back.
	if unique, _, _, _, err := store.Users.GetAuthRecord(uid2, "basic"); err != nil || unique != "k1" {
		t.Errorf("with encryption off a sealed row cannot be read back: %q %v", unique, err)
	}
}

// TestPiiKeyRotation: rows sealed with a retired key are read and found until
// the key is removed from the ring.
func TestPiiKeyRotation(t *testing.T) {
	piiConfig(t, "k1", "k1")
	piiStore(t)
	piiCleanup(t)
	piiCaller = piiUser(t, "pcaller")
	uid := piiUser(t, "rotate")
	piiCheckStored(t, uid, "rotate", "k1")

	// Rotate: k2 seals, k1 still opens.
	piiConfig(t, "k2", "k1", "k2")
	piiCheckReads(t, uid, "rotate")
	if _, err := store.Users.UpdateTags(uid, []string{"tel:+15550004444"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if v := piiOne(t, "SELECT tag FROM usertags WHERE userid=$1 AND tag LIKE 'enc1:k2:%'", store.DecodeUid(uid)); v == "" {
		t.Error("new row not sealed with the active key")
	}
	piiCheckReads(t, uid, "rotate", "email:"+piiEmailOf("rotate"), "basic:rotate", "city:sf", "tel:+15550004444")
	if _, err := store.Users.UpsertCred(&types.Credential{User: uid.String(), Method: "tel", Value: "+15550005555"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Users.ConfirmCred(uid, "tel"); err != nil {
		t.Fatal(err)
	}
	if found, err := store.Users.GetByCred("tel", "+15550005555"); err != nil || found != uid {
		t.Errorf("GetByCred of a credential sealed with k2: %v %v", found, err)
	}
	if found, err := store.Users.GetByCred("email", piiEmailOf("rotate")); err != nil || found != uid {
		t.Errorf("GetByCred of a credential sealed with k1: %v %v", found, err)
	}

	// k1 removed: its rows are unreadable and not found.
	piiConfig(t, "k2", "k2")
	if found, _, _, _, err := store.Users.GetAuthUniqueRecord("basic", "rotate"); err != nil || !found.IsZero() {
		t.Errorf("a row sealed with a removed key must not be found: %v %v", found, err)
	}
	if found, err := store.Users.GetByCred("email", piiEmailOf("rotate")); err != nil || !found.IsZero() {
		t.Errorf("credential sealed with a removed key must not be found: %v %v", found, err)
	}
	if _, err := store.Users.Get(uid); err == nil {
		t.Error("Users.Get of a profile sealed with a removed key must fail")
	}
	if subs, err := store.Users.FindSubs(piiCaller, "", [][]string{{"email:" + piiEmailOf("rotate")}}, nil, false); err != nil {
		t.Error(err)
	} else if len(subs) != 0 {
		t.Errorf("tag sealed with a removed key found: %+v", subs)
	}
	if creds, err := store.Users.GetAllCreds(uid, "tel", true); err != nil || len(creds) != 1 || creds[0].Value != "+15550005555" {
		t.Errorf("a credential sealed with the active key must be read: %+v %v", creds, err)
	}

	// The one-shot conversion of tinode-db -encrypt-pii, on this adapter's columns.
	piiConfig(t, "k3", "k1", "k3")
	rows, err := db.Query(ctx, "SELECT uname FROM auth WHERE userid=$1", store.DecodeUid(uid))
	if err != nil {
		t.Fatal(err)
	}
	var stale int
	for rows.Next() {
		var v string
		rows.Scan(&v)
		if re, err := store.ReencryptPiiString(store.FieldAuthUname, v); err != nil || !strings.HasPrefix(re, "enc1:k3:") {
			t.Errorf("ReencryptPiiString: %q %v", re, err)
		} else {
			stale++
		}
	}
	rows.Close()
	if stale != 1 {
		t.Errorf("rows to seal again: %d", stale)
	}
}

// TestUpgradeWidensPiiColumns: the step 117 -> 118 widens the columns that
// hold personal data.
func TestUpgradeWidensPiiColumns(t *testing.T) {
	oldWidth := map[string]string{"auth.uname": "32", "credentials.value": "128", "credentials.synthetic": "192",
		"usertags.tag": "96", "topictags.tag": "96"}
	for col, width := range oldWidth {
		table, column, _ := strings.Cut(col, ".")
		if _, err := db.Exec(ctx, "ALTER TABLE "+table+" ALTER COLUMN "+column+" TYPE VARCHAR("+width+")"); err != nil {
			t.Fatalf("%s: %v", col, err)
		}
	}
	if _, err := db.Exec(ctx, `UPDATE kvmeta SET value='117' WHERE "key"='version'`); err != nil {
		t.Fatal(err)
	}

	// A fresh adapter reads the stored version, not a cached one.
	fresh := backend.GetTestAdapter()
	defer fresh.Close()
	if err := fresh.Open(config.Adapters["postgres"]); err != nil {
		t.Fatal(err)
	}
	if v, err := fresh.GetDbVersion(); err != nil || v != 117 {
		t.Fatalf("version before upgrade: %d %v", v, err)
	}
	if err := fresh.UpgradeDb(); err != nil {
		t.Fatal(err)
	}
	if v, err := fresh.GetDbVersion(); err != nil || v != 118 {
		t.Errorf("version after upgrade: %d %v", v, err)
	}
	for col := range oldWidth {
		table, column, _ := strings.Cut(col, ".")
		if dt := piiOne(t, "SELECT data_type FROM information_schema.columns WHERE table_name=$1 AND column_name=$2", table, column); dt != "text" {
			t.Errorf("%s is %s after the upgrade", col, dt)
		}
	}
	if err := adp.CheckDbVersion(); err != nil {
		t.Errorf("the open adapter must accept the schema after the upgrade: %v", err)
	}
}

// A message with an attachment must be linked to the uploaded file, with
// encryption on as well: the store seals a copy of the message, and the
// database id lands on the copy.
func TestMessageAttachmentLinkWithEncryption(t *testing.T) {
	piiConfig(t, "k1", "k1")
	piiStore(t)
	piiCleanup(t)
	if err := store.Store.UseMediaHandler("fs", `{"upload_dir": "`+t.TempDir()+`"}`); err != nil {
		t.Fatal(err)
	}
	uid := piiUser(t, "attach")
	fd := &types.FileDef{ObjHeader: types.ObjHeader{Id: store.Store.GetUidString()}, User: uid.String(), MimeType: "image/png", Size: 4}
	if err := store.Files.StartUpload(fd); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Files.FinishUpload(fd, true, 4); err != nil {
		t.Fatal(err)
	}
	url := "/v0/file/s/" + fd.Id + ".png"
	if store.Store.GetMediaHandler().GetIdFromUrl(url).IsZero() {
		t.Fatalf("the file id is not recognised in %s", url)
	}
	tpc := &types.Topic{ObjHeader: types.ObjHeader{Id: piiTopic}, State: types.StateOK}
	if err := store.Topics.Create(tpc, uid, nil); err != nil {
		t.Fatal(err)
	}
	msg := &types.Message{ObjHeader: types.ObjHeader{Id: piiTopic}, Topic: piiTopic, From: uid.String(),
		Content: "with attachment " + fd.Id}
	if err, _ := store.Messages.Save(msg, []string{url}, false); err != nil {
		t.Fatal(err)
	}

	// The message carries the id of the stored row (a small serial), not the
	// one the store made up before saving.
	var stored int64
	if err := db.QueryRow(ctx, "SELECT id FROM messages WHERE topic=$1 AND seqid=$2", piiTopic, msg.SeqId).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if int64(msg.Uid()) != stored {
		t.Errorf("message id after save: %d, the stored row is %d", int64(msg.Uid()), stored)
	}
	// The link points at the stored row and at the uploaded file.
	var links int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM filemsglinks WHERE msgid=$1 AND fileid=$2", stored, store.DecodeUid(types.ParseUid(fd.Id))).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if links != 1 {
		t.Errorf("the message is not linked to its file: %d link(s)", links)
	}
}
