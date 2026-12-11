package main

import (
	"os"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/auth"
	"github.com/tinode/chat/server/logs"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/mock_store"
	"github.com/tinode/chat/server/store/types"
)

// helloReply sends {hi} to a session and returns the ctrl.
func helloReply(t *testing.T, s *Session) *MsgServerCtrl {
	t.Helper()
	wg := sync.WaitGroup{}
	r := responses{}
	wg.Add(1)
	go s.testWriteLoop(&r, &wg)
	s.dispatch(&ClientComMessage{Hi: &MsgClientHi{Id: "1", Version: "1", UserAgent: "test", Lang: "en-GB"}})
	close(s.send)
	wg.Wait()
	if len(r.messages) != 1 {
		t.Fatalf("responses: expected 1, received %d", len(r.messages))
	}
	if c := r.messages[0].(*ServerComMessage).Ctrl; c != nil {
		return c
	}
	t.Fatalf("not a ctrl reply: %+v", r.messages[0])
	return nil
}

func withAbuseLogin(t *testing.T, login string, lookup func(users *mock_store.MockUsersPersistenceInterface)) {
	t.Helper()
	logs.Init(os.Stderr, "stdFlags")
	ctrl := gomock.NewController(t)
	users := mock_store.NewMockUsersPersistenceInterface(ctrl)
	if lookup != nil {
		lookup(users)
	}
	previousUsers, previousLogin := store.Users, globals.abuseReportLogin
	store.Users = users
	globals.abuseReportLogin = login
	globals.abuseReportUser = ""
	// Resolved again by this test.
	globals.abuseReportUser, globals.abuseReportWarned = "", false
	t.Cleanup(func() {
		store.Users, globals.abuseReportLogin = previousUsers, previousLogin
		globals.abuseReportUser, globals.abuseReportWarned = "", false
		ctrl.Finish()
	})
}

// The {hi} reply names the account that receives abuse reports.
func TestHelloNamesAbuseReportAccount(t *testing.T) {
	desk := types.ParseUserId("usrAbuseDesk00")
	withAbuseLogin(t, "abuse0", func(users *mock_store.MockUsersPersistenceInterface) {
		users.EXPECT().GetAuthUniqueRecord("basic", "abuse0").Return(desk, auth.LevelAuth, nil, types.TimeNow(), nil)
	})
	s := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	params := helloReply(t, s).Params.(map[string]any)
	if params["abuseReport"] != desk.UserId() {
		t.Errorf("abuseReport = %v, want %s", params["abuseReport"], desk.UserId())
	}
	// Resolved once: a second session does not ask the store again.
	s2 := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if helloReply(t, s2).Params.(map[string]any)["abuseReport"] != desk.UserId() {
		t.Error("the account was not remembered")
	}
}

// Without a configured login, or with a login nobody has, the reply has no such field.
func TestHelloWithoutAbuseReportAccount(t *testing.T) {
	withAbuseLogin(t, "", nil)
	s := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if _, found := helloReply(t, s).Params.(map[string]any)["abuseReport"]; found {
		t.Error("abuseReport must be absent when no login is configured")
	}

	withAbuseLogin(t, "nobody", func(users *mock_store.MockUsersPersistenceInterface) {
		users.EXPECT().GetAuthUniqueRecord("basic", "nobody").Return(types.ZeroUid, auth.LevelNone, nil, types.TimeNow(), nil)
	})
	s2 := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if _, found := helloReply(t, s2).Params.(map[string]any)["abuseReport"]; found {
		t.Error("abuseReport must be absent when the login is unknown")
	}
}

// The desk account may be created after the server started: reports turn
// themselves on at the next hello, without a restart, and stop being looked up
// once found.
func TestHelloRetriesUnknownAbuseAccount(t *testing.T) {
	desk := types.ParseUserId("usrAbuseDesk01")
	withAbuseLogin(t, "abuse0", func(users *mock_store.MockUsersPersistenceInterface) {
		gomock.InOrder(
			users.EXPECT().GetAuthUniqueRecord("basic", "abuse0").
				Return(types.ZeroUid, auth.LevelNone, nil, types.TimeNow(), nil),
			users.EXPECT().GetAuthUniqueRecord("basic", "abuse0").
				Return(desk, auth.LevelAuth, nil, types.TimeNow(), nil),
		)
	})

	s := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if _, found := helloReply(t, s).Params.(map[string]any)["abuseReport"]; found {
		t.Error("abuseReport must be absent while the account does not exist")
	}

	// The account exists now: this hello asks again and finds it.
	s2 := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if got := helloReply(t, s2).Params.(map[string]any)["abuseReport"]; got != desk.UserId() {
		t.Errorf("abuseReport = %v, want %s once the account exists", got, desk.UserId())
	}

	// The third session is served from memory: a further lookup would fail the
	// expectations above.
	s3 := &Session{send: make(chan any, 10), uid: types.Uid(1), authLvl: auth.LevelAuth}
	if got := helloReply(t, s3).Params.(map[string]any)["abuseReport"]; got != desk.UserId() {
		t.Errorf("abuseReport = %v, want the remembered %s", got, desk.UserId())
	}
}
