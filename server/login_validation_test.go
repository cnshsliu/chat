package main

import (
	"os"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/auth"
	"github.com/tinode/chat/server/auth/mock_auth"
	"github.com/tinode/chat/server/logs"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/mock_store"
	"github.com/tinode/chat/server/store/types"
	"github.com/tinode/chat/server/validate"
)

// The store registers a validator once; the tests share it and give it their
// own counter.
var registerFake sync.Once

type sharedValidator struct {
	mu    sync.Mutex
	inner *fakeValidator
}

var sharedFake = &sharedValidator{}

// fakeValidator stands in for the email validator (registered as "fakeemail",
// so that tests of the real one do not clash with it): it counts the validation
// messages it is asked to send and accepts one code.
type fakeValidator struct {
	mu       sync.Mutex
	requests int
	// The code Check accepts; "" accepts nothing.
	accepts string
}

func (v *fakeValidator) Init(jsonconf string) error { return nil }
func (v *fakeValidator) IsInitialized() bool        { return true }
func (v *fakeValidator) PreCheck(cred string, params map[string]any) (string, error) {
	return "email:" + cred, nil
}
func (v *fakeValidator) Request(user types.Uid, cred, lang, resp string, tmpToken []byte) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.requests++
	return true, nil
}
func (v *fakeValidator) ResetSecret(cred, scheme, lang string, tmpToken []byte, params map[string]any) error {
	return nil
}
func (v *fakeValidator) Check(user types.Uid, resp string) (string, error) {
	if v.accepts != "" && resp == v.accepts {
		return "alice@example.com", nil
	}
	return "", types.ErrCredentials
}
func (v *fakeValidator) Remove(user types.Uid, value string) error { return nil }
func (v *fakeValidator) Delete(user types.Uid) error               { return nil }
func (v *fakeValidator) TempAuthScheme() (string, error)           { return "code", nil }

// A login whose email is not confirmed yet: the password is accepted, the reply
// asks for the code, and the validation message is (re)sent.
func loginWithUnconfirmedEmail(t *testing.T, code string) (*ServerComMessage, *fakeValidator, *gomock.Controller) {
	t.Helper()
	logs.Init(os.Stderr, "stdFlags")
	ctrl := gomock.NewController(t)
	ss := mock_store.NewMockPersistentStorageInterface(ctrl)
	users := mock_store.NewMockUsersPersistenceInterface(ctrl)
	aa := mock_auth.NewMockAuthHandler(ctrl)
	validator := &fakeValidator{accepts: "424242"}

	uid := types.Uid(1)
	previousStore := store.Store
	store.Store = ss
	authRec := &auth.Rec{Uid: uid, AuthLevel: auth.LevelAuth, State: types.StateOK}
	ss.EXPECT().GetLogicalAuthHandler("basic").Return(aa)
	ss.EXPECT().GetValidator("fakeemail").Return(&routedValidator{}).AnyTimes()
	aa.EXPECT().Authenticate(gomock.Any(), gomock.Any()).Return(authRec, nil, nil)
	ss.EXPECT().GetLogicalAuthHandler("token").Return(aa).AnyTimes()
	aa.EXPECT().GenSecret(authRec).Return([]byte("token"), types.TimeNow(), nil).AnyTimes()
	// No credential is validated yet; one is on file.
	users.EXPECT().GetAllCreds(uid, "", true).Return(nil, nil)
	if code == "" {
		// Nothing was tried: a new message is sent.
		users.EXPECT().GetActiveCred(uid, "fakeemail").Return(&types.Credential{Method: "email", Value: "alice@example.com"}, nil)
	}
	if code == "424242" {
		users.EXPECT().UpdateTags(uid, gomock.Any(), nil, nil).Return([]string{"email:alice@example.com"}, nil)
	}

	previous, previousUsers, previousDefs := globals.authValidators, store.Users, globals.validators
	globals.authValidators = map[auth.Level][]string{auth.LevelAuth: {"fakeemail"}}
	// The definition makes the method known to normalizeCredentials.
	globals.validators = map[string]credValidator{"fakeemail": {addToTags: true}}
	store.Users = users
	t.Cleanup(func() {
		globals.authValidators, globals.validators = previous, previousDefs
		store.Users = previousUsers
		store.Store = previousStore
	})
	registerFake.Do(func() { store.RegisterValidator("fakeemail", &routedValidator{}) })
	// Each test has its own counter: swap the one the registered validator reports to.
	sharedFake.mu.Lock()
	prevValidator := sharedFake.inner
	sharedFake.inner = validator
	sharedFake.mu.Unlock()
	t.Cleanup(func() { sharedFake.inner = prevValidator })

	s := &Session{send: make(chan any, 10), authLvl: auth.LevelAuth, ver: 16, lang: "en"}
	wg := sync.WaitGroup{}
	r := responses{}
	wg.Add(1)
	go s.testWriteLoop(&r, &wg)
	msg := &ClientComMessage{Login: &MsgClientLogin{Id: "123", Scheme: "basic", Secret: []byte("secret")}}
	if code != "" {
		msg.Login.Cred = []MsgCredClient{{Method: "fakeemail", Response: code}}
	}
	s.dispatch(msg)
	close(s.send)
	wg.Wait()

	if len(r.messages) != 1 {
		t.Fatalf("responses: expected 1, received %d", len(r.messages))
	}
	return r.messages[0].(*ServerComMessage), validator, ctrl
}

func TestLoginUnconfirmedEmail(t *testing.T) {
	resp, validator, _ := loginWithUnconfirmedEmail(t, "")
	if resp.Ctrl == nil || resp.Ctrl.Code != 300 {
		t.Fatalf("expected ctrl 300 'validate credentials', got %+v", resp.Ctrl)
	}
	if params, ok := resp.Ctrl.Params.(map[string]any); !ok || len(params["cred"].([]string)) != 1 || params["cred"].([]string)[0] != "fakeemail" {
		t.Fatalf("the reply must name the email as unconfirmed: %+v", resp.Ctrl.Params)
	}
	if validator.requests != 1 {
		t.Errorf("expected one validation message, got %d", validator.requests)
	}
}

func TestLoginWrongCodeMailsNothing(t *testing.T) {
	_, validator, _ := loginWithUnconfirmedEmail(t, "000000")
	if validator.requests != 0 {
		t.Errorf("a wrong code must not send a new message, got %d", validator.requests)
	}
}

func TestLoginRightCode(t *testing.T) {
	resp, validator, _ := loginWithUnconfirmedEmail(t, "424242")
	if resp.Ctrl == nil || resp.Ctrl.Code != 200 {
		t.Fatalf("expected ctrl 200, got %+v", resp.Ctrl)
	}
	if validator.requests != 0 {
		t.Errorf("a confirmed email must not be mailed again, got %d", validator.requests)
	}
}

// The validator the store knows: it forwards to the test that runs now.
type routedValidator struct{}

func (routedValidator) current() *fakeValidator {
	sharedFake.mu.Lock()
	defer sharedFake.mu.Unlock()
	return sharedFake.inner
}

func (r *routedValidator) Init(jsonconf string) error { return nil }
func (r *routedValidator) IsInitialized() bool        { return true }
func (r *routedValidator) PreCheck(cred string, params map[string]any) (string, error) {
	return "email:" + cred, nil
}
func (r *routedValidator) Request(user types.Uid, cred, lang, resp string, tmpToken []byte) (bool, error) {
	v := r.current()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.requests++
	return true, nil
}
func (r *routedValidator) ResetSecret(cred, scheme, lang string, tmpToken []byte, params map[string]any) error {
	return nil
}
func (r *routedValidator) Check(user types.Uid, resp string) (string, error) {
	v := r.current()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.accepts != "" && resp == v.accepts {
		return "alice@example.com", nil
	}
	return "", types.ErrCredentials
}
func (r *routedValidator) Remove(user types.Uid, value string) error { return nil }
func (r *routedValidator) Delete(user types.Uid) error               { return nil }
func (r *routedValidator) TempAuthScheme() (string, error)           { return "code", nil }

var _ validate.Validator = (*routedValidator)(nil)
