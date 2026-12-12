package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/media"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/mock_store"
	"github.com/tinode/chat/server/store/types"
)

// A media handler for the direct-upload tests. It satisfies media.Handler by embedding
// the interface — none of those methods is called here — and adds the optional
// capability. Without the capability it stands for the file system handler.
type directHandler struct {
	media.Handler

	loc      *media.DirectUpload
	locErr   error
	url      string
	size     int64
	compErr  error
	deleted  []string
	reserved *types.FileDef
	claim    int64
}

func (h *directHandler) UploadLocation(fdef *types.FileDef, size int64) (*media.DirectUpload, error) {
	h.reserved = fdef
	h.claim = size
	return h.loc, h.locErr
}

func (h *directHandler) CompleteUpload(fdef *types.FileDef) (string, int64, error) {
	return h.url, h.size, h.compErr
}

func (h *directHandler) Delete(locations []string) error {
	h.deleted = append(h.deleted, locations...)
	return nil
}

// proxyOnlyHandler implements media.Handler only.
type proxyOnlyHandler struct {
	media.Handler
}

type uploadEnv struct {
	proxy *proxyOnlyHandler
	files *mock_store.MockFilePersistenceInterface
	msg   *ServerComMessage
}

// The mocks must be in place before the request is answered, so the environment and the
// runner are handed out separately. Direct upload requests carry everything in the query:
// no body is ever read.
func newDirectEnv(t *testing.T, mh media.Handler, max int64) (*uploadEnv, func(target string, uid types.Uid)) {
	t.Helper()

	ctrl := gomock.NewController(t)
	previousStore, previousFiles := store.Store, store.Files
	storage := mock_store.NewMockPersistentStorageInterface(ctrl)
	storage.EXPECT().GetUidString().Return("usAeHKQh0n").AnyTimes()
	store.Store = storage
	files := mock_store.NewMockFilePersistenceInterface(ctrl)
	store.Files = files

	oldMax, oldGc := globals.maxFileUploadSize, globals.mediaGcPeriod
	globals.maxFileUploadSize, globals.mediaGcPeriod = max, 0
	t.Cleanup(func() {
		store.Store, store.Files = previousStore, previousFiles
		globals.maxFileUploadSize, globals.mediaGcPeriod = oldMax, oldGc
	})

	env := &uploadEnv{proxy: &proxyOnlyHandler{}, files: files}
	write := func(msg *ServerComMessage, _ error) { env.msg = msg }
	return env, func(target string, uid types.Uid) {
		req := httptest.NewRequest(http.MethodPost, target, nil)
		switch req.FormValue("mode") {
		case "direct":
			largeFileUploadLocation(write, req, uid, "1", types.TimeNow(), mh)
		case "complete":
			largeFileUploadComplete(write, req, uid, "1", types.TimeNow(), mh)
		default:
			t.Fatalf("the mode is missing from %q", target)
		}
	}
}

// The handler the tests hand out: an address which pins the type and the length.
func directOnly() *directHandler {
	return &directHandler{
		loc: &media.DirectUpload{
			URL:     "http://storage.test/ibucket/key?X-Amz-Signature=abc",
			Method:  http.MethodPut,
			Headers: http.Header{"Content-Type": {"image/jpeg"}, "Content-Length": {"4321"}},
			TTL:     900,
		},
	}
}

// A deployment which keeps files on this server has nowhere to send them: mode=direct and
// mode=complete must be refused rather than half-worked, and the plain upload must go on
// working unchanged.
func TestDirectUploadRefusedByProxyingHandler(t *testing.T) {
	env, run := newDirectEnv(t, &proxyOnlyHandler{}, 10000)
	run("/v0/file/u/?mode=direct&size=100&mime=image/jpeg", types.Uid(7))
	if env.msg == nil || env.msg.Ctrl.Code != http.StatusMethodNotAllowed {
		t.Fatalf("want 405, got %+v", env.msg)
	}

	run("/v0/file/u/?mode=complete&fid=usAeHKQh0n", types.Uid(7))
	if env.msg == nil || env.msg.Ctrl.Code != http.StatusMethodNotAllowed {
		t.Fatalf("complete: want 405, got %+v", env.msg)
	}
}

// Nothing may be reserved for a request which cannot be honoured: the reservation is the
// only thing which keeps an abandoned upload from being billed for.
func TestDirectUploadRejectsBadRequests(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"no size", "/v0/file/u/?mode=direct&size=&mime=image/jpeg"},
		{"size is not a number", "/v0/file/u/?mode=direct&size=many&mime=image/jpeg"},
		{"negative size", "/v0/file/u/?mode=direct&size=-1&mime=image/jpeg"},
		{"size above the limit", "/v0/file/u/?mode=direct&size=2000&mime=image/jpeg"},
		{"type outside the allowlist", "/v0/file/u/?mode=direct&size=100&mime=message/rfc822"},
		{"no type", "/v0/file/u/?mode=direct&size=100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := directOnly()
			env, run := newDirectEnv(t, h, 1000)
			env.files.EXPECT().StartUpload(gomock.Any()).Times(0)
			run(tc.target, types.Uid(7))
			if env.msg == nil || env.msg.Ctrl.Code < 400 {
				t.Fatalf("want an error, got %+v", env.msg)
			}
			if h.reserved != nil {
				t.Error("a reservation was made for a request which should never reach the handler")
			}
		})
	}
}

// The client needs the address, the method, the headers the signature covers, and to know
// when the address dies.
func TestDirectUploadLocationResponse(t *testing.T) {
	h := directOnly()
	env, run := newDirectEnv(t, h, 10000)
	run("/v0/file/u/?mode=direct&size=4321&mime=image/jpeg", types.Uid(7))

	if env.msg == nil || env.msg.Ctrl.Code != http.StatusOK {
		t.Fatalf("want 200, got %+v", env.msg)
	}
	params, ok := env.msg.Ctrl.Params.(map[string]any)
	if !ok || params["url"] != h.loc.URL || params["method"] != http.MethodPut {
		t.Fatalf("params = %+v", env.msg.Ctrl.Params)
	}
	headers, ok := params["headers"].(map[string]string)
	if !ok || headers["Content-Type"] != "image/jpeg" || headers["Content-Length"] != "4321" {
		t.Errorf("the signed headers are missing: %#v", params["headers"])
	}
	if expires, _ := params["expires"].(string); expires == "" {
		t.Error("the client is not told when the address stops working")
	}
	// Without the reservation's ID the client cannot complete the upload: the ID is
	// generated here, it is not the message ID the client sent.
	if fid, _ := params["fid"].(string); fid == "" {
		t.Error("the reply does not carry the file ID mode=complete needs")
	}
	// The declared type is what the download will be served as, so it has to survive
	// through the record.
	if h.reserved == nil || h.reserved.MimeType != "image/jpeg" || h.claim != 4321 {
		t.Errorf("reserved = %+v, claim = %d", h.reserved, h.claim)
	}
}

// mode=complete takes the size from the storage: the limit is enforced against what
// arrived rather than against a number in a query string.
func TestDirectUploadComplete(t *testing.T) {
	// Parsed from text which is not a valid uid, ParseUid yields Uid(0): then "another user" would
	// be the owner and the check under test would never run.
	owner := types.Uid(1606000000000000001)
	other := types.Uid(1606000000000000002)

	for _, tc := range []struct {
		name     string
		owner    types.Uid
		status   int
		size     int64
		compErr  error
		wantCode int
		wantDel  bool
	}{
		{"as reserved", owner, types.UploadStarted, 500, nil, http.StatusOK, false},
		{"another user's file", other, types.UploadStarted, 500, nil, http.StatusForbidden, false},
		{"already finished", owner, types.UploadCompleted, 500, nil, http.StatusMethodNotAllowed, false},
		{"nothing was uploaded", owner, types.UploadStarted, 0, types.ErrNotFound, http.StatusNotFound, false},
		{"larger than allowed", owner, types.UploadStarted, 2000, nil, http.StatusRequestEntityTooLarge, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := &types.FileDef{
				ObjHeader: types.ObjHeader{Id: "usAeHKQh0n"},
				Status:    tc.status,
				User:      owner.String(),
				MimeType:  "image/jpeg",
				Location:  "key1",
			}
			record.InitTimes()

			h := directOnly()
			h.url = "/v0/file/s/usAeHKQh0n.jpg"
			h.size = tc.size
			h.compErr = tc.compErr

			env, run := newDirectEnv(t, h, 1000)
			env.files.EXPECT().Get(record.Id).Return(record, nil)
			switch tc.name {
			case "as reserved":
				env.files.EXPECT().FinishUpload(gomock.Any(), true, tc.size).Return(record, nil)
			case "another user's file", "already finished":
				// Not the owner, not in progress: nothing to release.
			default:
				env.files.EXPECT().FinishUpload(gomock.Any(), false, int64(0)).Return(record, nil)
			}
			run("/v0/file/u/?mode=complete&fid=usAeHKQh0n", tc.owner)

			if env.msg == nil {
				t.Fatal("no answer")
			}
			if env.msg.Ctrl.Code != tc.wantCode {
				t.Fatalf("code = %d (%s), want %d", env.msg.Ctrl.Code, env.msg.Ctrl.Text, tc.wantCode)
			}
			if tc.wantDel && len(h.deleted) == 0 {
				t.Error("the oversized object was left in the storage")
			}
			if !tc.wantDel && tc.name == "as reserved" {
				params, _ := env.msg.Ctrl.Params.(map[string]any)
				if params["url"] != h.url || params["size"] != tc.size {
					t.Errorf("params = %+v, want the served url and the measured size", env.msg.Ctrl.Params)
				}
			}
			if tc.name == "another user's file" && len(h.deleted) > 0 {
				t.Error("deleting somebody else's file is not the answer to a wrong owner")
			}
		})
	}
}
