package s3

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/mock_store"
	"github.com/tinode/chat/server/store/types"
)

const (
	testBucket = "ibucket"
	testKeyID  = "AKIATESTTESTTEST"
	testSecret = "testsecret"
	testRegion = "us-east-1"
)

// fakeS3 is a stand-in for an S3-compatible storage: it stores what was PUT, answers
// HEAD with the length it holds, and records the headers of the last upload so a test
// can see what the client actually had to send.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	// Headers of the last PUT, and the query of the last request which carried one.
	lastPut    http.Header
	lastQuery  url.Values
	signedList string
	requests   []string
}

func (f *fakeS3) note(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if q := r.URL.Query(); q.Get("X-Amz-Signature") != "" {
		f.lastQuery = q
		f.signedList = q.Get("X-Amz-SignedHeaders")
	}
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.note(r)
	// The bucket probe of Init(): say it exists, so no creation is attempted.
	if r.URL.Path == "/"+testBucket && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/"+testBucket+"/")

	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.objects[key] = body
		f.lastPut = r.Header.Clone()
		f.mu.Unlock()
		w.Header().Set("ETag", `"6666cd76f96956469e7be39d750cc7d9"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodHead:
		f.mu.Lock()
		obj, found := f.objects[key]
		f.mu.Unlock()
		if !found {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj)))
		w.Header().Set("ETag", `"5d41402abc4b2a76b9719d911017c592"`)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// newTestHandler initializes the handler against a fake storage.
func newTestHandler(t *testing.T) (*awshandler, *fakeS3) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	conf := map[string]any{
		"access_key_id":     testKeyID,
		"secret_access_key": testSecret,
		"region":            testRegion,
		"bucket":            testBucket,
		// host:port, the scheme comes from disable_ssl.
		"endpoint":         strings.TrimPrefix(srv.URL, "http://"),
		"disable_ssl":      true,
		"force_path_style": true,
		"presign_ttl":      900,
		"cors_origins":     []string{"http://localhost:8093"},
	}
	raw, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	ah := &awshandler{}
	if err = ah.Init(string(raw)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return ah, fake
}

func mockFiles(t *testing.T) *mock_store.MockFilePersistenceInterface {
	t.Helper()
	files := mock_store.NewMockFilePersistenceInterface(gomock.NewController(t))
	previous := store.Files
	store.Files = files
	t.Cleanup(func() { store.Files = previous })
	return files
}

// A file record of one's own: the handler only reads Id (for the object key), MimeType
// and User, and store.Store is not initialized in a handler test.
func testFileDef(id int64, mimeType string) *types.FileDef {
	fdef := &types.FileDef{
		ObjHeader: types.ObjHeader{Id: types.Uid(id).String()},
		User:      types.Uid(id + 1).String(),
		MimeType:  mimeType,
	}
	fdef.InitTimes()
	return fdef
}

// The address a client gets must be signed with the content type and the length,
// because the server never sees the bytes to check them itself.
func TestUploadLocationPinsTypeAndLength(t *testing.T) {
	ah, fake := newTestHandler(t)
	files := mockFiles(t)
	fdef := testFileDef(1606000000000001000, "image/jpeg")
	files.EXPECT().StartUpload(gomock.Any()).Return(nil)

	du, err := ah.UploadLocation(fdef, 432156)
	if err != nil {
		t.Fatalf("UploadLocation: %v", err)
	}
	if du.Method != http.MethodPut {
		t.Errorf("method: %q", du.Method)
	}
	u, err := url.Parse(du.URL)
	if err != nil {
		t.Fatalf("the address is not a URL: %v", err)
	}
	q := u.Query()
	if q.Get("X-Amz-Signature") == "" || q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" {
		t.Fatalf("not a signed address: %s", du.URL)
	}
	if q.Get("X-Amz-Expires") != "900" {
		t.Errorf("X-Amz-Expires = %q, want the configured 900", q.Get("X-Amz-Expires"))
	}
	// The reservation must carry a location even though no content exists yet: the
	// garbage collector deletes by location, and without one an abandoned upload
	// would stay in the bucket forever.
	if fdef.Location != fdef.Uid().String32() {
		t.Errorf("location = %q, want %q", fdef.Location, fdef.Uid().String32())
	}

	signed := strings.ToLower(q.Get("X-Amz-SignedHeaders"))
	t.Logf("X-Amz-SignedHeaders = %q", signed)
	if !strings.Contains(signed, "content-type") {
		t.Errorf("the content type is not signed (%q): a client could upload any type", signed)
	}
	if !strings.Contains(signed, "content-length") {
		t.Errorf("the length is not signed (%q): max_size cannot be enforced by the storage", signed)
	}

	// And the address works: PUT with the headers the handler reported.
	body := strings.NewReader(strings.Repeat("x", 1024))
	req, err := http.NewRequest(http.MethodPut, du.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range du.Headers {
		for _, v := range values {
			req.Header.Set(name, v)
		}
	}
	req.ContentLength = 1024
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the address is not usable: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %s", resp.Status)
	}
	fake.mu.Lock()
	size := len(fake.objects[fdef.Uid().String32()])
	declaredType := fake.lastPut.Get("Content-Type")
	fake.mu.Unlock()
	if size != 1024 {
		t.Errorf("storage holds %d bytes", size)
	}
	if declaredType != "image/jpeg" {
		t.Errorf("stored content type = %q", declaredType)
	}
}

// The completion takes the length and the ETag from the storage, not from the client.
func TestCompleteUploadReportsWhatArrived(t *testing.T) {
	ah, _ := newTestHandler(t)
	files := mockFiles(t)
	fdef := testFileDef(1606000000000002000, "image/jpeg")
	files.EXPECT().StartUpload(gomock.Any()).Return(nil)

	du, err := ah.UploadLocation(fdef, 20)
	if err != nil {
		t.Fatal(err)
	}
	// An upload of a different length than the one reserved: the signature above pins
	// content-length, so a real storage would refuse this; the fake accepts it, and what
	// CompleteUpload reports is what the fake holds — which is the point of measuring.
	put, err := http.NewRequest(http.MethodPut, du.URL, strings.NewReader("0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range du.Headers {
		for _, v := range values {
			put.Header.Set(name, v)
		}
	}
	put.ContentLength = 10
	resp, err := http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	url, size, err := ah.CompleteUpload(fdef)
	if err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}
	if size != 10 {
		t.Errorf("size = %d, want the 10 bytes the storage holds", size)
	}
	if !strings.HasPrefix(url, ah.conf.ServeURL+fdef.Id) || strings.HasPrefix(url, "http") {
		t.Errorf("url = %q, want %s<id> with an extension", url, ah.conf.ServeURL)
	}
	if url == ah.conf.ServeURL+fdef.Id {
		t.Errorf("url = %q, want an extension for image/jpeg", url)
	}
	if fdef.ETag != "5d41402abc4b2a76b9719d911017c592" {
		t.Errorf("etag = %q, want the quotes trimmed", fdef.ETag)
	}
}

// Nothing arrived: the caller must learn it, so the reservation is released instead of
// a record pointing at a file which does not exist being handed to the client.
func TestCompleteUploadWithoutContent(t *testing.T) {
	ah, _ := newTestHandler(t)
	files := mockFiles(t)
	fdef := testFileDef(1606000000000003000, "video/mp4")
	files.EXPECT().StartUpload(gomock.Any()).Return(nil)

	if _, err := ah.UploadLocation(fdef, 1024); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ah.CompleteUpload(fdef); err == nil {
		t.Error("CompleteUpload accepted a missing object")
	}
}

// A bucket created by this code is a relay for attachments, so it gets an expiry; a
// bucket which already existed is left alone — expiring objects somebody else put there
// is not this server's call.
func TestNewBucketLifecycleExpiresAttachments(t *testing.T) {
	for _, tc := range []struct {
		bucketExists bool
		wantDays     string
	}{
		{false, "30"},
		{true, ""},
	} {
		var lifecycle string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.Contains(r.URL.RawQuery, "lifecycle"):
				body, _ := io.ReadAll(r.Body)
				lifecycle = string(body)
				w.WriteHeader(http.StatusOK)
			case strings.Contains(r.URL.RawQuery, "cors"):
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodHead && r.URL.Path == "/"+testBucket:
				if tc.bucketExists {
					w.WriteHeader(http.StatusOK)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			default:
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		raw, _ := json.Marshal(map[string]any{
			"access_key_id": testKeyID, "secret_access_key": testSecret, "region": testRegion,
			"bucket": testBucket, "endpoint": strings.TrimPrefix(srv.URL, "http://"),
			"disable_ssl": true, "force_path_style": true, "attachment_days": 30,
		})
		ah := &awshandler{}
		if err := ah.Init(string(raw)); err != nil {
			t.Fatalf("Init (bucket exists: %v): %v", tc.bucketExists, err)
		}

		if tc.wantDays == "" {
			if lifecycle != "" {
				t.Errorf("a bucket which already existed was given an expiry rule: %s", lifecycle)
			}
			continue
		}
		if !strings.Contains(lifecycle, "<Days>"+tc.wantDays+"</Days>") {
			t.Errorf("the new bucket has no %s-day expiry: %s", tc.wantDays, lifecycle)
		}
	}
}

// A browser uploads from another origin, and a bucket created by Init has to allow the
// method it uses.
func TestNewBucketCORSAllowsTheUploadMethod(t *testing.T) {
	var corsBody string
	var created bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.RawQuery, "cors"):
			// PutBucketCors: PUT to /<bucket>?cors, which the branch below would
			// otherwise swallow as the CreateBucket call.
			body, _ := io.ReadAll(r.Body)
			corsBody = string(body)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodHead && r.URL.Path == "/"+testBucket:
			// No bucket yet.
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/"+testBucket:
			created = true
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	raw, _ := json.Marshal(map[string]any{
		"access_key_id": testKeyID, "secret_access_key": testSecret, "region": testRegion,
		"bucket": testBucket, "endpoint": strings.TrimPrefix(srv.URL, "http://"),
		"disable_ssl": true, "force_path_style": true, "cors_origins": []string{"http://localhost:8093"},
	})
	ah := &awshandler{}
	if err := ah.Init(string(raw)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !created {
		t.Fatal("the bucket was not created")
	}
	if !strings.Contains(corsBody, "PUT") {
		t.Errorf("the CORS rule of a new bucket does not allow PUT, so a browser cannot upload directly: %s", corsBody)
	}
}
