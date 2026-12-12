# Media: getting the bytes off the chat server (PRD R-M2, Q4)

Status: **phases 1-3 implemented 2026-12-12 (server, SDK, deployment config); phase 4
(the client picking video and files) is open.** Every claim below is cited, and the
load-bearing one — that the address signs the type and the length — is measured in
`server/media/s3/s3_test.go` rather than assumed.

## Where things stand today

| Step | Today | Evidence |
|---|---|---|
| Config selects the backend | `media.use_handler` — `"fs"` in dev and CI; the `s3` block is present but filled with placeholders | `itango/tinode.dev.conf:114-117`, `:138-160` |
| **Download** bypasses the server | the s3 handler presigns GET/HEAD and answers **308 Permanent Redirect** to the presigned URL | `server/media/s3/s3.go:218-260` |
| **Upload** does **not** | `Headers()` returns early for `POST`/`PUT` — nothing is ever offloaded on the way up | `server/media/s3/s3.go:191` |
| The server reads every uploaded byte | `largeFileReceiveHTTP` sniffs the first 512 bytes, then `mh.Upload(fdef, file)` streams the body | `server/hdl_files.go:288-329` |
| The handler interface cannot express "upload elsewhere" | `media.Handler` = `Init / Headers / Upload(io.Reader) / Download / Delete / GetIdFromUrl` | `server/media/media.go:26-46` |
| Object key and served URL | key = `fdef.Uid().String32()`; the client is told `ServeURL + id + ext` | `server/media/s3/s3.go:269,297-301` |
| Row lifecycle | `store.Files.StartUpload(fdef)` → upload → `store.Files.FinishUpload(fdef, true, size)`; abandoned rows are removed by GC (`mediaGcPeriod`, and the reply carries `expires`) | `server/media/s3/s3.go:273`, `server/hdl_files.go:326-347` |
| Size cap | `max_size: 8388608` (8 MB) enforced with `http.MaxBytesReader` | `itango/tinode.dev.conf:116`, `server/hdl_files.go:215-217` |
| MIME is validated | sniffed type wins; the client's claim is only used if it starts with an entry of `allowedMimeTypes` | `server/hdl_files.go:290-301,303-310` |
| The client sends images only | the picker is `accept="image/*"`; there is no video or file path | `web/src/components/ChatView.tsx:441` |
| SDK support for the entities exists | `Drafty.insertVideo` (VD), `Drafty.appendAudio` (AU, used by voice), `Drafty.attachFile` (EX) | `tinode-js/src/drafty.js:872,1172,1203` |
| Rendering is a hand-picked switch | the bubble tries `imageUrl` (IM) → `audioUrl` (AU) → plain text; nothing renders VD or EX | `web/src/components/ChatView.tsx:315-344`, `web/src/lib/session.ts:445-463` |

**Consequence for ordering:** sending a phone video over the current path is
useless (8 MB cap, and every byte crosses the server), so R-M1 (video + generic
files) is done *after* the upload path moves, not before. Client-side compression
is a separate, later question.

## Target design (Q4 steps ③④ only)

Q4 also asks for ① WebRTC P2P and ② client-side AES-GCM. Neither is in this
document's scope: ② collides with D2 (no E2EE in v1) and ① is its own feature.
Doing ③④ first is what removes the bandwidth cost and the size cap; encryption
and P2P can be added on top without touching the transport again.

### 1. A capability, not an interface change

`media.Handler` keeps its shape (the fs handler cannot do this and must keep
working). Add an optional interface in `server/media/media.go`:

```go
// DirectUpload is a place the client may upload to without the bytes passing
// through the server.
type DirectUpload struct {
    URL     string      // PUT here
    Method  string      // "PUT"
    Headers http.Header // must be sent for the address to stay valid
    TTL     int         // seconds the address is accepted
}

// DirectUploader is implemented by handlers that can take an upload remotely.
type DirectUploader interface {
    // UploadLocation reserves the object (StartUpload) and returns where to put it.
    UploadLocation(fdef *types.FileDef, size int64) (*DirectUpload, error)
    // CompleteUpload checks the object arrived, fills in Location/ETag, and
    // returns the URL the file will be served from.
    CompleteUpload(fdef *types.FileDef) (url string, size int64, err error)
}
```

`largeFileReceiveHTTP` asserts the type once and rejects `mode=direct` with
`ErrOperationNotAllowed` when the handler does not implement it — so a
deployment on `fs` behaves exactly as today.

### 2. Two requests instead of one body

```
POST /v0/file/u/?id=1&mode=direct&mime=image/jpeg&size=432156   (no file)
  → auth as today → MIME checked against allowedMimeTypes → size ≤ max_size
  → fdef built as today, StartUpload, PresignPutObject
  → {ctrl 201, params:{url, method:"PUT", location:"/v0/file/s/<id>.jpg", expires}}

PUT <url>            ← client sends the bytes straight to storage
  Content-Type: image/jpeg        (pinned by the signature)
  Content-Length: 432156          (pinned by the signature)

POST /v0/file/u/?id=2&mode=complete&fid=<id>
  → HeadObject → real size + ETag → FinishUpload(true, size)
  → {ctrl 201, params:{url: location}}
```

The presigned PUT **pins Content-Type and Content-Length**, so storage enforces
the size the server approved: without it, `max_size` would be unenforced the
moment the server stops seeing the body. SigV4 presigning is computed locally
from the static credentials in the config, so the server never contacts S3 to
issue an address — and a test can too.

### 3. What direct upload loses, and the mitigation

- **No content sniffing.** Today the server reads 512 bytes and prefers the
  sniffed type (`hdl_files.go:288-301`). With direct upload it only sees the
  client's claim. Mitigation, in order of strength:
  1. keep the `allowedMimeTypes` check on the declared type;
  2. presign the PUT with that Content-Type so it cannot be changed afterwards;
  3. the presigned GET already sets `ResponseContentType` from `fdef.MimeType`
     (`s3.go:226-231`), so a browser is never handed a type the server did not
     approve;
  4. `?asatt=1` still forces `Content-Disposition: attachment` (`s3.go:221-225`).
- **Abandoned uploads.** A reserved row whose PUT never happened is garbage until
  GC. The GC already exists for exactly this case (`mediaGcPeriod`), so no new
  machinery is needed; the `expires` in the reply tells the client how long it has.
- **Quota.** `size` at request time is a claim. The real number is only known at
  `CompleteUpload` (HeadObject), which is where it is stored.

## Phases

1. **Server** (`chat`) — **done 2026-12-12**. `media.DirectUpload` /
   `media.DirectUploader`; both methods on the s3 handler; `?mode=direct` and
   `?mode=complete` in `largeFileReceiveHTTP` (405 when the handler cannot). Two
   findings came out of writing it:
   - the signed-header list is `cache-control;content-length;content-type;host`, so
     the size and the type really are enforced by the storage (`s3_test.go` asserts
     it — if a future SDK stops signing `content-length`, that test fails rather than
     the deployment silently losing the limit);
   - the CORS rule `Init` writes for a new bucket allowed `GET, HEAD` only
     (`s3.go:174-183`), so **every bucket this code creates would have rejected a
     browser upload**. It now allows PUT as well, and a test covers it.
   Not done on purpose: the gRPC upload path keeps proxying.
2. **SDK** (`tinode-js`) — **done 2026-12-12**. `LargeFileHelper.uploadWithBaseUrl`
   asks for an address, PUTs the content to it, then finalizes. It falls back to the
   multipart POST only while the address is being obtained (an old server answers 400
   to a body-less POST, a server on `fs` answers 405, a blob without a size cannot be
   declared) — **once the content has been sent there is no retry**, or the file would
   be stored twice. Progress comes from the PUT, which is the request that moves the
   bytes. `Content-Length` is deliberately not set by hand: a browser takes it from the
   body, and that is the length the address was signed for.
   `src/large-file.test.js`: 10 checks over a fake transport, including the two
   properties above (verified by mutation: making the fallback unconditional breaks
   exactly those tests).
3. **Config + deploy** (`chat/itango/prod`) — **done 2026-12-12**. `make-config.py`
   gained `--media-handler fs|s3` (default `fs`, so an existing deployment's output is
   unchanged), `--s3-bucket/--s3-region/--s3-endpoint/--s3-access-key/--s3-secret-key/
   --s3-path-style` and `--attachment-days` (30). The bucket's own setup:
   - **expiry**: `Init` now writes a lifecycle rule when it *creates* a bucket
     (`attachment_days`), and never touches the rules of a bucket which already
     existed — expiring somebody else's objects is not this server's decision. A
     pre-existing bucket gets the rule by hand; the checklist says so.
   - **CORS**: the rule written for a new bucket allows `PUT` as well as `GET, HEAD`
     (it used to allow only the latter, which would have blocked every browser
     upload against a bucket this code created).
   - **region split** (Q4): one deployment per region — R2 overseas for the free
     egress, OSS/COS for mainland users — because the config holds one endpoint.
   Verified against a local fake S3 with a server started from the generated config:
   `HEAD bucket → PUT bucket → PUT ?cors → PUT ?lifecycle`, no startup errors — which
   is also the check that the JSON key names match the Go struct tags (a typo there is
   silent).
4. **Client** (`web`): raise the picker beyond images, add `videoUrl`/`fileRef`
   helpers, render VD (`<video controls>`) and EX (a download chip), add
   `Drafty.appendVideo` to the SDK, then R-M1 becomes real.

## Open questions

- Bucket vendor and region split are deployment choices, not code choices; the
  code only needs an S3-compatible endpoint. Nothing blocks phase 1.
- Whether a file that is never referenced by a message should be GC'd sooner than
  the current `mediaGcPeriod` (a direct upload makes abandonment cheaper).
- Q4 ② (client encryption) needs to be reconciled with D2 (no E2EE in v1) before
  anyone starts it: the PRD's own step ⑤ puts the key in the message.
