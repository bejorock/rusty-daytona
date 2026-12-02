# Filesystem

[SDK guide](README.md) · [Getting started](getting-started.md)

## Bounded filesystem byte reads

`DaytonaClient::prepare_filesystem(id).await?` discovers an endpoint and issues a
separate fixed `toolbox:fs` token; it does not contact the toolbox. Then call
`prepared.read_bytes("/absolute/path", max_bytes).await?` and deliberately access
sensitive data with `expose_bytes()`. `max_bytes` must be 1–1,048,576 inclusive;
files over the cap return an error without partial data. The endpoint, token,
path and bytes are sensitive. Trust the configured platform and returned endpoint;
URL validation is not SSRF protection and plaintext HTTP is only for trusted
private networks. The operation name does not establish read-only authority or
live grant sufficiency; 403 is authoritative. Cancellation stops local work only.
No refresh, fallback, retry or cleanup is provided, and a failed preparation may
still have minted a token. Unlike Python's larger/unlimited buffered limits and
idle-phase timeouts, reads require octet-stream, identity encoding and a 60-second
total deadline. Streaming, filesystem handles and sync APIs are deferred;
no claim is made about symlinks, consistency, server authorization or cost.


## Bounded filesystem byte writes

After `prepare_filesystem`, call `prepared.write_bytes("/absolute/path", bytes).await?`.
This sends one multipart POST with the filesystem bearer, never the platform key.
The path and bytes are sensitive. Empty content is accepted; inputs over 1 MiB
or non-absolute paths return `InvalidConfig` before copying or network I/O. MIME
inference approximates Python and varies from its environment-dependent mappings.
The operation has a 60-second total deadline, bounded strict acknowledgement
handling and no retry, refresh, fallback, stat or cleanup. Live grant sufficiency
and remote effects are unverified; 403 is authoritative.

This write is **not atomic**. Timeout, cancellation, disconnect, lost or invalid
acknowledgement and other errors can follow modification or partial modification,
including parent-directory creation. Success is not proof of contents or durability;
never blindly replay or assume rollback. Upstream describes regular-file targets,
parent creation, ownership and sandbox-user permission behavior; those statements
are not independently verified guarantees. No guarantees about overwrite, mode,
symlinks or containment are made. Opt-in atomic requests and bounded local-file
transfers are below. Streaming, sync APIs and automatic token renewal remain deferred.

## Bounded UTF-8 text reads and writes

```rust,ignore
let text = fs.read_text("/workspace/config.txt", 65_536).await?;
let contents: &str = text.expose_text(); // sensitive; avoid logging
fs.write_text("/workspace/config-copy.txt", contents).await?;
```

These helpers compose the reviewed byte operations: one download or multipart
upload, with the filesystem bearer and no extra requests. Reads require an
explicit cap of **1–1,048,576 bytes**; writes accept empty content and at most
**1,048,576 UTF-8 bytes**, not characters. Invalid UTF-8 fails the entire read
with sanitized `InvalidResponse`; decoding is never lossy. BOM, CRLF, NUL,
combining characters and all valid UTF-8 contents are preserved without newline
or Unicode normalization. `FileText` owns its string and Debug hides contents
and length; `expose_text()` deliberately reveals sensitive data.

Absolute-path validation precedes byte-limit checks and I/O. Rust strings cannot
contain Python's surrogate code points. The existing strict media/encoding,
60-second request/body deadline and bounded acknowledgement rules apply; local
validation and decoding are not hard-real-time operations. There is no retry,
refresh, stat, cleanup or atomic-write option on this default method. **Default text writes
are not atomic**:
errors, timeouts or cancellation may follow partial or complete remote changes,
with no rollback, durability or safe-replay guarantee. Live authorization and
remote effects, larger/unlimited transfers and the sync facade remain unverified
or deferred.

## Opt-in atomic upload requests

```rust,ignore
fs.write_bytes_with_atomic("/workspace/data.bin", b"contents", true).await?;
fs.write_text_with_atomic("/workspace/config.txt", "updated\n", true).await?;
```

These follow Python's `atomic` upload option: `true` adds exactly `atomic=true`;
`false` omits the parameter, just like existing `write_bytes` and `write_text`.
All variants use the same single filesystem-token multipart POST, 1 MiB input
limit, 64 KiB acknowledgement cap and 60-second total request/body deadline.
Existing methods and their default non-atomic wire behavior are unchanged.

The server contract describes atomic replacement or rejection when unsupported.
A **409 remains an error**, with no silent non-atomic fallback or retry. Requesting
atomic mode is not a verified guarantee of atomicity, rollback, durability,
containment, ownership or cleanup. Errors, cancellation or lost acknowledgements
can follow remote effects; do not blindly replay. No local temporary files,
rename, preflight stat or follow-up requests are performed. Live behavior remains
unverified; typed inputs, strict bounded transport and no automatic renewal differ
from Python. The sync facade and larger/unlimited transfers remain deferred.

## Bounded bulk writes

```rust,ignore
let files: [(&str, &[u8]); 2] = [
    ("/workspace/input.txt", b"hello\n"),
    ("/workspace/data.bin", b"\x00\xff"),
];
let result = fs.write_many(&files, false).await?;
// Inspect both result.files() and result.errors(). Their contents are sensitive.
```

`write_many` sends one multipart POST with ordered path/content pairs. Owned
`(String, Vec<u8>)` pairs also work. An empty batch still sends an empty POST,
without multipart headers. Duplicate paths are rejected before sending. Limits
are **256 input files**, **1 MiB per file**, **2 MiB total content**, and
**2,162,688 bytes** for the full multipart body. The response has a **64 KiB**
cap, a **256-entry** combined result cap, and a **60-second** request/body deadline.

`Ok` means a valid response, not that every file succeeded. Successful file
records and failure strings are separate server reports; they don't map
positionally to the input. `true` requests per-file atomic replacement, not an
atomic batch or rollback. An error or cancellation can follow partial remote
writes. The SDK does not retry or fall back to non-atomic writes. Live behavior
remains unverified.

## Upload a local file (Unix)

```rust,ignore
use std::path::Path;

fs.upload_file(Path::new("./input.bin"), "/workspace/input.bin", false)
    .await?;
```

`upload_file` reads and closes a local regular file before sending one upload.
It buffers at most **1 MiB**, follows symlinks, and rejects nonregular files.
The current implementation requires Unix; other targets fail before opening
the file. It uses the **remote** basename and inferred MIME type, rather than
Python’s local basename and octet-stream MIME. It does not stream from disk,
report progress, or retry.

The 60-second HTTP deadline starts after local I/O. Dropping the future cannot
force-stop an active local read, but that worker cannot send an upload. Once
HTTP starts, an error or cancellation can follow remote writes. Passing `true`
requests atomic replacement; it does not prove the server performed it.

## Download to a local file (Unix)

```rust,ignore
use std::path::Path;

fs.download_file("/workspace/results.bin", Path::new("./results.bin"), 128 * 1024)
    .await?;
```

`download_file` requires a cap of **1 byte to 1 MiB**. It buffers and validates
one response before touching the destination, then writes an exclusive sibling
staging file and renames it into place. The parent must already exist and be
trusted. Existing regular files retain their ordinary permission bits. New
files are private (mode at most `0600`). Unlike Python, this implementation
rejects existing symlinks and other nonregular destinations rather than trying
to replace them. Non-Unix targets fail before making the request.

The 60-second deadline covers HTTP, not local I/O. Dropping the future before
it starts the local worker leaves the destination untouched; once started,
the worker may still rename the file after the caller stops waiting. Cleanup
is best effort. There is no streaming, progress callback, retry, or durability
guarantee.

## Bounded bulk reads

```rust,ignore
let paths = ["/workspace/input.txt".to_owned(), "/workspace/data.bin".to_owned()];
let result = fs.read_many(&paths, 128 * 1024).await?;
// Inspect result.files() and result.errors() separately; both expose sensitive data.
```

`read_many` sends one request, preserving input order and duplicates. It accepts
at most **256 paths** and **64 KiB of serialized request JSON**. The explicit
response cap is **1 byte to 1 MiB**, including multipart framing, with at most
**256 total parts** and a **60-second** request/body deadline. The SDK buffers
and validates the response in memory; it does not write local files or retry.

A valid response can contain both files and per-file errors. Returned names
need not match the requested paths. If a filename repeats, the last value
replaces the first without changing its position. `Ok` is not a guarantee of
completeness or a consistent snapshot. Live behavior remains unverified.

## Presigned download and upload URLs

```rust,ignore
use rusty_daytona::PresignedUrlOptions;

// fs is an already prepared filesystem for this exact sandbox.
let download = client.presigned_download_url(
    "sandbox-id", fs.endpoint(), "/workspace/results.txt",
    PresignedUrlOptions::default(), // 3600 seconds
).await?;
// download.expose_url() deliberately exposes a bearer-like secret; never log it.
let upload = client.presigned_upload_url(
    "sandbox-id", fs.endpoint(), "/workspace/input.txt",
    PresignedUrlOptions { expires_in_seconds: 300 },
).await?;
```

Following Python, signing uses **one platform-key POST** to the sandbox's
`/files/sign` route—not a toolbox fs-token request. The key never goes to the
caller-selected toolbox base or returned URL. No URL is fetched or resolved,
no transfer is performed, and signing does not discover or mint a toolbox token.
Both helpers return private owned `PresignedFileUrl` values with redacted Debug;
only `expose_url()` reveals the secret.

TTL must be **1–604,800 seconds**, default 3600. Responses are strict JSON with a
64 KiB cap and a 60-second request/body deadline. As in Python, the final URL
uses the selected toolbox base, encoded path, server-reported expiry and raw
signature—not a server-supplied `url` field. Trust and match the base to the
sandbox yourself; it is composed literally, not validated for safety or proxy
compatibility. Unusual bases or signatures can produce unusable URLs.

There is no retry, refresh, follow-up or revocation. A signature may already be
issued when cancellation or a response error occurs. Local tests do not establish
live signing authorization, lifetime, proxy compatibility, file existence or URL
usability. Explicit ID/base arguments replace Python's implicit sandbox binding;
its direct-override guard, sync facade and automatic handle binding are deferred.

## Bounded filesystem metadata

After `prepare_filesystem`, use `let metadata = prepared.stat("/workspace/hello.txt").await?;`.
This sends one filesystem-bearer GET to `/files/info`, with a 65,536-byte response
cap and a 60-second total request/body deadline. A 404 remains an HTTP error, not
an absent optional value; there is no retry, token refresh, cache or follow-up.

`FileMetadata` offers `size()` and `is_dir()`, plus sensitive string accessors such
as `expose_name()`, `expose_path()` and `expose_modified_at()`. Debug redacts all
metadata. All ten upstream fields are required; unknown fields are validated then
discarded. Size is restricted to nonnegative signed-int64 values, and the validated
timestamp retains its exact string rather than Python's datetime conversion.
This is a partial metadata projection, not proof of live authorization, existence,
consistency or symlink behavior. The sync facade remains deferred.

## Bounded directory listing

```rust,ignore
let listing = fs.list_with_depth("/workspace", Some(2)).await?;
for entry in listing.expose_items() {
    println!("{}: {} bytes", entry.expose_name(), entry.size());
}
```

This sends one filesystem-token GET to `/files` with the absolute path and explicit
depth. `fs.list(path)` and `fs.list_with_depth(path, None)` omit depth identically.
All `i64` depths, including zero and negative values, are forwarded; Python's
arbitrary-precision and dynamic inputs are outside this typed API. No local
positive-only validator is invented. Results preserve server order and duplicates,
using the same validated `FileMetadata` as `stat`. Both a bare array and an `items`
envelope are accepted. A server-supplied cursor is available through
`expose_next_cursor()`; it is not followed or invented.

The response is limited to **64 KiB and 256 entries**, with a 60-second total
request/body deadline. Overflow or any invalid entry fails the whole response,
never returning a truncated or partial list. Debug redacts the collection,
including its count and cursor. There is no retry, token refresh, cache,
client-side traversal or automatic pagination. A requested depth or successful
list does not prove server depth semantics, containment, completeness or snapshot
consistency. Live authorization is unverified; the sync facade remains deferred.

## Directory creation

```rust,ignore
fs.mkdir("/workspace/results").await?; // explicitly sends Python's "0755" default
fs.mkdir_with_mode("/workspace/private", "0700").await?;
```

These send one bodyless filesystem-token POST to `/files/folder`, with the
absolute path and mode safely query-encoded. Explicit mode strings are forwarded
unchanged, not parsed locally as octal; an empty string is sent as empty rather
than replaced with `0755`. The server may reject a mode. The contract describes
empty mode as selecting its default, whose numeric value is not established here.

Acknowledgements have a **64 KiB aggregate cap** and **60-second total deadline**.
There is no preflight stat, retry, refresh, follow-up or cleanup. Success is only
an acknowledgement, not proof of creation, durability, effective permissions or
safe symlink containment. Errors, timeout or cancellation may follow directory
or parent creation; no rollback is implied, so do not blindly replay failures.
Live effects and grant sufficiency remain unverified. Omitted/null modes and
the sync facade remain deferred.

## File and directory moves

```rust,ignore
fs.move_path("/workspace/results", "/workspace/archive/results").await?;
```

This sends one bodyless filesystem-token POST to `/files/move`, with source and
destination safely query-encoded. Both paths must be absolute; source is validated
first. Paths are not normalized, and equal paths are forwarded without a local
existence or equality check. Server-side errors, including 404 and 409, remain
HTTP errors rather than inferred success.

The acknowledgement has a **64 KiB aggregate cap** and **60-second total deadline**.
There is no preflight stat, retry, refresh, reconciliation or cleanup. Success
is only an acknowledgement, not proof of destination existence, source absence,
atomicity, overwrite behavior or durability. Errors or cancellation may follow
partial or complete remote changes; no rollback is implied, so do not blindly
replay failures. Live effects, cross-filesystem behavior and grant sufficiency
remain unverified. The sync facade remains deferred.

## Path removal

```rust,ignore
fs.remove("/workspace/old-result.txt").await?; // explicitly sends recursive=false
fs.remove_with_recursive("/workspace/old-results", true).await?;
```

**Passing `true` explicitly requests destructive directory-tree removal.** The
false default and absolute-path validation are not containment or safety proofs;
root and symlink behavior have not been live verified. Paths are not normalized.

Each call sends one bodyless filesystem-token DELETE to `/files`, with the path
and explicit recursive boolean query-encoded. All non-2xx statuses, including
404, remain errors rather than already-absent success. Acknowledgements have a
**64 KiB aggregate cap** and **60-second total deadline**. There is no preflight
stat, retry, refresh, reconciliation or automatic cleanup.

Success is only an acknowledgement, not proof of absence or complete erasure.
Errors, timeout or cancellation can follow partial or complete remote deletion;
there is no rollback or safe-replay guarantee. No live deletion or local file
deletion is performed by our tests. Sync and dynamic Python flag inputs remain
deferred.

## Permissions and ownership

```rust,ignore
use rusty_daytona::FilesystemPermissionsOptions;

fs.chmod("/workspace/result.txt", FilesystemPermissionsOptions {
    mode: Some("0640".into()),
    owner: None,
    group: None,
}).await?;
```

`mode`, `owner` and `group` are optional strings forwarded without octal, UID or
name parsing. `None` omits a parameter; `Some(String::new())` sends an empty one.
All-`None` options still send a request. Options Debug is fully redacted.

This sends one bodyless filesystem-token POST to `/files/permissions`, with an
absolute path and present options safely query-encoded. Paths are not normalized.
Acknowledgements have a **64 KiB aggregate cap** and **60-second total deadline**;
all non-2xx statuses remain errors. There is no preflight stat, retry, refresh,
reconciliation or cleanup.

Changing ownership can affect access. Success is only an acknowledgement, not
proof of effective permissions, ownership, atomicity or durability. Errors,
timeout or cancellation may follow partial or complete remote changes, with no
rollback or safe-replay guarantee. Privileges, symlink behavior and live effects
remain unverified. No live calls or local chmod are performed by the tests.

## Bounded glob search

```rust,ignore
let found = fs.glob("/workspace", "**/*.rs").await?;
for path in found.expose_items() {
    println!("{path}"); // deliberately exposes sensitive server-returned paths
}
let skipped = found.expose_skipped();
```

This sends one filesystem-token GET to `/files/search`; patterns are forwarded
unchanged, including empty strings. Matching happens on the server, not locally.
Paths must be absolute but are not normalized. Returned items and skipped paths
preserve exact strings, order and duplicates; result Debug is fully redacted.

The response has a **64 KiB aggregate cap**, **256 combined items and skipped
paths**, strict JSON validation and a **60-second total deadline**. Oversized or
invalid responses return an error with no partial result. HTTP 404 is an error,
not an empty search. There is no retry, refresh, local recursion or pagination;
extra server cursor/completeness fields are ignored, as in Python's decoder.

## Bounded content search

```rust,ignore
let found = fs.grep("/workspace", "TODO").await?;
for hit in found.expose_items() {
    println!("{}:{}: {}", hit.expose_file(), hit.expose_line(), hit.expose_content());
}
let skipped = found.expose_skipped();
```

One bodyless filesystem-token GET to `/files/find` forwards the pattern unchanged,
including empty strings. There is no local matching or regex validation. Returned
matches and skipped paths preserve exact strings, order and duplicates; Debug is
fully redacted. Accessors deliberately expose sensitive file names and content.

The response has a **64 KiB aggregate cap**, **256 combined matches/skipped
paths**, strict JSON validation and a **60-second total deadline**. Line values
must be lexical nonnegative integers fitting `i64` (including zero); Python's
unbounded integers are deliberately restricted. Invalid or oversized responses
return an error without partial results. HTTP 404 is an error, not empty success.
There is no retry, refresh, pagination or inferred completeness. Live matching,
line numbering, skipped behavior, symlinks and authorization remain unverified;
tests perform no live calls or local filesystem searches.

## Bounded text replacement

```rust,ignore
let files = vec!["/workspace/config.txt".to_owned()];
let results = fs.replace(&files, "old-value", "new-value").await?;
for item in results.expose_items() {
    println!("{}: {}", item.expose_file(), item.expose_success());
    // item.expose_error() deliberately exposes any server-reported error text.
}
```

One filesystem-token JSON POST to `/files/replace` preserves input order,
duplicates and exact strings. All paths must be absolute; empty file lists,
patterns and replacement strings are accepted. Requests are limited to **256
paths** and **64 KiB of serialized JSON**; serialization may allocate before the
byte check. There is no local matching, preflight stat, retry, refresh or cleanup.

Responses have a **64 KiB aggregate cap**, **256 result items**, strict JSON
validation and a **60-second total request/body deadline**. Invalid or oversized
responses return no partial result. Per-file `success=false` is returned as data,
not an operation-level error. An optional cursor is exposed but not followed.
Result Debug is fully redacted; accessors expose sensitive paths and error text.

**Replacement can modify remote files before an error, timeout or cancellation.**
Neither results nor failures prove atomicity, durability or rollback; do not
blindly replay an ambiguous failure. Live effects, matching, privileges and
symlink behavior remain unverified. Tests perform no live calls or local file
replacement.

An empty skipped list is not proof of completeness or a consistent snapshot.
Live pattern/case matching, grant sufficiency and symlink behavior remain
unverified. No live calls or local filesystem searches are performed by tests.

## Bounded directory watch

```rust,ignore
use rusty_daytona::DirectoryWatchEvent;

let mut watch = fs.watch_dir("/workspace", false).await?;
match watch.next().await? {
    Some(DirectoryWatchEvent::Fs(event)) => {
        // This accessor deliberately exposes a potentially sensitive name.
        let name = event.expose_name();
    }
    Some(DirectoryWatchEvent::Overflow { dropped }) => {
        // Server-reported overflow; the stream is not a complete history.
    }
    None => {}
}
watch.close();
```

`watch_dir` opens one filesystem-authenticated SSE request and waits for the
server's start frame. Rust pulls events on demand, without Python's callbacks or
background reader. Startup is limited to 10 seconds; the 60-second lifetime is
measured from request start and enforced on polls. Fixed bounds include 64 KiB
per frame, 1 MiB before readiness, 2 MiB over the stream, and 256 delivered
events. Unsolicited EOF and exhausted limits return an error once, then further
pulls return `None`. `close` and drop release the local stream only; no server
cleanup, delivery completeness or live authorization is guaranteed.
