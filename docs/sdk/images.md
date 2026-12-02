# Images and builds

[SDK guide](README.md) · [Getting started](getting-started.md)

## Submit an inline image build

```rust,no_run
# async fn example(client: &rusty_daytona::DaytonaClient) -> Result<(), rusty_daytona::Error> {
use rusty_daytona::{ImageBuildOptions, ImageBuilder};

let builder = ImageBuilder::from_registry("python:3.13-slim-bookworm")?
    .workdir("/app")?
    .env("APP_MODE", "production")?
    .cmd(&["python", "--version"])?;
let accepted = client
    .request_image_build(&builder, ImageBuildOptions::default())
    .await?;
let image_id = accepted.expose_image_id();
let _ = image_id; // Use get_image or wait_image_settled separately.
# Ok(())
# }
```

A bare registry builder requests an import. A builder with steps, or one
created with `from_dockerfile`, submits an inline Dockerfile. Both the rendered
declaration and the serialized request are capped at 65,536 bytes; JSON escaping
can make a declaration fit while its request does not. `to_dockerfile()` exposes
sensitive text explicitly. Do not embed secrets in image declarations.

The request returns an image ID only, with no automatic lookup, wait, or retry.
An error or local cancellation can follow acceptance of billable work. Inline
builds do not upload a context and reject builders with recorded local sources.
No live builds were run during testing.

## Submit an image build from an existing archive

```rust,ignore
use rusty_daytona::ImageContextBuildOptions;

// `archive` is a bytes::Bytes containing an existing build-context tar.
let accepted = client
    .request_image_build_from_archive(
        archive,
        trusted_storage_origin,
        ImageContextBuildOptions::default(),
    )
    .await?;
let image_id = accepted.expose_image_id();
```

Supply the storage origin from trusted configuration, not from an upload URL
returned by the API. The SDK declares the archive using its SHA-256 hash. If
Daytona reports it already ready, no bytes are uploaded. Otherwise, the SDK
validates every part destination before sending bytes, uploads the parts in
order without forwarding the platform key, then verifies completion before
submitting the build.

The limit is 16 MiB and 128 parts, with a ten-minute overall deadline. The
Dockerfile path defaults to `Dockerfile`. The SDK does not inspect the archive,
pack directories, apply `.dockerignore`, retry, or clean up after a failure.
Review the archive before sending it; it may contain sensitive files. An error
or cancellation can leave an upload or billable build. The returned ID is an
acknowledgement, not a readiness check.

## Pack a local build context

```rust,ignore
use rusty_daytona::{pack_image_build_context, ImageContextBuildOptions};
use std::path::Path;

let dockerfile = "docker/Release.Dockerfile";
let archive = pack_image_build_context(Path::new("./project"), dockerfile)?;
let accepted = client
    .request_image_build_from_archive(
        archive,
        trusted_storage_origin,
        ImageContextBuildOptions { dockerfile, ..Default::default() },
    )
    .await?;
```

The packer is synchronous and reads a trusted local directory without writing
files or making network requests. It supports macOS and Linux; only macOS was
runtime-tested in this batch. `<dockerfile>.dockerignore` takes precedence over
`.dockerignore`, even when empty. Basic bracket classes (`[abc]`, `[a-z]`,
`[^a-z]`) and literal escapes such as `\#`, `\!`, and `\*` are supported.
Unsupported syntax, including POSIX classes and regex-style escapes such as
`\d`, fails rather than silently changing what goes in the archive. Selected
symlinks and special files are rejected. The serialized tar, including
padding, is capped at 16 MiB. Review what you intend to send and keep the input
tree stable while packing; descriptor-relative reads do not make it a snapshot.
Only the explicit archive submission in the example contacts Daytona.

## Pack local `COPY` sources with `ImageBuilder`

```rust,ignore
use rusty_daytona::ImageBuilder;
use std::path::Path;

let builder = ImageBuilder::from_registry("python:3.13-slim-bookworm")?
    .workdir("/app")?
    .pip_install_from_requirements(Path::new("./requirements.txt"))?
    .add_local_file(Path::new("./main.py"), "/app/")?
    .add_local_dir(Path::new("./assets"), "/app/assets/")?;
let archive = builder.pack_local_context()?;
// Inspect the archive, then pass it to request_image_build_from_archive
// with a trusted storage origin and the default Dockerfile path.
```

The local methods record numbered sources and render ordered JSON-form `COPY`
steps. Packing is synchronous and returns tar bytes without writing a file or
contacting Daytona. Each added directory applies its own root `.dockerignore`
using the supported subset; the root control file itself is not copied.
`pip_install_from_requirements` adds a `COPY` to `/.requirements.txt` and then
`RUN python -m pip install -r /.requirements.txt`. The helper does not execute
pip, parse the requirements, or package referenced files automatically.
Use a trusted requirements file and package sources.

Packing accepts at most 64 sources, 4,096 inspected directory entries and
16 MiB of serialized tar. Explicit final symlinks, selected nested symlinks,
and special files are rejected. Source identity checks detect observed
replacement, not in-place edits or every race. Use trusted local inputs and
inspect the output before submitting it if you need to verify exactly what
will be uploaded. This path runs on macOS and Linux; only macOS was
runtime-tested. The inline build methods will not upload these sources;
the explicit archive submission API is unchanged.

## Submit an image build from a local builder context

On Unix, when the builder contains local sources and you do not need to
inspect the archive first, use the explicit combined method:

```rust,ignore
let accepted = client
    .request_image_build_from_builder_context(
        &builder,
        trusted_storage_origin,
        rusty_daytona::ImageBuildOptions::default(),
    )
    .await?;
let image_id = accepted.expose_image_id();
```

The method validates options and the trusted storage origin, synchronously
packs the bounded context, then uses the existing archive upload flow. One
600-second budget covers packing and submission, but cannot interrupt blocking
filesystem work. Storage requests do not receive the platform key. Only the
build acknowledgement is returned; there is no wait, retry, or cleanup.
A failure or cancellation can leave a remote upload or billable build.
The existing inline and explicit archive methods retain their behavior.

## Create a sandbox from a local builder context

On Unix, this method submits an anonymous image build from the builder’s local
sources, waits for that exact image to become ready, then requests sandbox
creation:

```rust,ignore
let accepted = client
    .create_sandbox_from_builder_context(
        &builder,
        trusted_storage_origin,
        rusty_daytona::ContextSandboxBuildOptions::default(),
        idempotency_key,
        rusty_daytona::WaitImageOptions::default(),
    )
    .await?;
```

The image wait has a separate budget that starts after the build is
acknowledged. The create key is sent only on the sandbox request. The result
acknowledges that request; it is not a ready sandbox or toolbox handle. A
failure after a usable build acknowledgement exposes the original image ID
through `ContextSandboxCreateError::expose_image_id()`. No retry, rollback, or
cleanup is performed, and cancellation does not undo requests already sent.

## Set Linux first-boot options on build-to-sandbox requests

Use `create_sandbox_from_inline_build_with_options` or, on Unix,
`create_sandbox_from_builder_context_with_options` to pass the same Linux
create, placement, and policy options used for a registered image:

```rust,ignore
let options = rusty_daytona::BuildSandboxCreateOptions {
    create: rusty_daytona::LinuxSandboxCreateOptions {
        name: Some("build-worker"),
        ..Default::default()
    },
    ..Default::default()
};
let accepted = client
    .create_sandbox_from_inline_build_with_options(
        &builder,
        options,
        idempotency_key,
        rusty_daytona::WaitImageOptions::default(),
    )
    .await?;
```

The client validates and encodes the create options before any image request
or local context packing. Only region, CPU architecture, and image expiry
are passed to the build path. The other options and the create key wait for
the sandbox request. The final request is checked again against the 64 KiB
limit because substituting the actual image ID can increase its size. An image
may already exist if that check or the create request fails; there is no
automatic cleanup. The existing methods are unchanged.

## Read retained image build logs

```rust,no_run
# async fn example(client: &rusty_daytona::DaytonaClient, image_id: &str, trusted_log_origin: &str) -> Result<(), rusty_daytona::Error> {
let destination = client.discover_image_build_logs(image_id).await?;
let logs = client
    .download_image_build_logs(&destination, trusted_log_origin, 2 * 1024 * 1024)
    .await?;
let text = logs.expose_text(); // Potentially sensitive retained output.
let _ = text;
# Ok(())
# }
```

Supply the trusted log origin from your own configuration, not from the
returned URL. Discovery uses the platform key; download requires an exact
origin match and sends no credentials, unlike the pinned Python helper. A log
host that requires authorization may return 401 or 403. Downloads are bounded
to at most 2 MiB (and the client's body cap) and decode invalid UTF-8 with
replacement. They do not follow redirects, stream live output, or establish
that the returned logs are complete. Live service access was not tested.

For a sandbox-specific snapshot, call
`client.get_sandbox_build_logs(sandbox_id, trusted_log_origin, max_bytes).await?`.
It checks that the returned log destination refers to the requested sandbox
and uses the same explicit-origin and credential-free download rules.

## Follow image or sandbox build logs

```rust,ignore
let destination = client.discover_image_build_logs(image_id).await?;
let mut logs = client
    .follow_image_build_logs(&destination, trusted_log_origin, BuildLogFollowOptions::default())
    .await?;
while let Some(event) = logs.next().await? {
    if let BuildLogEvent::Log { bytes, .. } = event {
        // Handle the raw, potentially sensitive bytes.
        let _ = bytes;
    }
}
```

`follow_sandbox_build_logs(sandbox_id, trusted_log_origin, options)` combines
sandbox discovery and opening. Both methods require an explicitly trusted origin
and open one connection without forwarding the platform key. There is no
automatic reconnect. To attempt a resume, explicitly pass the checkpoint from
`expose_cursor()` in the next call's options. Cursors and event fields can
contain sensitive data.

The default lifetime is 60 seconds, including discovery for the sandbox helper.
The follower also caps the stream at 2 MiB (or a lower client body cap), 128 KiB
per frame, and 256 delivered events. `Done`, `SourceChanged`, and server `Error`
are terminal events; inspect them to distinguish completion from interruption.
A premature EOF is an error. Live authorization and log completeness have not
been verified.

## Submit a registry image pull

`client.request_image_pull("alpine:3.21", ImagePullOptions::default()).await?`
submits once and returns an acknowledgement. Use `expose_image_id()` to access
the sensitive returned ID. Unlike Python's `pull(wait=False)`, this method does
not fetch image details after submission; call `get_image` or
`wait_image_settled` separately if needed. An acknowledgement does not mean the
image is ready. Failure or cancellation can follow an accepted import, so do not
blindly replay the request. No live registry import was tested.

## List or look up images

```rust,ignore
use rusty_daytona::ListImagesOptions;

let page = client.list_images(ListImagesOptions {
    limit: Some(25),
    ..ListImagesOptions::default()
}).await?;
let image = client.get_image("image-id").await?;
```

Both return bounded summaries, not the full Python image model. Lookup
returns immediately without waiting for a build. Search results can lag
behind direct lookup.

Listing remembers whether the search route is supported and can fall back to
`/images`. This choice is shared by client clones but is separate from snapshot
and sandbox listing. To fetch pages lazily, use `iter_images(options)`:

```rust,ignore
let mut images = client.iter_images(ListImagesOptions::default());
while let Some(image) = images.next().await? {
    let id = image.expose_id();
    // Use the image summary.
}
```

The iterator preserves server order, follows cursors only as needed, and
returns `PaginationCycle` once if a cursor repeats. It retains the current
page and all distinct cursors seen; there is no total traversal limit.

### Wait for an image build

```rust,ignore
use rusty_daytona::WaitImageOptions;

let image = client
    .wait_image_settled("image-id", WaitImageOptions::default())
    .await?;
let ready = image.expose_status() == "ready";
```

The wait polls with ordinary GETs within a local deadline. `ready`, `failed`,
and `error` all end the wait and return the observed image; check its status
before using it. Failed or cancelled waits do not stop a remote build.

`client.request_image_delete("image-id").await?` sends one deletion request.
It does not wait for deletion or verify erasure. An error or cancellation may
occur after the request was accepted; check the resource before trying again.
