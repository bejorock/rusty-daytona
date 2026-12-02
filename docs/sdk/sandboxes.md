# Sandboxes

[SDK guide](README.md) · [Getting started](getting-started.md)

## Use one sandbox handle

Use `client.create_sandbox().await?` to create a default-image sandbox and wait for `Started`, or `client.open_sandbox(saved_id).await?` to reopen an exact ID without waking it. The owned `Sandbox` offers `start`, `read_text`, `write_text`, `run`, and `delete`. Call `start` explicitly to bring a reopened sandbox online. Files and commands prepare fresh scoped credentials; dropping the handle does not delete anything.

See the [disposable sandbox example and recovery guidance](getting-started.md#try-a-disposable-sandbox-workflow). The lower-level methods below remain available for custom creation, waits, and request-only lifecycle calls.

## List one page

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, ListSandboxesOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let page = client.list_sandboxes(ListSandboxesOptions {
    cursor: None,
    limit: Some(100),
}).await?;
let next = page.next_cursor; // Pass this cursor explicitly to fetch another page.
# Ok(())
# }
```

Listing returns records, not Python handles. It falls back from search to list on
404 or 501 `SEARCH_NOT_CONFIGURED`, and recovers search on cached-list 410 `GONE`.
Capability state is shared by clones and iterators, not independent clients; results
are not cached. Only bounded, strict JSON error-code inspection is used (at most
65,536 bytes), unlike Python’s more permissive parser and compression support.
It does not fetch toolbox details or support filters. Search may be eventually consistent; the client imposes
no ordering guarantee. Errors expose HTTP status only; response records and cursor
values may be sensitive and should not be logged.

## Search sandboxes with filters

```rust,ignore
use rusty_daytona::SearchSandboxesOptions;

let page = client.search_sandboxes(SearchSandboxesOptions {
    name_prefix: Some("worker-"),
    spot: Some(false),
    limit: Some(25),
    ..SearchSandboxesOptions::default()
}).await?;
let items = page.expose_items();
let next_cursor = page.expose_next_cursor();
```

This returns one page of wire details and the server's reported total and
relation. Results can be stale or incomplete. Unlike unfiltered listing, it
never falls back to a route that would drop the filters. It does not follow
cursors automatically.

For state, class, region, and sort filters, pass `SandboxSearchSelectors` to
`client.search_sandboxes_with_selectors(options, selectors)`. State filters use
SDK states rather than raw wire strings—for example, `SandboxState::Creating`
searches for both `pending` and `assigned`. Present selector lists must be
nonempty.

To add label containment, resource ranges, or timestamp ranges, call
`client.search_sandboxes_with_bounds(options, selectors, bounds)` with
`SandboxSearchBounds`. Labels use a nonempty `BTreeMap`; resource sizes are in
MiB, CPU is in cores, and timestamp bounds are explicit RFC 3339 strings.
Resource bounds and timestamp starts are inclusive; timestamp ends are
exclusive. The SDK sends the filters to Daytona rather than applying them
locally. This still fetches just one page and never drops filters to fall back.

## Iterate pages lazily

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, ListSandboxesOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let mut sandboxes = client.iter_sandboxes(ListSandboxesOptions {
    cursor: None,
    limit: Some(100),
});
while let Some(detail) = sandboxes.next().await? {
    println!("{}", detail.id);
}
# Ok(())
# }
```

Construction does not request or validate anything. Items are returned in received
order; one page and all distinct cursors are retained, so a server sending endless
new cursors can cause unbounded memory growth. Empty nonterminal pages are skipped.
A repeated nonempty cursor returns `Error::PaginationCycle` once, unlike Python's
silent termination; other errors likewise end the iterator. To retry, construct a
new iterator. Cancelling a pending `next` instead leaves that cursor ready for a
retry, although the request may already have reached the server. Pagination shares the client’s fallback capability state and returns wire details,
not Python handles; filters and snapshot guarantees are not provided.

## Request sandbox creation

```no_run
use rusty_daytona::{CreateSandboxRequest, DaytonaClient, DaytonaConfig, SandboxCreateSource};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let accepted = client.request_sandbox_create(CreateSandboxRequest {
    source: SandboxCreateSource::DefaultImage,
    idempotency_key: "caller-retained-key".into(),
}).await?;
# let _ = accepted;
# Ok(())
# }
```

This sends exactly one zero-wait POST, for the default platform image or a
`Snapshot(String)`. It does not wait for readiness or return a usable handle;
tokens are discarded. The caller must supply and retain a potentially sensitive
idempotency key; snapshot names and contents may also be sensitive. No retry,
recovery, or cleanup is performed and replay is not guaranteed. Cancellation,
timeouts, disconnects, response decoding failures, and some server errors can
leave an ambiguous outcome: creation might continue and incur costs. Reconcile
and clean up resources separately. Richer first-boot options and a combined
create-and-wait operation are not provided by this method.

### Create from a registered Linux image

`client.request_sandbox_create_from_image(image, idempotency_key).await?`
submits one zero-wait request. Keep the caller-supplied key for reconciliation;
it does not guarantee that replay is safe. This returns an acknowledgement,
not a ready sandbox, and does not automatically look up, wait for, or delete it.
Creation may continue or incur charges after an error or local cancellation.

### Create a named Linux sandbox

`client.request_named_sandbox_create(source, name, labels, idempotency_key)`
accepts `NamedSandboxCreateSource::DefaultImage`, `Image(image)`, or
`Snapshot(snapshot)`. The SDK sends `name` verbatim and stamps the same text
into the reserved `name` label. A conflicting caller label is rejected before
any request. As with other create methods, the caller supplies the key and the
result acknowledges the request without waiting for readiness.

### Set first-boot options for a Linux image

```rust,ignore
use rusty_daytona::{LinuxSandboxCreateOptions, LinuxSandboxResources, SandboxCreatePort};
use std::collections::BTreeMap;

let env = BTreeMap::from([("APP_MODE".into(), "worker".into())]);
let ports = [SandboxCreatePort::tcp(8080)];
let accepted = client.request_linux_sandbox_create_with_options(
    None, // Use the platform default image; Some(image) selects a registered image.
    LinuxSandboxCreateOptions {
        env: Some(&env),
        resources: LinuxSandboxResources {
            cpu: Some(2.0),
            memory: Some(4.0), // GiB; must convert to a whole number of MiB.
            ..LinuxSandboxResources::default()
        },
        ports: Some(&ports),
        ..LinuxSandboxCreateOptions::default()
    },
    "caller-retained-key",
).await?;
```

The same call accepts volume mount requests via `SandboxCreateVolumeMount`
(volume ID, mount path, optional subpath and read-only flag), plus an optional
name and labels. Inputs compose in one request, capped at 65,536 serialized
bytes. The call does not wait, retry, or clean up. An acknowledgement does not
prove readiness, port exposure, or mount success; errors can follow billable
work. Snapshots and image builds are not supported by this method.

### Request Linux sandbox placement

```rust,ignore
use rusty_daytona::{LinuxSandboxCreateOptions, LinuxSandboxPlacementOptions, SandboxCreateCpuArchitecture};

let accepted = client.request_linux_sandbox_create_with_placement(
    None,
    LinuxSandboxCreateOptions::default(),
    LinuxSandboxPlacementOptions {
        spot: Some(false),
        cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
        region: Some("region-id"),
        ..LinuxSandboxPlacementOptions::default()
    },
    "caller-retained-key",
).await?;
```

Placement options compose with the first-boot settings above. `spot: None`
leaves capacity selection to the server; `Some(false)` sends an explicit
`false`. `user` and `cpu_type` are passed through as supplied, including empty
strings. An omitted, blank, or case-insensitive `local` region uses the platform
default. Other region values must be printable ASCII without leading or trailing
spaces and are sent unchanged in both the body and the `x-daytona-region` request
header. This call does not inherit a target region from client configuration.

This is one request with the same 65,536-byte body cap and no automatic wait,
retry, or fallback. An acknowledgement does not verify region routing, CPU
allocation, effective user, price, or readiness. A timeout or cancellation does
not undo work the server already accepted.

### Set first-boot policies for a Linux image

`request_linux_sandbox_create_with_policies` takes the same image, first-boot,
and placement inputs, plus `LinuxSandboxCreatePolicies`, before the retained
idempotency key. It submits all settings in one request with the same 65,536-byte
JSON cap. Older create methods are unchanged.

- `secrets` takes ordered names, not values. `None` omits the field; `Some(&[])`
  sends an empty list. Empty names are rejected.
- `lifecycle_policy` takes `SandboxLifecyclePolicyOptions`. Linux create accepts
  only `Delete` as an action. An enabled idle policy needs both a duration and an
  action; idle `-1` disables it without an action. `Delete` can remove the sandbox
  when the policy takes effect.
- `network_policy: None` omits the field, `Some(None)` sends JSON `null`, and
  `Some(Some(&policy))` sends a policy object, even when that object is empty.

The acknowledgement does not confirm that secrets were attached, the lifecycle
policy took effect, or network rules are enforced. The client does not read
back settings, retry, or undo accepted work after a timeout or cancellation.

### Create from a Linux memory snapshot with options

Use `request_linux_sandbox_create_from_snapshot_with_options(snapshot, options,
idempotency_key)` with a snapshot name or ID and `LinuxSnapshotCreateOptions`.
The options are `name`, `labels`, `ports`, `lifecycle_policy`, and `region`; the
API does not offer image-only settings such as CPU or environment overrides.
When `name` is present it also becomes the `name` label; a conflicting label is
rejected. Omitted ports and an explicit empty list remain distinct. Linux
lifecycle actions are limited to `Delete`; an explicit region is sent in the
body and header, while blank or `local` selects the platform default.

This submits one request with zero server wait and a 65,536-byte JSON cap. Keep
the caller-supplied idempotency key for reconciliation. The response is an
acknowledgement, not proof that restoration finished, ports were bound, or a
policy took effect. There is no automatic retry, follow-up, or cleanup. The
original `request_sandbox_create` method is unchanged.

### Create a sandbox from an inline Dockerfile

Use `create_sandbox_from_inline_build` to submit a build, wait for the
image to settle, and request a sandbox only after that same image reports `ready`.

```rust,ignore
let builder = ImageBuilder::from_dockerfile("FROM alpine:3.22")?;
let accepted = client
    .create_sandbox_from_inline_build(
        &builder,
        InlineSandboxBuildOptions::default(),
        "caller-retained-create-key",
        WaitImageOptions::default(),
    )
    .await?;
```

The settlement budget defaults to 60 seconds with a one-second polling interval.
It starts after the build acknowledgement and does not cover either submission.
`InlineSandboxCreateError` identifies the failed phase, distinguishes `failed`
from `error` build outcomes, and exposes the original image ID explicitly when
known. Neither helper waits for the sandbox itself to become ready. An error
or cancellation does not undo a request that reached Daytona.

Use the staged APIs instead if you want to control when to observe the image
and when to submit sandbox creation:

```rust,ignore
let builder = ImageBuilder::from_dockerfile("FROM alpine:3.22")?;
let build = client
    .request_inline_sandbox_build(
        &builder,
        InlineSandboxBuildOptions::default(),
        "caller-retained-create-key",
    )
    .await?;
let image = client
    .wait_image_settled(build.expose_image_id(), WaitImageOptions::default())
    .await?;
if image.expose_status() == "ready" {
    let accepted = build.request_sandbox_create(&image).await?;
    // `accepted` acknowledges creation; it does not mean the sandbox is ready.
}
```

The receipt uses the original client, create key, region and architecture. It
rejects an observation whose ID differs or whose status is not `ready`; a
matching observation does not prove live readiness or freshness. Optional
`idle_expiry_seconds` is sent only on the build. Local contexts, bare registry
imports and additional first-boot settings are outside this staged API. Both
requests can incur costs even if the caller times out or loses the response.
There is no automatic retry, cleanup or rollback.

### Request macOS sandbox creation

`request_macos_sandbox_create(image, options, idempotency_key)` takes a
registered macOS image name or ID and `MacosSandboxCreateOptions`. Set
`reservation` to an existing reservation ID, use `"new"` to request a new
reservation, or omit it to let the service choose. `persistent` is optional.
You can supply `auto_renew` (even `false`) only with `reservation: Some("new")`.

The method sends one zero-wait request with a caller-supplied idempotency key
and a 65,536-byte JSON limit. It returns an acknowledgement, not a ready
sandbox or confirmation that persistence or renewal took effect. A new
reservation can incur charges, including when `reservation` is omitted and
organization auto-reserve applies. Timeout or cancellation does not cancel
remote work. There is no automatic retry, wait, or cleanup.

Use `request_macos_sandbox_create_with_sizing(image, options, sizing,
idempotency_key)` to also supply `MacosSandboxSizingOptions`. `cpu` is an
integer physical core count (at least 4). `memory_gib` and `disk_gib` must
convert exactly to whole MiB, with minimums of 4 GiB and 80 GiB respectively.
Each value must fit a signed 32-bit integer in its wire units. Omitting a value
leaves it to the service. An explicit non-default `region` is sent in both the
request body and the region header; blank and `local` selectors are omitted.
The original method is unchanged. These options do not guarantee live capacity
or placement.

## Wait for platform started

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, WaitSandboxOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let detail = client.wait_sandbox_started("sandbox-id", WaitSandboxOptions::default()).await?;
# let _ = detail;
# Ok(())
# }
```

This explicit polling-only operation returns a fresh detail when the platform state
is `running`; it does **not** establish toolbox connectivity, authentication, or
command execution. It can follow request-only creation using the accepted ID, but
never treats the acknowledgement as a detail. Terminal platform states return a
typed error. Other successfully decoded states continue polling; HTTP, transport,
and decode errors are returned immediately. Defaults are 60 seconds overall and a
1-second completion-based interval. Timeout must be 1 ms–24 hours and interval
200 ms–60 seconds, inclusive. Unlike Python, waits cannot be unbounded, use events,
long polling, other targets, or suppress wait errors.

A running Tokio time driver is required. The monotonic overall deadline covers the
GET and body as well as sleeps; the independent 60-second request timeout still
applies. Scheduling and synchronous JSON parsing are not preempted, so the deadline
is not hard real-time. Dropping the future stops local polling, not a transmitted
request. Timeout or cancellation does not stop or roll back creation, delete
resources, or prevent costs; reconcile and arrange cleanup separately. Detail data
and its Debug output can contain sensitive information.

## Request sandbox deletion

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
client.request_sandbox_delete("sandbox-id").await?;
# Ok(())
# }
```

This sends one explicit DELETE with no wait, retry, idempotency key, follow-up
GET or cleanup. Unlike Python's delete, it accepts only an ID and does not wait
for destruction or learn event endpoints. A successful response acknowledges the
request only: it does not prove deletion finished, resources are gone, or costs
have stopped. Initial DELETE 404 is an error. Timeout, cancellation, disconnect,
invalid acknowledgement, or server failure can leave the outcome ambiguous;
dropping the future cannot undo a transmitted DELETE. Reconcile deliberately
before making another request. Successful JSON bodies are strictly validated and
discarded; non-JSON bodies are discarded, both subject to the response limit.

## Request a sandbox stop

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
client.request_sandbox_stop("sandbox-id").await?;
# Ok(())
# }
```

This sends one request by ID and does not wait for the stopped state, unlike
Python's full stop. Stop may terminate work or disrupt sessions. An acknowledgement
is not proof of stopped state, termination, session closure or cessation of costs.
A timeout, dropped future, disconnect, decode failure or server error may follow an
accepted stop; do not blindly replay, signal, or assume rollback. No automatic
retry, wait, event learning or cleanup occurs. Local mocks do not verify server
effects. Unlike pinned Python, which treats only `application/json` as JSON, Rust
also strictly parses `application/*+json`. Malformed `application/problem+json`,
for example, fails in Rust even though Python discards it as opaque bytes. Rust
also rejects empty JSON bodies, duplicate keys, excessive depth, invalid numbers
and nonidentity encoding, and caps successful bodies at 1 GiB. These are deliberate
restrictions relative to Python's more permissive response handling.

## Observe a stopped sandbox

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, WaitSandboxOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
client.request_sandbox_stop("sandbox-id").await?;
let detail = client.wait_sandbox_stopped("sandbox-id", WaitSandboxOptions::default()).await?;
# let _ = detail;
# Ok(())
# }
```

The stop request is an acknowledgement; the separate bounded wait reads fresh
platform state and does not stop anything. Do not blindly replay a failed or
ambiguous stop request. Observing stopped is not proof of quiescence, descendant
termination, or cost cessation. Timeout or cancellation stops local reads only:
a previous stop can still be in flight, and resources may still incur costs.
This is not Python's full stop/wait, event, or rich-handle behavior.

## Start or resume a sandbox automatically

Pass the saved Daytona sandbox ID:

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, WaitSandboxOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let detail = client.start_sandbox("sandbox-id", WaitSandboxOptions::default()).await?;
# let _ = detail;
# Ok(())
# }
```

Like Python's `sandbox.start()`, this checks the current state. It starts a
stopped sandbox, resumes a paused one, and sends no mutation if it is already
started. If a pause or stop is in progress, it waits for that transition before
choosing. It returns fresh details once Daytona reports `started`.

Rust uses one bounded deadline (60 seconds by default) and requires the exact
sandbox ID rather than accepting an alias. It doesn't retry a mutation.
`started` is not a toolbox readiness check, and a timeout after sending a
request does not undo it.

## Request a sandbox start

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
client.request_sandbox_start("sandbox-id").await?;
# Ok(())
# }
```

This is one unconditional start POST, not Python's handle-based start: it does
not refresh state, choose resume for a paused sandbox, learn event endpoints, or
wait for running. Python's zero timeout means unbounded wait, not request-only.
A processed acknowledgement does not establish running, toolbox readiness,
termination of prior work, or any effect or cost guarantee. Starting can resume
work and incur costs. Timeout, cancellation, disconnect, decode/network failure
or server error can follow an accepted start; reconcile deliberately, never
blindly replay or assume rollback. No retry, redirect, wait, signal or cleanup
is performed. Local mocks do not establish live authorization or effects.

Unlike pinned Python, which recognizes only `application/json` and accepts an
empty JSON body as an empty object, Rust also strictly parses
`application/*+json`: malformed `application/problem+json` fails in Rust but
is discarded as opaque bytes by Python. Rust also rejects empty JSON, duplicate
keys, excessive depth, invalid numbers and nonidentity content encoding, and
caps successful bodies at 1 GiB. These are deliberate restrictions.

## Request a sandbox resume

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, WaitSandboxOptions};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
client.request_sandbox_resume("sandbox-id").await?;
// Optional, separate state observation; the request itself does not wait.
let _detail = client.wait_sandbox_started("sandbox-id", WaitSandboxOptions::default()).await?;
# Ok(())
# }
```

Resume is one unconditional request-only POST; state suitability is decided by
the server. A processed acknowledgement is not proof of running. Even observed
running is not toolbox readiness, restored sessions, or proof of remote effects
or costs. Resuming can run work and incur costs. Timeout, cancellation,
disconnect, decode/network failure or server error may follow an accepted
resume; reconcile deliberately, never blindly replay or assume rollback. There
is no implicit wait, state lookup, fallback, retry, endpoint learning or cleanup.
This is a partial subset, not full Python resume/start or SDK parity; live
authorization and effects are unverified.

Unlike pinned Python, which recognizes only `application/json` and accepts empty
JSON, Rust also strictly parses `application/*+json`, rejects empty JSON,
duplicate keys, excessive depth, invalid numbers and nonidentity content
encoding, and caps successful bodies at 1 GiB. These are deliberate restrictions.

## Pause a sandbox or observe paused state

`client.request_sandbox_pause(id).await?` sends one bodyless pause request and
only acknowledges the response. It does not establish paused state, memory
retention, successful restoration, or any cost change. A failed or cancelled
request may still take effect remotely. `client.wait_sandbox_paused(id,
WaitSandboxOptions::default()).await?` is a separate, bounded read-only poll.
It treats a fresh `running` state as terminal for this target, so calling it
immediately after the request is not a race-free pause-and-confirm operation.
Neither method retries mutations or performs cleanup.

## Wait for any of several sandbox states

```rust,no_run
# async fn example(client: &rusty_daytona::DaytonaClient) -> Result<(), rusty_daytona::Error> {
use rusty_daytona::{SandboxWaitTarget, WaitSandboxOptions};

let detail = client.wait_sandbox_until(
    "sandbox-id",
    &[SandboxWaitTarget::Stopped, SandboxWaitTarget::Destroyed],
    WaitSandboxOptions::default(),
).await?;
# let _ = detail;
# Ok(())
# }
```

The target list must be nonempty. Order and duplicates do not matter. If
`Destroyed` is requested, an unmatched `Destroying` state keeps polling; a
404 is still an error, not a destroyed observation. Unlike the fixed paused
waiter, a generic `Paused` target does not fail merely because the sandbox is
running. The existing fixed waiters are unchanged.

The default 60-second deadline covers ordinary GETs and sleeps. Polling uses the
original ID and returns fresh platform detail, not proof of toolbox readiness,
cleanup, or cost cessation. Cancellation stops local polling only. This method
does not mutate the sandbox, use server-held requests, or subscribe to events.

## Wait with server-held sandbox reads

`client.wait_sandbox_long_poll(id, SandboxWaitTarget::Started,
WaitSandboxOptions::default()).await?` opts into server-held GETs for one
state. Each request asks for at most 30 seconds of hold time. The default
60-second overall deadline covers requests, decoding, and sleeps; the poll
interval sets the minimum time between request starts. The other wait methods
remain queryless.

The SDK checks the returned state rather than treating any response as a
match. A 404 remains an error even for `Destroyed`. This method does not
retry, subscribe to events, or fall back to ordinary polling. The result is a
platform observation, not proof of readiness, deletion, or cost cessation.
Dropping the future stops local polling only.

## Find sandboxes by exact name and replace labels

`client.find_sandboxes_by_name(name, None).await?` searches the server's exact
`name` label; pass `Some(region)` to select a region. `expose_items()` returns
ordered wire details, excluding deleting and deleted sandboxes but preserving
duplicates. Search has no list fallback, is bounded to 16 pages and 60 seconds,
and may stop on a repeated cursor. It does not prove completeness or freshness.

`client.set_sandbox_labels(id, &labels).await?` takes a `BTreeMap<String, String>`
and **replaces**, rather than merges, the sandbox labels. If `name` is omitted,
it first reads the current labels and preserves the existing `name` if present.
That read and the replacement are not atomic. The result's `expose_labels()`
returns the applied map reported by the server. A failed or cancelled PUT may
still have applied; do not blindly replay it. These local mock-tested APIs are
partial Python comparisons, not live behavioral verification.

## Read sandbox entrypoint logs or update its environment

`client.get_sandbox_entrypoint_logs(id, 64 * 1024).await?` reads the entrypoint
session's log, not a process log stream. The caller sets a raw-byte cap from
1 byte to 1 MiB. The SDK requires `text/plain` and identity encoding and replaces
malformed UTF-8 after reading the full bounded response. Use `expose_text()` to
access the sensitive text. This read does not follow logs or prove completeness.

`prepared_toolbox.update_env(&env, &unset).await?` takes a
`BTreeMap<String, String>` and a slice of names to unset. It sends one bounded
request with the prepared toolbox bearer, not the platform key. The operation
is intended for future launches; it does not modify the local environment or
restart existing processes. There is no readback, retry, or rollback. Live
permission is unverified; a server 403 is authoritative. An error or cancelled
future may follow a remote update.

## Read sandbox metrics and manage lifecycle policy

`prepared_toolbox.metrics().await?` reads one bounded system-metrics response
using the prepared toolbox bearer. CPU utilization is a fraction from 0 to 1;
memory and disk counters are in bytes. The timestamp is validated and returned
as the original string. Live permission for the existing toolbox grant was not
verified.

`client.reset_sandbox_idle_timer(id).await?` submits one reset and returns the
server's lifecycle fields. To change the policy, pass
`SandboxLifecyclePolicyOptions` to
`client.update_sandbox_lifecycle_policy(id, options).await?`. For example,
`idle_expiry_seconds: Some(-1)` with no idle action requests that idle expiry
be cleared. Other absent options are omitted. The SDK reads fresh sandbox
details before patching: `Stop` requires macOS and is rejected when persistence
is explicitly false; `Pause` is unsupported. `Delete` configures future remote
deletion, not immediate deletion.

Both mutations return a `SandboxLifecycle` snapshot rather than updating a
sandbox handle. A failure or cancelled future may follow a remote change;
there is no retry, readback, or rollback.

## Submit a sandbox fork or manage network policy

`client.request_sandbox_fork(id, SandboxForkOptions::default()).await?`
submits one fork without waiting. Set `memory: Some(false)` to request a
disk-only fork; omitting it leaves the choice to the server. Use
`expose_id()` on the acknowledgement to look up the new sandbox separately.
Forks can copy disk or memory state and create billable resources. A failure or
cancellation can follow acceptance; the SDK does not retry or clean up.

`client.get_sandbox_network_policy(id).await?` reads the desired and applied
policy separately. Pass the returned `etag()` unchanged to
`client.update_sandbox_network_policy(id, input, etag).await?`. The update is a
conditional **full replacement**, not a patch; omitted fields do not inherit
old settings. An empty object is allowed by the Python contract and can leave
egress open. The SDK does not refetch or replay on a stale ETag. An accepted
response is not proof that the policy is enforced.
`client.reset_sandbox_network_policy(id, etag).await?` sends a literal JSON
`null` with the same conditional header to request the server's default policy.
It does not guarantee that the defaults are restrictive or already applied.

## Read or replace sandbox secret attachments

`client.get_sandbox_secrets(id).await?` reads attached project secret names,
the ETag, and desired and applied revisions. It does not return secret values.
Pass the ETag unchanged to
`client.replace_sandbox_secrets(id, &names, info.etag()).await?` to replace the
full attachment list; an empty list clears attachments. This does not change or
delete the underlying project secrets. A stale ETag is an error, and an accepted
response does not mean the change has applied. Neither call retries or polls
for application. Avoid logging names, ETags, or raw status details.

## Capture a sandbox or promote an image

- `request_sandbox_image_capture(id, SandboxImageCaptureOptions::default())`
  submits a filesystem capture and returns an acknowledgement with
  `expose_image_id()`. Optional fields set the name or anonymous idle expiry.
- `request_sandbox_snapshot_capture(id, name)` requests a named snapshot that
  can include memory and disk. The acknowledgement exposes `expose_snapshot_id()`.
- `request_image_promote(image_id, name)` requests promotion of an anonymous
  image to a named image. It is not a general rename operation.

Each method sends one request. Unlike the pinned Python methods, none follows
up with a detail read. Use `get_image()` or `get_snapshot()` to inspect the
result and the respective settlement helper if you need to wait. Captures can
retain sensitive data and incur costs. A failed or cancelled request does not
prove the server made no change, and the SDK does not retry or clean up.
