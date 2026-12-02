# Snapshots, volumes, reservations and project resources

[SDK guide](README.md) · [Getting started](getting-started.md)

## List snapshots

```rust,ignore
use rusty_daytona::ListSnapshotsOptions;

let page = client.list_snapshots(ListSnapshotsOptions {
    limit: Some(25),
    ..ListSnapshotsOptions::default()
}).await?;
for snapshot in page.expose_items() {
    let name = snapshot.expose_name();
    let status = snapshot.expose_status();
}
```

`list_snapshots` reads one page, optionally filtered by name or sandbox ID.
It returns bounded summaries, not the full Python snapshot model. The SDK
switches between the search and list endpoints when the server indicates the
current endpoint is unavailable, and remembers the choice across client clones.
Pass the returned cursor in a new `list_snapshots` call, or use
`client.iter_snapshots(options)` to follow pages lazily. Its async `next()`
fetches only when needed, keeps the supplied filters, and reports a page error
or repeated cursor once before stopping. Search results can lag behind recent
changes.

To look up a snapshot directly, use `client.get_snapshot("snapshot-id").await?`.
It returns the same bounded summary as listing and does not wait for the
snapshot to become ready. A name can resolve to a different returned ID.

To wait for the snapshot to settle, use
`client.wait_snapshot_settled("snapshot-id", WaitSnapshotOptions::default())`.
It polls for up to 60 seconds by default. Check `expose_status()` on the
returned summary: `ready`, `failed`, and `error` all end the wait, but only
`ready` indicates readiness. This uses ordinary GET requests, not Python’s
server-held wait.

## List volumes

```rust,ignore
use rusty_daytona::ListVolumesOptions;

let page = client.list_volumes(ListVolumesOptions {
    limit: Some(25),
    ..ListVolumesOptions::default()
}).await?;
for volume in page.expose_items() {
    let name = volume.expose_name();
    let status = volume.expose_status();
}
```

`list_volumes` reads one page of bounded summaries. Pass `page.expose_next_cursor()`
as the `cursor` in a later call if the server supplied one. This method does
not fetch subsequent pages or check whether a volume is ready to mount.

Use `iter_volumes()` to follow pages lazily:

```rust,ignore
let mut volumes = client.iter_volumes(ListVolumesOptions::default());
while let Some(volume) = volumes.next().await? {
    let name = volume.expose_name();
}
```

The iterator fetches only when needed. A page error or repeated cursor ends
iteration with an error; subsequent calls return `None`.

Use `client.get_volume("volume-name-or-id").await?` for a direct lookup, or
`client.get_volume_by_id("volume-id").await?` to ask the server to resolve by
ID only. Both return the same bounded summary as listing. A missing volume
returns an error; neither method creates it or checks readiness.

### Pull an attached volume through the toolbox

`toolbox.pull_attached_volume(volume_id, request_id, timeout).await?` submits or
checks one pull using a caller-owned request ID. `None` uses the server's default
wait; `Some(Duration::ZERO)` asks for a no-wait submit or check. The result can
report pending work. Failure or local cancellation does not establish that the
server left files unchanged. The SDK does not retry or mount the volume.

## Create a volume explicitly

```rust,ignore
use rusty_daytona::{CreateVolumeOptions, VolumeCreateType};

let volume = client.create_volume("build-cache", CreateVolumeOptions {
    volume_type: Some(VolumeCreateType::Disk),
    size_gib: Some(10),
}).await?;
```

Omit the type or size to let the server choose. The method sends one request
and does not wait for readiness, mount the volume, or retry. An error or
cancellation can occur after the server has created the volume, so check
before trying again.

## Request snapshot or volume deletion

Use `client.request_snapshot_delete("snapshot-id").await?` or
`client.request_volume_delete("volume-name-or-id").await?`. Use
`request_volume_delete_by_id()` to ask the server to resolve by ID only.

These are destructive requests. A successful response only acknowledges the
request; a volume may still be deleting. The SDK does not wait, retry, or
confirm deletion. A missing resource remains an HTTP error, and conflicts
never trigger forced deletion. Check the resource before trying again after
an error or cancellation.

## List Mac models and reservations

```rust,ignore
use rusty_daytona::ListMacReservationsOptions;

let models = client.list_mac_models().await?;
let reservations = client
    .list_mac_reservations(ListMacReservationsOptions {
        limit: Some(25),
        ..ListMacReservationsOptions::default()
    })
    .await?;
let next_cursor = reservations.expose_next_cursor();
```

The model list describes registered hardware, not current availability. Use
`client.get_mac_catalog(Some("region-id")).await?` to read reported availability
and prices for a region, or pass `None` to omit the filter. A model's price
can be absent; reported availability and rates are neither bookings nor quotes.

`list_mac_reservations()` fetches one bounded page without following its cursor.
Use `get_mac_reservation()` for a single lookup, or `iter_mac_reservations()`
for lazy traversal:

```rust,ignore
let reservation = client.get_mac_reservation("reservation-id").await?;
let mut reservations = client.iter_mac_reservations(ListMacReservationsOptions::default());
while let Some(reservation) = reservations.next().await? {
    // Inspect the reservation through its explicit accessors.
}
```

The iterator buffers one page and remembers all distinct cursors it has seen.
It has no overall traversal deadline and reports a repeated nonempty cursor
once as an error. These reads neither book nor renew Macs. The Rust summary
exposes selected fields, not the full Python model.

## Create Mac reservations

`client.create_mac_reservation(CreateMacReservationOptions { ... }).await?`
requests one Mac. `client.create_mac_reservations_bulk(CreateMacReservationsBulkOptions { ... }).await?`
requests 1–100 Macs in one call. Set `min_count` to accept fewer than requested,
or omit it to leave the all-or-nothing default to the server. Both methods
require a caller-retained idempotency key and do not retry automatically.

The result is a partial reservation summary or an ordered batch of summaries
from the same response, with no follow-up request. A reported reservation can
have failed charging; batch counts do not verify billing. Either call can incur
charges, even if the client receives an error or is cancelled. No live bookings
were made during testing.

## Update or renew a Mac reservation

`client.update_mac_reservation_auto_renew(id, enabled).await?` sets auto-renew
explicitly. Disabling it does not cancel the current reservation.
`client.renew_mac_reservation(id, retained_key).await?` requests renewal for the
next period and can incur a charge. Supply and retain a unique idempotency key
for each intended renewal; the client never generates a key or retries.

Each method sends one request and returns a partial `MacReservationSummary`
from that response, without a follow-up lookup. An error or cancellation can
occur after the server accepts the request. Tests do not verify live
authorization, billing, or deduplication.

## Read project secret metadata

```rust,ignore
use rusty_daytona::ListSecretsOptions;

let secret = client.get_secret("registry-key").await?;
let page = client.list_secrets(ListSecretsOptions::default()).await?;
let next_cursor = page.expose_next_cursor();
```

These methods return names, allowed domains, optional descriptions, and
timestamps, never secret values. `list_secrets()` returns one bounded page
without following its cursor. For lazy traversal:

```rust,ignore
let mut secrets = client.iter_secrets(ListSecretsOptions::default());
while let Some(secret) = secrets.next().await? {
    let name = secret.expose_name();
    // Use the metadata without logging it.
}
```

The iterator buffers one page and remembers distinct cursors; it has no overall
traversal deadline. A repeated nonempty cursor returns one error and ends the
iterator. Debug output is redacted, but explicit accessors expose metadata.
These methods do not write secrets or verify where they may be used.

## Set or delete a project secret

```rust,ignore
use rusty_daytona::SetSecretOptions;

let domains = ["registry.example.com".to_owned()];
let metadata = client.set_secret("registry-key", secret_value, SetSecretOptions {
    allowed_domains: &domains,
    description: None,
    if_not_exists: true,
}).await?;
```

Create-only sends `If-None-Match: *` and skips the metadata read. For an
upsert (`if_not_exists: false`), `description: None` reads the existing
metadata first and preserves its description; that read and the write are
not atomic. `Some("")` explicitly clears it without a read. The compact JSON
request is capped at 64 KiB including field names and escaping. Use narrow
allowed domains: `"*"` can expose the value to any verified HTTPS host,
including one controlled by a compromised sandbox. The return value is
metadata, never the secret value.

`client.request_secret_delete(name).await?` sends one DELETE. Missing and
conflicting secrets are errors; deletion does not edit sandbox attachments.
An acknowledgement does not prove erasure, and a timeout or cancellation
can follow a remote change. Neither mutation retries automatically.

## Read the project budget and audit action catalog

```rust,ignore
let budget = client.get_project_budget().await?;
let limit_cents = budget.monthly_limit_cents();
let reported_spend_cents = budget.spent_cents();
let actions = client.list_audit_actions().await?;
let target_types = actions.expose_targets();
```

The budget belongs to the API key's project and requires `read:spending`.
Limits and reported spend can be absent; spend is a lagging list-price report,
not an invoice or proof of enforcement. The audit catalog lists possible
actions by target type, not audit log entries or the key's permissions.

## Check API-key context and organization limits

```rust,ignore
let key = client.current_api_key().await?;
let project = key.context().expose_project_name();
let limits = client.get_limits(None).await?;
let concurrent = limits.sandboxes().concurrent();
let cap = concurrent.limit(); // None means unlimited; Some(0) means zero.
let in_use = concurrent.usage();
```

`current_api_key()` fetches project, organization, and permission metadata,
not the token. Some accessors expose sensitive metadata and masked key
fragments; avoid logging them. `get_limits(None)` caches only the first valid
organization ID, shared by clones of that client. A failed or canceled
lookup before the ID is saved can be retried by another call. Each call reads
limits afresh. Use `get_limits(Some("org-id"))` or
`get_organization_limits("org-id")` to bypass discovery and the cache.
Reading limits requires `read:limits`; the reported usage does not reserve
capacity or guarantee that the next request will be accepted.
