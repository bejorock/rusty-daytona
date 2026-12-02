# Authentication and toolbox access

[SDK guide](README.md) · [Getting started](getting-started.md)

## Choose the authentication path

Use `DaytonaClient` with an API key for the main SDK surface. It uses that key for platform requests such as sandbox creation. For operations inside the sandbox, prepare the service you need: `prepare_filesystem`, `prepare_toolbox` (processes, shells and interpreters), `prepare_git`, or `prepare_computer_use`. Keep each prepared value scoped to the sandbox and service for which it was issued. A `403` does not trigger a broader credential or a retry.

Use `ProjectReadClient` instead when you start with a project JWT and only need one of its supported read operations. It is not a JWT replacement for `DaytonaClient`.

## Prepare toolbox authentication

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let prepared = client.prepare_toolbox("sandbox-id").await?;
// Treat prepared.endpoint() and prepared.expose_access_token() as secrets.
# let _ = prepared;
# Ok(())
# }
```

This discovers the endpoint through the platform, then explicitly mints one
`toolbox:exec` token with no preview ports. It sends no toolbox request and does
not establish connectivity, sandbox state, authorization, or token validity.
The endpoint and token are sensitive; never log them or send the token to an
untrusted origin. The caller must trust the platform and the endpoint it returns;
URL checks are not SSRF protection. HTTP is only for trusted private networks or
local mocks. The platform API key is never sent to the endpoint. Expiry is server
metadata, not a guarantee of current validity.

Unlike Python's lazy broad-grant authentication, grant metadata must exactly match
the requested scope; missing or broader grants fail closed. No refresh, cache,
retry, fallback, revocation or cleanup is performed during preparation. Minting is
a mutation: cancellation, timeout, disconnect, malformed responses, and server
errors may leave an issued token, even if no handle is returned. Subsequent calls
explicitly mint again. Each platform request has its own 60-second timeout; mint
responses are limited to 65,536 bytes, independently of the detail limit.

## Exchange a JWT for a project token

```rust,ignore
use rusty_daytona::ProjectTokenAuth;

let auth = ProjectTokenAuth::new("https://api.daytona.com", jwt, project_id)?;
let token = auth.get_token().await?;
```

The provider reads no environment variables. Its clones share a cache and
serialize exchanges. Treat both the JWT and `token.expose_access_token()` as
secrets. Use only a trusted HTTPS API URL; plain HTTP is allowed only for
numeric loopback hosts.

If an existing request returns 401, `refresh_after_unauthorized(&token)` can
refresh the token used for that request. It returns `None` if the exchange
returns the same token text. It does not replay the request. The provider does
not verify JWT claims or change how `DaytonaClient` authenticates.

For sandbox, image, snapshot, and volume lookups, project budget, or catalog
pages, use the opt-in read client instead of handling the bearer yourself:

```rust,ignore
use rusty_daytona::{ProjectReadClient, ProjectTokenAuth};

let auth = ProjectTokenAuth::new("https://api.daytona.com", jwt, project_id)?;
let client = ProjectReadClient::new(auth);
let sandbox = client.get_sandbox(sandbox_id).await?;
let image = client.get_image(image_id).await?;
let budget = client.get_project_budget().await?;
let snapshot = client.get_snapshot(snapshot_id).await?;
let volume = client.get_volume(volume_name_or_id).await?;
let volume_by_id = client.get_volume_by_id(volume_id).await?;
```

Snapshot lookup does not wait for readiness. Volume lookup never creates a
missing volume; `get_volume_by_id` asks the server to resolve IDs only.

Each call uses one 60-second deadline and accepts up to 64 KiB of response
JSON. If the first GET returns 401, the client retries it at most once and only
with a different project token. It sends the original JWT only to the exchange
endpoint, not to resource routes. These methods return the existing Rust data
projections, not Python handles, and do not wait for readiness or mutate
resources. `DaytonaClient` remains API-key based.

```rust,ignore
let sandboxes = client.search_sandboxes_with_bounds(
    Default::default(), Default::default(), Default::default(),
).await?;
let images = client.list_images(Default::default()).await?;
let snapshots = client.list_snapshots(Default::default()).await?;
let volumes = client.list_volumes(Default::default()).await?;
```

Catalog methods reuse the existing filter and page types. They return one page
of up to 200 entries and never follow its cursor. Sandbox search never falls
back to an unfiltered list. Image and snapshot listing can switch between search
and list when the server reports search unavailable or list retired; clones
share each resource's choice independently. A switch uses the same 60-second
call deadline, and each route may retry one 401 with a different token. Volume
listing has no fallback.

```rust,ignore
let secret = client.get_secret(secret_name).await?;
let secrets = client.list_secrets(Default::default()).await?;
let reservation = client.get_mac_reservation(reservation_id).await?;
let reservations = client.list_mac_reservations(Default::default()).await?;
```

Secret reads return metadata only, never values. Both list methods return one
page without following its cursor. Reservation reads don't book, renew, or
update a reservation. Project-token access to reservation routes has not been
verified against a live service.

```rust,ignore
let models = client.list_mac_models().await?;
let catalog = client.get_mac_catalog(Some(region_id)).await?;
let actions = client.list_audit_actions().await?;
let limits = client.get_organization_limits(organization_id).await?;
```

The audit registry describes action names, not recorded events. Organization
limits require an explicit ID; the project-token client does not discover a
default organization. These reads have been tested offline only. Reported
pricing, availability, and limits are advisory.

For lazy traversal, use `iter_images`, `iter_snapshots`, `iter_volumes`,
`iter_secrets`, or `iter_mac_reservations` with the corresponding list options:

```rust,ignore
let mut images = client.iter_images(Default::default());
while let Some(image) = images.next().await? {
    println!("{}", image.expose_id());
}
```

Construction does no I/O. Each iterator owns its options and buffers one page.
A page error or repeated cursor is returned once, then iteration ends. Dropping
an in-flight `next()` future lets you retry the same cursor, but does not undo
requests already sent. Page deadlines still apply; there is no overall iterator
deadline or bound on the number of distinct cursors retained.
