# Docker, preview ports and computer use

[SDK guide](README.md) · [Getting started](getting-started.md)

## Inspect Docker status and listening ports

```rust,ignore
let status = toolbox.docker_status().await?;
let ports = toolbox.list_ports().await?;
let in_use = toolbox.is_port_in_use(8080).await?;
```

Each is one read using the prepared toolbox credential, never the platform key.
Docker status is a reported state, not a readiness wait or a Docker connection.
Port inspection does not open, publish, or connect to a port. These calls can
return authorization errors; live grant sufficiency was not verified.

Use `toolbox.wait_docker_ready(Duration::from_secs(30)).await?` to wait for a
reported ready state. Give it a positive budget from 1 ms through 24 hours.
It polls without starting or restarting Docker. Terminal states and local
expiry return a `DockerWaitError` whose `last_status()` may be available.

## Read computer-use status, displays, and windows

```rust,ignore
let desktop = client.prepare_computer_use(sandbox_id).await?;
let status = desktop.get_status().await?;
let displays = desktop.list_displays().await?;
let windows = desktop.list_windows().await?;
```

Preparation discovers the endpoint and requests a `desktop` grant with no preview
ports. It can issue a token even if the request later fails or is canceled. The
platform key is never sent to the toolbox. The grant is not a read-only permission
guarantee, and its live sufficiency has not been verified. A 403 is returned without
requesting a broader grant or retrying.

Each read is one bounded GET with a 60-second request timeout and a 64 KiB response
limit. Display and window lists each accept up to 256 entries. These calls do not
start the desktop or confirm availability. Treat window titles, raw status and
failure strings, endpoints, and tokens as sensitive.

## Read desktop add-on diagnostics

```rust,ignore
let processes = desktop.get_process_status_map().await?;
let status = desktop.get_process_running_status(process_name).await?;
let logs = desktop.get_process_logs(process_name).await?;
let errors = desktop.get_process_errors(process_name).await?;
```

Each call makes one GET using the existing desktop bearer. The status map accepts
up to 256 entries, sorted by name, and reports restart backoff in milliseconds.
All four reads cap the response at 64 KiB. The named reads preserve the name
returned by the server; it is not proof of process identity. Treat names, log and
error text, and status contents as sensitive. These calls never start or restart
an add-on, follow logs, or retry a failed request.

## Capture a desktop screenshot

```rust,ignore
use rusty_daytona::{ComputerUseScreenshotFormat, ComputerUseScreenshotOptions};

let screenshot = desktop.screenshot(ComputerUseScreenshotOptions {
    format: Some(ComputerUseScreenshotFormat::Png),
    show_cursor: Some(false),
    ..Default::default()
}).await?;
```

Default options request the full screen. Set `region` for a rectangle; setting
`format`, `quality`, or `scale` selects a compressed route. Each call makes one
GET with the existing desktop bearer, a 60-second deadline, and a 2 MiB cap on
actual JSON response bytes. `expose_screenshot()` returns the server string
without decoding or validating the image, and `size_bytes()` is the server's
reported size. Treat screenshot data and cursor coordinates as sensitive. Live
grant sufficiency has not been verified.

## Read and search the desktop accessibility tree

```rust,ignore
use rusty_daytona::{ComputerUseA11yFindOptions, ComputerUseA11yNameMatch, ComputerUseA11yScope};

let tree = desktop.accessibility_tree(ComputerUseA11yScope::Focused, None, Some(8)).await?;
let matches = desktop.accessibility_find(
    ComputerUseA11yScope::Focused,
    ComputerUseA11yFindOptions {
        name: Some("Save"),
        name_match: Some(ComputerUseA11yNameMatch::Exact),
        ..Default::default()
    },
).await?;
```

Both calls use the existing desktop bearer. Search matching is performed by the
server. Rust limits each response to 64 KiB, 256 total nodes, and 32 levels below
each root at most. Exceeding a local limit returns an error, not a partial tree.
`truncated()` reports the server's flag; it does not prove completeness. Treat
node IDs, text, values, and coordinates as sensitive. These methods do not focus,
invoke, or modify elements.

## Send one desktop accessibility action

`PreparedComputerUse` supports `accessibility_focus(id)`,
`accessibility_invoke(id, action)`, and `accessibility_set_value(id, value)`.
The node ID and other strings are passed through unchanged. For invoke, `None`
omits the action; `Some("")` sends an explicit empty string. Each method sends one
request without retrying. An acknowledgement does not prove the action took effect.

## Read desktop recording metadata

```rust,ignore
let recordings = desktop.list_recordings().await?;
if let Some(entry) = recordings.expose_recordings().first() {
    let detail = desktop.get_recording(entry.expose_id()).await?;
    let size_bytes = detail.size_bytes(); // Optional server-reported value.
}
```

Each call issues one GET with the existing desktop bearer and caps the response
at 64 KiB. Listing preserves server order and duplicates and rejects more than
256 entries rather than returning a partial list. IDs, filenames, and paths are
sensitive server metadata. These methods never open a returned path, download
media, or change recording state.

## Download recording bytes

```rust,ignore
let recording = desktop.download_recording(recording_id, 4 * 1024 * 1024).await?;
let bytes = recording.expose_bytes();
```

Supply an explicit limit from 1 byte to 16 MiB. The download uses the existing
desktop bearer and returns a complete in-memory response or an error. It accepts
HTTP 200 with `video/mp4` and identity encoding only. The bytes are sensitive and
opaque: the SDK does not validate the MP4, play it, or write a local file.

## Start, stop, and delete recordings

```rust,ignore
let started = desktop.start_recording(Some("test-run")).await?;
let id = started.expose_id();
let stopped = desktop.stop_recording(id).await?;
// Destructive: delete only when the recording is no longer needed.
desktop.delete_recording(id).await?;
```

Each operation sends one explicit request with the prepared desktop bearer.
`start_recording(None)` sends an empty JSON object. Start and stop return
metadata; delete discards the acknowledgement. None of the calls retries,
polls, downloads media, or touches the local filesystem. An error or
cancellation can occur after a remote change. An acknowledgement does not
prove finalization or erasure. Live authorization and behavior are unverified.

## Read the desktop mouse position

```rust,ignore
let point = desktop.get_mouse_position().await?;
let (x, y) = (point.x(), point.y());
```

This sends one GET with the prepared desktop bearer and returns the server's
signed pixel coordinates unchanged. It does not move the mouse or send input.
The response is capped at 64 KiB, and `Debug` redacts the coordinates.

## Send one desktop mouse action

Use `desktop.move_mouse`, `click_mouse`, `drag_mouse`, or `scroll_mouse` on a
prepared computer-use object. Each method sends one request with no retry.
Optional button, double-click, and scroll amount values are omitted when `None`.
Move, click, and drag return server-reported coordinates; scroll returns a
`success()` flag. Neither proves the action took effect. An error or cancellation
can occur after the server has acted.

## Send one desktop keyboard action

A prepared computer-use object supports `type_text`, `press_key`, and `hotkey`.
`type_text` accepts an optional pause between key presses as a `Duration`.
`press_key` accepts an optional slice of typed modifiers. `hotkey` passes the
shortcut string through unchanged. Each method sends one request without retrying;
an acknowledgement does not prove the action took effect.

## Control the prepared desktop lifecycle

```rust,ignore
use rusty_daytona::DesktopResolution;

let started = desktop.start_desktop(Some(DesktopResolution::R1280x720)).await?;
let status = started.status();
let restarted = desktop.restart_desktop(None).await?;
let stopped = desktop.stop_desktop().await?;
```

Each method sends one explicit POST with the existing desktop bearer. `None`
leaves the resolution unspecified. Start and stop return a bounded process
status map; restart validates the server's `active`/`ready` acknowledgement.
These calls do not poll or retry. An acknowledgement is not a liveness check,
and an error or cancellation does not mean the desktop was left unchanged.
Live authorization and behavior have not been verified.

## Restart a named desktop add-on

`desktop.restart_addon_process(name).await?` sends one bodyless POST for the
named add-on, not the whole desktop. The result exposes the server's message
and process name through explicit accessors; neither proves identity or
readiness. There is no retry or follow-up polling. An error or cancellation
can occur after a remote change. Live behavior is unverified.

## List registered preview endpoints

`client.list_preview_endpoints(sandbox_id, PreviewEndpointListOptions::default())`
fetches one platform page. `client.iter_preview_endpoints(sandbox_id, options)`
returns a lazy iterator with an async `next()`. The iterator reports a repeated
nonempty cursor as a pagination error rather than silently stopping. These
operations do not publish ports, mint preview credentials, or connect to the
returned URLs. Treat those URLs as sensitive server-provided data.

## Manage preview ports and links

| Method | Behavior |
| --- | --- |
| `expose_preview_port(id, port, public)` | Register a port. Pass `false` for private access; `true` requests credential-free public access. |
| `unexpose_preview_port(id, port)` | Request removal of the endpoint. A 404 is still an error. |
| `get_preview_link(id, port)` | Resolve the endpoint. **An initial 404 triggers private registration**, so this is not a read-only call. Returns an empty token for public previews; otherwise returns the preview route token, without Python's optional extra token mint. |
| `create_signed_preview_link(id, port, ttl)` | Request a signed URL for one port. `None` leaves the lifetime to the server; `Some(seconds)` must be positive. Does not automatically expose the port. |
| `expire_signed_preview_links(id)` | Request revocation of existing signed links for **every port** on the sandbox. It does not wait for confirmation. |

Treat returned URLs and tokens as secrets. The SDK never opens a returned URL
or sends the platform key to it. A private preview's route token is intended for
`X-Daytona-Preview-Token`; JWT expiry metadata, when available, is advisory and
not proof of authorization. Signed URLs carry their token in the URL itself.
Errors or dropped futures do not imply rollback, and live preview behavior has
not been verified.
