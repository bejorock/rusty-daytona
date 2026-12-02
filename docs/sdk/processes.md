# Processes and sessions

[SDK guide](README.md) · [Getting started](getting-started.md)

## Request process start

```no_run
use rusty_daytona::{DaytonaClient, DaytonaConfig, ProcessCommand};
# async fn example() -> Result<(), rusty_daytona::Error> {
let client = DaytonaClient::new(DaytonaConfig::default())?;
let prepared = client.prepare_toolbox("sandbox-id").await?;
let accepted = prepared.request_process_start(ProcessCommand::Argv(vec![
    "echo".into(), "hello from Rust".into(),
])).await?;
// accepted.process_id() is sensitive; do not log it.
# let _ = accepted;
# Ok(())
# }
```

This sends one toolbox `POST /processes` using only the prepared bearer. Use
`Argv` for untrusted arguments; `Shell(String)` intentionally invokes the sandbox
shell. Empty argv is rejected before I/O. Stdin is closed and logs use
`on_exit_ttl`; no cwd, environment, execution deadline or other options are exposed.
The returned `ProcessStartAccepted` is a redacted acknowledgement and state
snapshot—not output, an exit code, a completed command or Python's process handle.
Even a terminal state does not prove success. The raw process ID accessor is
intentionally sensitive.

Start itself does not wait; it has no output retrieval, refresh, retry or cleanup. The 60-second local
network timeout does not limit remote execution. After transmission, cancellation,
timeout, HTTP failure or invalid response can leave an unknown execution outcome;
dropping the future does not kill the command, undo effects, delete the sandbox
or stop costs. One POST is not an exactly-once execution guarantee. Responses are
limited to 65,536 bytes. Live sufficiency of the fixed `toolbox:exec` grant has not
been verified; a 403 is propagated without expanding grants or using the platform
API key. Tests use local mocks only.

## List, delete, start, or control processes

On `PreparedToolbox`:

| Method | Behavior |
| --- | --- |
| `list_processes()` | One unfiltered GET. Returns up to 256 entries, with ID, kind, and state; an oversized response is an error, not a truncated list. |
| `request_process_delete(id)` | One DELETE. The server may stop the process and discard its retained logs. A 404 is an error; the acknowledgement is not proof of termination. |
| `request_process_start_with_open_stdin(command, launch)` | Starts an exec process with stdin open. Existing start and execute methods still use closed stdin. |
| `request_pty_start(command, launch, terminal)` | Starts a remote PTY with open stdin. `None` for the command selects the sandbox shell; `None` for the terminal size sends 80×24. Caller-supplied `TERM` overrides `xterm-256color`. |

The launch methods return a start acknowledgement, not an attached terminal.
For an existing process ID, `request_process_stdin_write(id, input)` accepts
`ProcessStdin::Text(&str)` or `ProcessStdin::Bytes(&[u8])`; bytes are sent as
base64. `request_process_stdin_close(id)` explicitly sends EOF, and
`request_pty_resize(id, terminal)` sends nonzero `PtyTerminalSize` dimensions.
Each sends one request with the prepared toolbox token, without a status check
or retry. The serialized input and acknowledgement each have a 64 KiB limit.
Live attach is not yet available. Acknowledgement does not prove that input was
consumed, EOF took effect, or the terminal was resized. A lost acknowledgement
or canceled future does not undo a request. No live behavior was verified.

## Persistent shell sessions

```rust,no_run
use rusty_daytona::{PreparedToolbox, ShellSessionCreateOptions};
# async fn example(prepared: &PreparedToolbox) -> Result<(), rusty_daytona::Error> {
let session = prepared.request_shell_session_create(ShellSessionCreateOptions::default()).await?;
let command = session.request_command_start("pwd", Default::default()).await?;
// `command` is a start acknowledgement. Use its sensitive ID to read output separately.
let _status = session.get().await?;
# Ok(())
# }
```

A `ShellSession` borrows the prepared toolbox. `connect_shell_session(id)`
creates a handle without checking the server. Command start submits work to the
session without waiting for output; `get()` reads the session state and current
working directory. IDs and working directories are sensitive.

Dropping the handle does not clean up the shell. Call `request_delete()`
explicitly when you are done; it can end the shell and its commands, so wait
for any work you need first. Deletion uses the supplied process ID without a
kind check, and its acknowledgement does not prove cleanup is complete.
Timed-out or canceled requests may still have remote effects. There is no
Python-style automatic cleanup. Interpreter contexts use a separate API.

Use `session.run("pwd", Default::default(), Default::default()).await?` to start
one command, wait for its terminal status, and collect bounded binary log
pages. This helper requires closed stdin and enabled log retention. It returns
terminal status and log pages, not Python's combined stdout and stderr. A
nonzero exit is a terminal result; a local timeout is a phase error with no
partial logs. A local failure does not cancel the command or delete the session.

### Save and reconnect a shell session identity

Use a `SandboxBoundToolbox` to capture an identity from a session created or
connected through that exact toolbox:

```rust,no_run
use rusty_daytona::{SandboxBoundToolbox, ShellSessionIdentity};
# fn example(bound: &SandboxBoundToolbox, session_id: &str) -> Result<(), rusty_daytona::Error> {
let session = bound.toolbox().connect_shell_session(session_id)?;
let saved = bound.shell_session_identity(&session)?.to_json()?;
let identity = ShellSessionIdentity::from_json(&saved)?;
let reconnected = bound.reconnect_shell_session(&identity)?;
# let _ = reconnected;
# Ok(())
# }
```

The JSON contains `sandboxId` and `sessionId`, not credentials or an endpoint.
Treat those IDs as sensitive. The codec accepts documents up to 64 KiB.
Reconnect checks the exact sandbox ID locally and uses the destination
wrapper's toolbox for later requests. It does not check whether the session
still exists or whether two wrappers point to the same installation.

## Interpreter-context lifecycle

```rust,ignore
let context = prepared
    .request_interpreter_context_create("python", Default::default())
    .await?;
let contexts = prepared.list_interpreter_contexts().await?;
let same_context = prepared.connect_interpreter_context(
    context.expose_id(),
    context.expose_language(),
)?;
// Only delete a context you no longer need.
same_context.request_delete().await?;
```

These handles use `/sessions`, separate from persistent shells. Creation
accepts an optional ID, working directory and environment. Connecting by ID
and language is local only: it does not check existence or readiness. Listing
excludes exact `shell` entries and returns at most 256 contexts from one
response; it does not follow cursors. Treat IDs and metadata as sensitive.

Dropping a handle does not delete the context. Deletion is explicit, and an
acknowledgement does not prove cleanup completed. A timed-out or canceled
mutation may already have reached the server. Live access with the prepared
toolbox grant is unverified.

Run code in an existing context with
`context.run(code, None, Default::default()).await?`. The result includes
terminal process status, bounded raw log pages, and a structured view of
stdout, stderr, display outputs, and interpreter errors. Display data is
untrusted JSON; the SDK does not render it. Malformed structured frames are
skipped in the view but remain available in the raw pages. Neither view
promises complete output.

The run does not create or delete contexts. If ordering matters, serialize
runs yourself. A nonzero exit is returned as data. A local timeout reports
which phase failed without returning partial output or interrupting remote work.

### Save and reconnect an interpreter context

```rust,ignore
use rusty_daytona::InterpreterContextIdentity;

let bound = client.prepare_sandbox_bound_toolbox(sandbox_id).await?;
let context = bound.toolbox().connect_interpreter_context(context_id, "python")?;
let saved = bound.interpreter_context_identity(&context)?.to_json()?;

// A separately prepared toolbox gets its own scoped credentials.
let later = client.prepare_sandbox_bound_toolbox(sandbox_id).await?;
let identity = InterpreterContextIdentity::from_json(&saved)?;
let context = later.reconnect_interpreter_context(&identity)?;
```

The JSON codec is capped at 64 KiB and writes only `sandboxId`, `contextId`,
and `language`; it never copies the toolbox endpoint or bearer. Treat the
identity itself as sensitive metadata. Capture only accepts a handle borrowed
from that exact wrapper. Reconnect compares the exact sandbox ID locally and
makes no request. It does not verify that the context still exists, that the
caller is authorized, or that the same ID identifies the same sandbox across
Daytona installations.

### Order runs on an explicit interpreter context

```rust,ignore
let ordered = prepared.ordered_interpreter();
let result = ordered.run(&context, code, None, Default::default()).await?;
```

Reuse one `ordered` instance for handles from the exact same prepared toolbox.
Handles with the same context ID share a local queue even after reconnecting;
queue time counts toward the run deadline. Direct `context.run` calls don't use
that queue. `ordered.request_delete(&context)` sends a deletion request without
waiting for the queue, cancelling runs or closing local handles. Queued runs
can still try to start and may fail if the server has deleted the context.

### Run without an explicit interpreter context

```rust,ignore
let interpreter = prepared.implicit_interpreter();
let result = interpreter.run(code, Default::default()).await?;
```

Omitting the language selects `python`. Reuse the same `interpreter` instance
when runs in the same language must not overlap locally. Different languages
and separate instances can proceed independently. The execution deadline
includes time spent waiting for the language gate. The SDK does not create or
delete a session or interrupt remote work on timeout. Local cancellation can
leave remote work running; local ordering does not guarantee remote ordering
or shared kernel state.

### Run in a temporary interpreter context

```rust,ignore
let isolated = prepared
    .run_isolated_interpreter(code, "python", Default::default())
    .await?;
let (execution, cleanup) = isolated.into_parts();
// Inspect both: a successful execution does not imply successful cleanup.
```

Setup and execution share one deadline. After a valid creation response, the
SDK attempts one deletion with a separate five-second budget, even when
execution fails or times out. A setup error may mean creation reached the
server but no usable context ID was received; in that case the SDK does not
guess which context to delete. Dropping the future can prevent cleanup, and
a deletion acknowledgement does not prove that remote work stopped.

## Process status and bounded completion polling

```no_run
use rusty_daytona::{PreparedToolbox, WaitProcessOptions};
# async fn example(prepared: &PreparedToolbox, id: &str) -> Result<(), rusty_daytona::Error> {
let snapshot = prepared.get_process_status(id).await?;
let completed = prepared.wait_process_completion(id, WaitProcessOptions::default()).await?;
// process_id() is sensitive; completion is metadata, not output or a success guarantee.
# let _ = (snapshot, completed);
# Ok(())
# }
```

These methods use an explicit sensitive ID and prepared bearer; the returned
snapshot is not a process handle. GET requires the returned ID to match exactly,
so aliases resolving to another ID are rejected. The polling-only wait differs
from Python's `/wait` and does not collect output, retry, remint, or refresh.
Unknown states continue polling; terminal nonzero exit is data. 404 and 401/403
are errors, not completion. Live sufficiency of the fixed grant is unverified.
The default 60-second monotonic local budget and one-second completion-spaced
interval are configurable within fixed bounds; a separate 60-second network
limit applies. A Tokio time driver is required. Neither is a server execution
deadline. Timeout or cancellation stops only local waiting: it does not kill
remote work, undo effects, delete sandboxes, stop costs, imply process failure,
or guarantee the server did not receive a GET. Cooperative timers and parsing
do not provide hard real-time guarantees. Trust the prepared endpoint; do not
log IDs, credentials, commands or endpoint URLs.

## One bounded process log page

```no_run
use rusty_daytona::{PreparedToolbox, ProcessLogOptions};
# async fn example(prepared: &PreparedToolbox, id: &str) -> Result<(), rusty_daytona::Error> {
let page = prepared.get_process_logs(id, ProcessLogOptions::default()).await?;
// frame.data(), frame.channel(), frame.cursor(), and page cursors are sensitive.
for frame in page.frames() { let _bytes = frame.data(); }
# Ok(())
# }
```

One non-follow GET returns a page of strictly decoded base64 bytes, not text or a
process handle. The caller supplies the exact ID; the response has no identity to
verify and aliases are unsupported. Limit defaults to 128, bounds 1–256, and an
optional cursor is limited to 4096 UTF-8 bytes. Empty and omitted cursors remain
distinct on the wire. Bodies are capped at 65,536 bytes and 256 frames, with no
partial result on local limit error. Server-reported truncation and EOF are claims,
not guarantees of complete output, exit success, consistency or exactly-once
retrieval. Logs can expire or be evicted even after terminal status, and waiting
is not synchronized with reading. No text, SSE, follow, automatic pagination,
retry, replay, refresh, execution or cleanup is performed. A caller may reread
deliberately. A 404 may mean expiration and 409 an expired cursor; both are
errors. Live route and fixed-grant sufficiency are unverified; 403 is authoritative.
The independent 60-second network/body timeout, local cap or cancellation stops
only local reading, not remote work, resources or costs, and implies no remote
failure. Cooperative timers are not hard real-time. Trust the prepared endpoint;
HTTP is suitable only on trusted networks. IDs, URLs, credentials, cursors,
channels and output are sensitive; do not log accessor results.

## Follow live process logs

`PreparedToolbox::follow_process_logs(id, ProcessLogFollowOptions::default())`
opens one HTTP SSE connection. Call `next().await` on the returned
`ProcessLogFollow` to pull binary log frames, state updates, warnings, and a
server EOF event. The options accept an optional cursor and limit and default to
a 60-second deadline for opening and consuming the stream.

The stream accepts at most 256 events, 64 KiB per frame, and 2 MiB of consumed
stream bytes. `expose_cursor()` returns the last accepted checkpoint for an
explicit follow request; there is no automatic reconnect. Cursor and event
payloads are sensitive. An HTTP disconnect before a server EOF event is an
error; server EOF does not prove the logs are complete or the process succeeded.
`close()` releases the local stream without stopping the process. This is the
bounded counterpart to Python's `stream_logs`, not WebSocket attach.

## Bounded process log collection

```no_run
use rusty_daytona::{CollectProcessLogsOptions, PreparedToolbox};
# async fn example(prepared: &PreparedToolbox, id: &str) -> Result<(), rusty_daytona::Error> {
let result = prepared.collect_process_logs(id, CollectProcessLogsOptions::default()).await?;
for page in result.pages() {
    // Retention metadata and frame accessors are sensitive.
    let _retention = (page.truncated_head(), page.first_available_cursor());
    for frame in page.frames() { let _bytes = frame.data(); }
}
let _eligible_server_continuation = result.resume_cursor();
# Ok(())
# }
```

This partial counterpart to Python `_all_logs` collects whole pages, in server
order, without deduplicating. Defaults are 8 pages, 1024 frames, 262,144 decoded
bytes, 128 frames requested per page and 30 seconds overall. Maximums are 16
pages, 4096 frames, 1,048,576 decoded bytes, 256 per page, 24 hours; all limits
must be nonzero. Per-page 65,536 wire bytes and 256 frames apply separately.
Metadata, cursor history, parser intermediates and allocator overhead add to the
decoded-data budget. If a page exceeds aggregate budgets, including at EOF, the
whole operation fails without any partial pages or continuation. Exact budget
fits stop before another request; only budget stops expose an eligible server
continuation. A separate collection resets cycle history. Empty pages, empty or
repeated cursors and overlong cursors stop explicitly, without certified resume.
Each page retains its own truncation and first-available metadata; the latter is
not automatically used for continuation. EOF is only a server claim and does
not imply complete historical logs, process termination or successful execution.
Output and retention can change between pages; duplicates are preserved.

The overall monotonic deadline includes requests and bodies, separately from the
60-second per-request timeout. A deadline wins at a tie; synchronous parsing and
cooperative timers are not hard real-time. Any error discards partial pages, with
no retries, refresh, fallback, signals or cleanup. Cancellation drops local I/O;
it does not stop remote work or costs. The fixed `toolbox:exec` grant's live
sufficiency is unknown and 403 is authoritative. No stream, follow, run, snapshot
or consistency guarantee is provided. IDs, endpoint, bearer, cursors, channels
and output are sensitive; do not log accessor values. Trust the endpoint and use
HTTP only on trusted networks.

### Bounded explicit process execution

Given an already prepared `PreparedToolbox` named `toolbox`:

```rust,no_run
# use rusty_daytona::{PreparedToolbox, ProcessCommand, ExecuteProcessOptions};
# async fn example(toolbox: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
let result = toolbox.execute_process(
    ProcessCommand::Argv(vec!["printf".into(), "hello".into()]),
    ExecuteProcessOptions::default(),
).await?;
let terminal = result.status();
let stop = result.logs().stop();
// Inspect pages/frames as raw sensitive bytes; do not log their contents or IDs.
# let _ = (terminal, stop);
# Ok(())
# }
```

This helper is not Python `run` parity: it starts once, polls, then collects
bounded base64-decoded pages, without inline logs, retries, text aggregation,
server execution deadline or cleanup. Nonzero exit is data. Check the collector
stop and per-page retention metadata; EOF is a server assertion, not proof of
complete history. Logs may expire or be truncated. Errors after acknowledgement
provide sensitive ID and, after wait, terminal status via explicit accessors.
Timeout or cancellation does not kill work: an unacknowledged POST may have
executed and costs may continue. No replay or recovery is automatic. The local
cooperative deadline is not hard realtime. Trust the prepared endpoint; use HTTP
only on trusted networks. Live `toolbox:exec` grant sufficiency is unverified;
403 is authoritative. Never log commands, IDs, tokens, URLs, cursors or output.

### Remote process launch options

With a prepared toolbox, opt in to a remote working directory and environment
spawn-time overrides on either the acknowledgement-only or the bounded
execution method:

```rust,no_run
# use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions, ExecuteProcessOptions};
# async fn example(toolbox: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
let launch = ProcessLaunchOptions {
    cwd: Some("/workspace".into()),
    env: Some([("MODE".into(), "batch".into())].into_iter().collect()),
};
let acknowledgement = toolbox.request_process_start_with_options(
    ProcessCommand::Argv(vec!["printf".into(), "hello".into()]), launch,
).await?;
// acknowledgement.process_id() is sensitive; start is not completion.
let result = toolbox.execute_process_with_options(
    ProcessCommand::Shell("echo hello".into()),
    ProcessLaunchOptions { cwd: None, env: Some(Default::default()) },
    ExecuteProcessOptions::default(),
).await?;
# let _ = (acknowledgement, result);
# Ok(())
# }
```

`None` omits the corresponding field; `Some("")` and an empty map are
forwarded, not omitted. The server determines empty-cwd meaning; omitted env
leaves remote defaults/inheritance to the server. Env entries are string pairs
in a `BTreeMap`, sent as overrides; no local environment is captured. No shell
splitting, local path resolution or sanitization is performed. Cwd and env are
caller-chosen remote inputs and can be dangerous; do not log them or their keys
and values. There are no request size limits for these inputs, so large values
can require large serialization allocations. Trust the endpoint; HTTP is only
for trusted networks. After a POST, timeout, cancellation or a lost response
may leave work and costs, even without a known ID; no cleanup or retry occurs.
Logs may expire or truncate; EOF is not a complete-history guarantee. Live grant
sufficiency remains unverified and 403 is authoritative.

### Optional server execution timeout

Both deadline methods take a **relative**, server-side execution timeout, not an
absolute instant or a local wait timeout. Zero omits it. Positive values round up
to whole milliseconds (1 ns becomes 1 ms), and the inclusive maximum is
2,147,483,647 ms; larger durations are rejected before I/O. Existing methods
continue to omit this field. Unlike Python's dynamic numeric inputs and float
rounding, Rust uses exact `Duration` arithmetic and rejects above-max input.

```no_run
# use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions, ExecuteProcessOptions};
# use std::time::Duration;
# async fn example(toolbox: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
// Trusted endpoint only; handle credentials, commands and the returned ID as secrets.
let accepted = toolbox.request_process_start_with_deadline(
    ProcessCommand::Argv(vec!["echo".into(), "hello".into()]),
    ProcessLaunchOptions::default(), Duration::from_secs(10),
).await?;
// Separately, a second start with bounded local observation:
let mut local = ExecuteProcessOptions::default();
local.timeout = Duration::from_secs(90);
let result = toolbox.execute_process_with_deadline(
    ProcessCommand::Shell("echo hello".into()), ProcessLaunchOptions::default(),
    Duration::from_secs(10), local,
).await?;
# let _ = (accepted, result); Ok(()) }
```

The server contract intends a timeout to stop the process tree, but remote
execution, its standalone clock start, enforcement, and cost cessation have not
been verified. Acknowledgement proves neither start nor completion. The fixed
network timeout is 60 seconds; execute's independent local defaults are 120
seconds overall, 60 seconds waiting, and 30 seconds collecting logs. Local
expiry or cancellation does not kill the process; work and costs may continue
until any server enforcement, even without an acknowledged ID. No retry, signal,
cleanup, refresh, or fallback is performed. A terminal `TimedOut` reason is data,
not a local timeout error. Do not log credentials, endpoints, commands, cwd,
environment, IDs, cursors or output. The fixed grant's live sufficiency is
unverified and a 403 is authoritative. Retention/EOF do not prove complete logs.

## Explicit process signaling

```no_run
use rusty_daytona::{PreparedToolbox, ProcessSignal};
# async fn example(toolbox: &PreparedToolbox) -> Result<(), rusty_daytona::Error> {
toolbox.request_process_signal("process-id", ProcessSignal::Term).await?;
# Ok(()) }
```

The legacy method supports Term, Kill and Int. The separate typed API supports all
seven Python signal names and optional server-scheduled escalation:

```no_run
use rusty_daytona::{PreparedToolbox, ExtendedProcessSignal, ProcessSignalEscalation};
use std::time::Duration;
# async fn example(toolbox: &PreparedToolbox) -> Result<(), rusty_daytona::Error> {
toolbox.request_process_signal_with_options("process-id", ExtendedProcessSignal::Term,
    Some(ProcessSignalEscalation { after: Duration::from_secs(5), target: Some(ExtendedProcessSignal::Kill) })).await?;
# Ok(()) }
```

Without a schedule no escalation fields are sent. With a schedule, an omitted
target means KILL. The local 60-second request timeout is distinct from the
server delay (maximum 600 seconds); a scheduled action may persist after a
local timeout or dropped future and cannot be undone here. Scheduling and
delayed KILL do not guarantee delivery or termination. Trust the prepared
endpoint; the token and process IDs are
sensitive. A signal may affect descendants. Acknowledgement is not proof of
signal delivery, termination, complete output or cessation of costs. A timeout,
cancellation, disconnect or lost/invalid acknowledgement may occur after
signal delivery; do not blindly retry. No wait, retry, automatic signal,
refresh, fallback or cleanup occurs. Status or completion waits are separate,
explicit operations. Live grant sufficiency and containment are unverified; 403
is authoritative. Successful opaque/non-JSON responses are discarded, bounded
to 65,536 bytes; nonempty JSON responses are strictly validated then discarded.
