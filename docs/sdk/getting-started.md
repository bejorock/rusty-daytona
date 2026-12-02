# Getting started

[SDK guide](README.md) · [Project README](../../README.md)

## Configure the client

Use a Tokio runtime with the time driver enabled. In your app, use the [Cargo dependencies from the README](../../README.md#installation). For the examples below, run the commands from the SDK checkout instead.

Supply `DAYTONA_API_KEY` through your environment or secret manager. `DaytonaClient::new(DaytonaConfig::default())` reads it and optionally reads `DAYTONA_V2_API_URL`. The default URL is `https://api.daytona.com`. You can also provide `api_key` and `api_url` directly in `DaytonaConfig`; explicit values take precedence. Use HTTPS for live endpoints and use HTTP only on a trusted network or loopback.

## Inspect an existing sandbox first

Set `DAYTONA_SANDBOX_ID` to the ID of a sandbox you can access:

```sh
cargo run --example read_sandbox
```

[Source](../../examples/read_sandbox.rs) · [Sandbox operations](sandboxes.md)

This sends a read-only request and prints the reported platform state. It does not start the sandbox or test toolbox connectivity. A `401` or `403` means the request was not authorized; check the API URL, project, and permissions rather than repeatedly sending it. A `404` is a status error, not proof that a resource was deleted.

## Try a disposable sandbox workflow

**This example calls live APIs, creates a sandbox, and can incur costs.** Use a disposable Daytona project and a private terminal. The SDK generates a fresh idempotency key for this convenience call; you do not need to supply one.

```sh
cargo run --example sandbox_workflow
```

[Source](../../examples/sandbox_workflow.rs)

1. `client.create_sandbox().await?` submits one default-image request and polls for `Started`, with 60 seconds total for the request and wait. Retain the returned `sandbox.id()` privately if you need to reopen it later.
2. `sandbox.write_text(path, text).await?` uploads the sample. `sandbox.read_text(path)` is the matching strict UTF-8 read; both are capped at 1 MiB and prepare fresh filesystem credentials on each call.
3. `sandbox.run("cat /tmp/rusty-daytona-example.txt").await?` prepares separate command credentials and returns bounded `stdout()` and `stderr()` views. Check `exit_code()` and `execution().logs().stop()` before treating the result as successful or complete. For argument vectors instead of trusted shell text, use the [process API](processes.md).
4. `sandbox.delete().await?` sends one DELETE and waits within the same 60-second budget for `Destroyed` or a confirmation-side 404. The example attempts deletion even when the work returns an error. Verify cleanup separately in Daytona; a client observation does not prove erasure or that billing stopped.

An ordinary create error exposes `sandbox_id()` if a usable acknowledgement was received, and `idempotency_key()` if key generation succeeded. Treat both as sensitive. Inspect the disposable project before making another create, even if no ID was returned. Cancellation returns no recovery information and the SDK does not clean up on cancellation, drop, or program exit. If deletion is ambiguous, reconcile the saved ID; do not blindly replay the mutation.

To reuse a sandbox, call `client.open_sandbox(saved_id).await?`. This checks the exact ID without starting it. If you want to bring it back online, call `sandbox.start().await?` explicitly before filesystem or process operations. Those operations do not wake the sandbox.

## What to expect

- **Readiness and access are separate.** `Started` is a platform observation. The filesystem, process, Git and desktop services prepare their own scoped credentials. The SDK does not automatically renew those credentials; see [toolbox access](access.md).
- **Reads and waits are bounded.** Deadlines stop local work. They do not undo transmitted mutations or kill remote processes. Log collection may be truncated or stop at a configured limit; inspect its stop reason before relying on completeness.
- **Treat returned data as sensitive.** Avoid logging credentials, signed URLs, cursors, sandbox details or remote output. The disposable example deliberately prints only the cleanup ID, exit status on failure, and log collection metadata; keep its output private.
- **Choose the appropriate verification.** The examples can be compiled with `cargo check --examples` without contacting Daytona. Running either example is a live operation; the repository does not claim live compatibility from offline tests.
