# rusty-daytona

## Introduction

An unofficial async Rust SDK for Daytona v2. Use it to create and manage sandboxes, transfer files, and run code remotely from a Rust application. It is usable for development and evaluation, but it is not a drop-in replacement for the Python SDK. The default Linux sandbox workflow passed a [live smoke test](docs/roadmap.md#verification-and-scope-decisions). Other workflows are not implied to be live-verified.

## Features

- Create or reopen a sandbox and use one `Sandbox` handle to start it, read and write text, run a command, or delete it.
- Use lower-level APIs for Linux and macOS creation options, state inspection, and ordinary or server-held waits.
- Transfer files, run commands or interpreter code, and collect or follow process logs.
- Manage Git repositories, images and builds, snapshots, volumes, and preview ports. Inspect and control a sandbox desktop when supported by the deployment.
- Use API-key authentication, or JWT exchange with the separate project read client for supported routes.

## Installation

This `0.1.0` preview can be used from an unpacked source archive or local checkout. Point Cargo at that directory:

```toml
[dependencies]
rusty-daytona = { path = "../rusty-daytona" }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time"] }
```

Supply `DAYTONA_API_KEY` through your environment or secret manager. Set `DAYTONA_V2_API_URL` only to override the default (`https://api.daytona.com`). Do not commit keys or put them in command-line arguments.

## Examples

Start by reading an **existing** sandbox. This does not create or delete anything:

```rust
use rusty_daytona::{DaytonaClient, DaytonaConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = std::env::var("DAYTONA_SANDBOX_ID")?;
    let client = DaytonaClient::new(DaytonaConfig::default())?;
    let sandbox = client.get_sandbox(&id).await?;
    println!("Sandbox state: {:?}", sandbox.state);
    Ok(())
}
```

See the [getting-started guide](docs/sdk/getting-started.md) for a runnable create → upload → execute → delete example and cleanup guidance. Browse the [SDK guide](docs/sdk/README.md) for more examples or the [remaining-work roadmap](docs/roadmap.md) for known gaps.

## Release and license

See the [changelog](CHANGELOG.md) for what this preview includes. Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE) for upstream attribution.
