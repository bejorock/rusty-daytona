# SDK guide

[Project README](../../README.md) · [Remaining-work roadmap](../roadmap.md)

Start with [Getting started](getting-started.md) to configure the client, inspect an existing sandbox, or run a disposable sandbox workflow.

- [Authentication and toolbox access](access.md): API keys, prepared service credentials, and opt-in project JWT reads.
- [Sandboxes](sandboxes.md): create, search, wait, and request lifecycle changes.
- [Filesystem](filesystem.md): read and write files, transfer local files, and watch directories.
- [Processes and sessions](processes.md): run commands, collect logs, and use shell or interpreter sessions.
- [Git](git.md): inspect or change a repository inside a sandbox.
- [Docker, preview ports and computer use](desktop.md): check readiness, manage links, and interact with the desktop.
- [Images and builds](images.md): submit builds, package local contexts, and read build logs.
- [Snapshots, volumes, reservations and project resources](resources.md): manage supporting resources and read limits and metadata.

The topic pages show focused snippets. Most assume an existing `DaytonaClient` named `client` and run inside an async function. The [getting-started examples](getting-started.md) are complete Cargo example programs.
