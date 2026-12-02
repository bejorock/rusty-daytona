# Git

[SDK guide](README.md) · [Getting started](getting-started.md)

## List branches in a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
let branches = git.list_branches("/workspace/repo").await?;
// Branch names may be sensitive; access them explicitly.
let names = branches.expose_items();
```

`prepare_git` discovers the toolbox endpoint and requests a `toolbox:git`
credential. The platform API key is never forwarded to the toolbox.
`list_branches` makes one read-only request with the Git credential and preserves
branch order and duplicates. It rejects responses above 64 KiB or 256 branches
rather than returning a partial list. There is no retry or token refresh. This
slice was tested with local mocks, not against a live Daytona repository.

## Read a sandbox repository’s Git status

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
let status = git.status("/workspace/repo").await?;
let branch = status.expose_current_branch();
let files = status.expose_file_status();
```

`status` makes one read-only request with the same prepared Git credential.
It returns the server's branch, ahead/behind counts, publication flag, and
ordered file records. Responses above 64 KiB or 256 file records are rejected,
not truncated. Branch names and file records are omitted from debug output.
There is no token refresh, retry, or live verification of repository behavior.

## Clone a repository into a sandbox

```rust,ignore
use rusty_daytona::GitCloneOptions;

let git = client.prepare_git("sandbox-id").await?;
git.clone_repository(
    "https://example.com/team/repo.git",
    "/workspace/repo",
    GitCloneOptions { depth: Some(1), ..Default::default() },
).await?;
```

The SDK sends one clone request to the sandbox toolbox. It does not clone
locally or fetch the source URL itself. Optional branch, commit, shallow depth,
and remote credentials are supported; TLS verification cannot be disabled
through this method. Use a trusted toolbox endpoint and repository source,
especially when supplying credentials.

The request and acknowledgement are each capped at 64 KiB, with a 30-minute
local request deadline and no retry or token refresh. Acknowledgement does not
verify the resulting checkout. Cancellation, timeout, or an invalid response
can leave partial or complete remote changes; inspect the destination before
retrying.

## Initialize a Git repository in a sandbox

```rust,ignore
use rusty_daytona::GitInitOptions;

let git = client.prepare_git("sandbox-id").await?;
git.init(
    "/workspace/repo",
    GitInitOptions {
        bare: false,
        initial_branch: Some("main".into()),
    },
).await?;
```

`init` sends one request using the prepared Git bearer. The path is forwarded
unchanged; `bare` defaults to `false` and the initial branch is optional. The
request and acknowledgement are each capped at 64 KiB, with a 60-second local
request deadline. The SDK does not run Git locally, retry, or refresh the grant.
An acknowledgement does not verify repository state. If the request fails or
is cancelled, the repository may already have been changed.

## Stage files in a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
let files = ["src/main.rs".to_owned(), "Cargo.toml".to_owned()];
git.add("/workspace/repo", &files).await?;
```

`add` sends one request using the prepared Git bearer and passes the list
through unchanged. The sandbox interprets the entries as Git pathspecs; the
SDK does not expand or validate them. An empty list is sent as-is, never
converted into a request to stage everything. The list is capped at 256
entries, and the request and acknowledgement are each capped at 64 KiB.

The SDK does not commit, retry, or refresh the grant. The local request
deadline is 60 seconds. A timeout, cancellation, or invalid acknowledgement
can occur after the sandbox has changed the Git index.

## Commit staged changes in a sandbox repository

```rust,ignore
use rusty_daytona::GitCommitOptions;

let git = client.prepare_git("sandbox-id").await?;
let commit = git.commit(
    "/workspace/repo",
    "Add example",
    GitCommitOptions {
        author: "Example Author".into(),
        email: "author@example.com".into(),
        allow_empty: false,
    },
).await?;
let hash = commit.expose_hash();
```

`commit` trims the author and email and requires both to be nonblank. It sends
one request and returns the hash string from that response, without reading
`HEAD` separately. It does not stage files, push, or retry. The request and
response are each capped at 64 KiB, with a 60-second local deadline. A timeout,
cancellation, or invalid response can occur after the commit was created.

## Create a branch in a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
git.create_branch("/workspace/repo", "feature/example").await?;
```

`create_branch` sends one request with the path and branch name unchanged.
It does not check out the branch, select a starting ref, or retry. The
request and acknowledgement are each capped at 64 KiB, with a 60-second
local deadline. A timeout or cancellation can occur after the branch was
created; the acknowledgement is not a separate check of branch state.

## Check out a branch in a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
git.checkout_branch("/workspace/repo", "feature/example").await?;
```

`checkout_branch` sends one request with the repository path and branch name
unchanged. It does not create a branch, force a switch, or retry. The request
and acknowledgement are each capped at 64 KiB, with a 60-second local deadline.
An error or cancellation can occur after a switch; a successful response is
an acknowledgement, not a separate check of the active branch.

## Delete a branch in a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
git.delete_branch("/workspace/repo", "feature/merged").await?;
```

`delete_branch` uses the server's non-force default. To explicitly request
force, use `delete_branch_with_force(path, name, true)`. The server contract
says force permits deleting an unmerged branch, but not a checked-out one.
The SDK never escalates after a conflict; both conflicts and not-found
responses are errors. The request and acknowledgement are each capped at
64 KiB, with a 60-second local deadline. A timeout or cancellation can occur
after deletion.

## Read a sandbox repository’s commit history

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
let history = git.history("/workspace/repo").await?;
for commit in history.expose_items() {
    let hash = commit.expose_hash();
    let timestamp = commit.expose_timestamp();
    // Use the hash and timestamp as needed.
}
```

`history` makes one request and preserves the server’s order, duplicates,
and timestamp text. `expose_next_cursor()` returns a cursor if the server
included one; this method does not accept a cursor or fetch another page.
It rejects responses over 64 KiB or 256 commits rather than returning partial
results. The request deadline is 60 seconds. The result is not a guarantee
of complete or up-to-date history.

## List a sandbox repository’s Git remotes

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
let remotes = git.list_remotes("/workspace/repo").await?;
for remote in remotes.expose_items() {
    let name = remote.expose_name();
    let url = remote.expose_url();
    // Treat the URL as sensitive; avoid logging it.
}
```

`list_remotes` reads the configured names and URLs in server order. It does
not contact the remotes or fetch another page. Results reject responses over
64 KiB or 256 entries; the local request deadline is 60 seconds. The server
contract describes credential redaction, but the SDK returns URL text as
received. Debug output hides names and URLs.

## Add a Git remote to a sandbox repository

```rust,ignore
let git = client.prepare_git("sandbox-id").await?;
git.add_remote("/workspace/repo", "origin", "https://example.com/team/repo.git")
    .await?;
```

`add_remote` forwards the path, name and URL unchanged in one request. The
SDK does not contact the remote, replace an existing remote, or retry. The
request and acknowledgement are each capped at 64 KiB, with a 60-second local
deadline. A timeout or cancellation can occur after the sandbox has changed
its configuration. The pinned Python SDK and Toolbox contract do not expose a
remote-removal operation.

## Read Git configuration in a sandbox

```rust,ignore
use rusty_daytona::{GitConfigOptions, GitConfigScope};

let git = client.prepare_git("sandbox-id").await?;
let value = git.get_config("user.name", GitConfigOptions {
    path: Some("/workspace/repo"),
    scope: GitConfigScope::Local,
}).await?;
```

The default options read global configuration. A missing or null value is
`None`; an empty string is still a value. HTTP errors, including a missing
local repository, are not treated as missing keys. Values are hidden from
Debug output; use `expose_value()` only when you need the contents. The SDK
makes one read request with a 60-second deadline and a 64 KiB response limit.
It does not change configuration or retry.

## Reset Git state in a sandbox repository

```rust,ignore
use rusty_daytona::GitResetOptions;

let git = client.prepare_git("sandbox-id").await?;
let files = ["src/main.rs".to_owned()];
git.reset("/workspace/repo", GitResetOptions {
    files: Some(&files),
    ..GitResetOptions::default()
}).await?;
```

**Reset can change repository state.** Omitting `files` can affect the entire
repository; `mode: Some("hard")` can discard uncommitted changes. The SDK
forwards caller-supplied options unchanged and leaves interpretation to the
server. `None` omits a field; an explicitly empty string or list is sent.

`reset` sends one request, with at most 256 pathspecs, a 64 KiB cap on both the
request and acknowledgement, and a 60-second local deadline. There is no retry
or rollback. A timeout, cancellation, or invalid acknowledgement can occur
after the sandbox has already made changes.

## Restore files in a sandbox repository

```rust,ignore
use rusty_daytona::GitRestoreOptions;

let git = client.prepare_git("sandbox-id").await?;
let files = ["src/main.rs".to_owned()];
git.restore("/workspace/repo", &files, GitRestoreOptions {
    worktree: Some(true),
    ..GitRestoreOptions::default()
}).await?;
```

**Restore can discard uncommitted changes.** The SDK passes pathspecs and any
`staged`, `worktree`, and `source` options unchanged. An omitted option is
left to the server; explicit `false` and empty values are sent as-is.

The SDK sends one request with at most 256 pathspecs, a 64 KiB cap on both the
request and acknowledgement, and a 60-second local deadline. There is no
retry or rollback. The index or working tree may already have changed when
an error is returned or the request is cancelled.

## Pull into a sandbox repository

```rust,ignore
use rusty_daytona::GitPullOptions;

let git = client.prepare_git("sandbox-id").await?;
git.pull("/workspace/repo", GitPullOptions {
    remote: Some("origin"),
    branch: Some("main"),
    ..GitPullOptions::default()
}).await?;
```

`pull` sends one request to the prepared toolbox. If you supply a username or
password, it goes to that toolbox; use only a toolbox you trust with those
credentials. Options are hidden from debug output. The SDK does not contact
the Git remote directly or resolve conflicts.

The request and acknowledgement are each capped at 64 KiB. The 30-minute local
deadline matches Python’s default, but the Rust method does not expose custom
or unlimited timeouts. There is no retry or rollback. The sandbox may already
have contacted the remote or updated the repository when a request is cancelled
or returns an error.

## Push from a sandbox repository

```rust,ignore
use rusty_daytona::GitPushOptions;

let git = client.prepare_git("sandbox-id").await?;
git.push("/workspace/repo", GitPushOptions {
    remote: Some("origin"),
    branch: Some("main"),
    set_upstream: true,
    ..GitPushOptions::default()
}).await?;
```

`push` sends one request to the prepared toolbox. Upstream tracking is opt-in:
set `set_upstream: true` to request it. The SDK does not add a force flag or
retry a rejected push. Optional credentials go to the toolbox, so use only
one you trust with them. Options are hidden from debug output.

The request and acknowledgement are each capped at 64 KiB, with a fixed
30-minute local deadline. A timeout, cancellation, or invalid acknowledgement
can occur after the remote refs or upstream configuration have changed.

## Write a sandbox Git configuration value

```rust,ignore
use rusty_daytona::{GitConfigOptions, GitConfigScope};

let config = client.prepare_git_config("sandbox-id").await?;
config.set_config("user.name", "Sandbox Developer", GitConfigOptions {
    path: Some("/workspace/repo"),
    scope: GitConfigScope::Local,
}).await?;
```

This explicit preparation requests both `toolbox:git` and `toolbox:exec`.
The wrapper only exposes configuration writes, but the issued token has
broader authority. Existing `prepare_git` stays Git-only. Scope defaults to
global; select local scope and provide a repository path to request a local
write. The SDK does not retry or verify the resulting configuration. An error
or cancellation can occur after the value has changed.
