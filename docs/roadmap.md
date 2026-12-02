# Remaining work

The async SDK already covers the basic create → upload → execute → delete workflow. This roadmap tracks known gaps against the [pinned Python v2 SDK](https://github.com/daytona/clients/tree/7559e8fccd41458acce94f3f6c04b318a8c12511/sdk-python). It is not an exhaustive count, a release promise, or a claim of live compatibility. The development checkout records source-backed comparisons in `docs/parity.md`; see the [SDK guide](sdk/README.md) for what you can use today.

## Next: sandbox events

- [ ] Compare event-ticket acquisition and the subscription protocol against the pinned Python implementation. Start with `docs/slices/290-sandbox-wait-event-audit.md` in the development checkout.
- [ ] Specify bounded subscription, reconnect, and fallback behavior before adding an event-driven waiter. Keep the existing [ordinary and server-held waits](sdk/sandboxes.md) usable without events.

## Confirmed implementation gaps

- [ ] **Richer lifecycle handles.** The [everyday sandbox handle](sdk/sandboxes.md#use-one-sandbox-handle) now supports bounded create-and-wait, state-aware start, and delete-and-confirm, verified offline. Mutable handles that adopt refreshed metadata or rebind a toolbox, and advanced create options on the convenience handle, are not implemented.
- [ ] **Credentials and errors.** Prepared toolbox credentials do not automatically renew. JWT support is available for selected project reads; other operations are not automatically JWT-backed. Track Python’s typed server errors and operation-specific retry semantics separately; do not introduce blanket retries for mutations.
- [ ] **Process conveniences.** Compare tag-based `kill_all` and the Python process-handle API. Existing request, wait, log, and session APIs cover related operations but are not a drop-in replacement for those interfaces.

## Verification and scope decisions

- [x] **Default Linux workflow smoke test.** Before the `0.1.0` release, an authorized run against `https://api.daytona.com` passed API-key authentication, creation and `Started` observation, exact-ID reopen, disk-to-sandbox binary upload and byte-exact download, handle text round trip, and a shell command with the expected output and exit code. Delete returned confirmation; a separate lookup reported `Destroyed`. This covers one sandbox, project and deployment, not the rest of the SDK, other platforms or billing.
- [ ] **Decide what full parity should mean.** A blocking facade, complete generated-model coverage, and Python-specific dynamic inputs are separate scope decisions. Deliberate Rust bounds and strict decoding are not automatically bugs to remove.

Update this checklist when a gap is independently verified, deliberately deferred, or re-scoped. Keep intentional differences and live verification status visible.
