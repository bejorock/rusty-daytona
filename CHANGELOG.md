# Changelog

## 0.1.0 — Initial preview

- Unofficial async Rust SDK for Daytona v2, based on the pinned Python v2 SDK.
- Create or reopen a sandbox and use its handle for state-aware start, text files, command execution, and confirmed deletion. Lower-level APIs remain available for explicit control.
- Includes bounded file transfers, process and interpreter operations, logs, Git, image builds, snapshots, volumes, previews, and desktop operations. Supports API keys and JWT-backed reads for selected routes.

**Verification:** The live smoke test used one default Linux sandbox on `https://api.daytona.com`. Authentication, create and start, exact-ID reopen, binary and text round trips, shell execution, and confirmed deletion passed. This preview is not full Python SDK parity; other workflows were not live-verified by that test. See the [roadmap](docs/roadmap.md) for known gaps.
