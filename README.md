# agng2-cloud-web

Cloud web app and Netlify deployment tooling for AGNG2.

## What it is

A Next.js app with public pages (about, method, privacy, terms, sign-in/sign-up, pair-station, device-key ceremony, recovery, status) and a signed-in workspace (dashboard, library, archive, chat, generate, memory, runs, settings). It also has product API routes under `app/api`, Netlify functions (`netlify/functions`: member and device gateways, identity, owner export, deletion and retention maintenance), and a guarded Netlify release toolchain (`netlify/release-governor`, `artifact-guard`, `live-proxy`, `safe-baseline`, and `scripts/`) that checks deploy artifacts for secret-shaped content and local paths. Tests are in `tests/`.

## Source and scope

This repository is a sanitized, single-folder extract of the `apps/cloud-web` sub-app from the private AGNG2 monorepo, published for peer review.

- It starts from a fresh git history; no history from the private repo is included.
- Workspace packages it depends on (`@agng/*`, declared as `workspace:*` in `package.json`) are **not** included, so it will not install or build on its own.
- Excluded on purpose: environment files, keys and credentials, build output, logs, local runner scripts and execution logs, ledger contents, and anything tied to a specific machine.
- Absolute host paths in the original were replaced with placeholders (`/Users/example-operator`). Paths under `/private/tmp` are the original app's fixed macOS runtime locations, kept as written.

## Status

Not green and not live. See [`STATUS.json`](./STATUS.json). Nothing here claims a green or live state.
