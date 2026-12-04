# Netlify bounded-serverless deployment policy

Netlify is a permanent **bounded-serverless-only** execution boundary for this repository. The
four Netlify sites may contain the member UI, bounded HTTP gateways, bounded Identity event
handlers, and bounded scheduled functions. They must never contain or supervise a persistent
workload.

Persistent BullMQ workers, queue consumers, blockchain nodes, blockchain indexers, blockchain
relayers, cloud-bridge supervisors, daemons, and any component that requires a long-lived process
or connection belong on a persistent Node host. A Netlify Function, Background Function,
Scheduled Function, build plugin, or deploy hook is not an acceptable substitute for that host.

## Checked contract

`deploy-units.json` schema `agng-netlify-deploy-units-v2` records the policy explicitly:

- `runtimePolicy` fixes the policy version, the bounded execution model, the allowed unit and
  entrypoint classes, and the forbidden persistent classes, package names, and workspace roots.
- Every deploy unit has one `runtimeClass`.
- `entrypointClasses` has exactly one allowed bounded class for every declared `entrypoints` item.
- The four deploy units, their entrypoints, functions directories, configs, and site package roots
  form a closed allowlist.

`deploy-policy.ts` independently fixes the same permanent values. Validation fails closed if the
manifest tries to widen its own policy. It also verifies that:

- each root config selects only its declared functions directory and approved build/publish
  command;
- the copied site config is byte-for-byte identical to its root config;
- each minimal site `package.json` has no scripts or dependencies;
- `@agng/cloud-web` has no direct persistent-workload dependency or script;
- each deploy directory contains exactly its manifest entrypoints and no path escapes through a
  symlink; and
- the real Netlify bundler input list contains no forbidden workspace or dependency path, cannot
  escape the repository lexically or through a symlink, and includes the declared user entrypoint;
  the raw list is removed atomically after validation and only its canonical SHA-256 attestation is
  retained and evidence-bound.

Keyword screening is only secondary defense. The primary authority is the explicit, exact class,
unit, entrypoint, root, and package contract.

## Change procedure

A new bounded gateway, Identity event, or scheduled task requires an intentional manifest update,
its matching deploy-directory wrapper, focused metadata and bundle-input tests, and corresponding
runner/artifact-manifest schema updates. Do not weaken or extend an allowed class to accommodate a
persistent process. Add or modify a persistent workload only under its persistent-host topology,
outside every Netlify deploy package, config, entrypoint, and bundle.
