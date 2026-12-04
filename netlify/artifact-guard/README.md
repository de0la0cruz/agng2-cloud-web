# AG:NG Netlify artifact guard

This checked local Build plugin exposes exactly two lifecycle hooks. Its member-only `onBuild`
sanitizer rebases the verified Next standalone handler after the Next build and before ZISI
packaging. Its `onPostBuild` guard then runs after Function/Edge bundling and before deployment. It
validates the selected entrypoints against `deploy-units.json`, rejects unexpected post-build
authorities, scans the final publish and Function archives, refreshes the validated Netlify
Function manifest cache, and writes mode-0600 hash evidence.

The pinned `@netlify/zip-it-and-ship-it` patch adds its complete authoritative source set to the
staging-only Function manifest as `agngBundleInputs`: esbuild's metafile inputs plus the actual
supporting, explicitly included, externally resolved, native-dependency, and entrypoint files copied
into the archive. `onPostBuild` requires that evidence for every user and generated Function,
confines every lexical and real path to the repository, rejects symlink escapes and every
persistent-workload workspace/package (`apps/worker`, cloud bridge, blockchain services, BullMQ,
and ioredis), requires each user entrypoint to be present, and rejects those persistent-workload
paths directly from the final archive inventory as a second boundary. It then canonicalizes
repository-relative real paths, records only an `agngBundleInputsSha256` per Function, atomically
removes the raw arrays, and binds their aggregate `functionBundleInputsSha256` into the v4 readiness
evidence and v4 pre-upload evidence. The runner independently requires the sanitized manifest and
both digest bindings; no raw bundler-input paths survive a successful checked build.

The site configuration must declare this plugin as its last `[[plugins]]` block with an exact
`unit` input. The build environment must supply:

- `AGNG_ARTIFACT_GUARD_EVIDENCE_BASE_PATH`: the exact literal
  `apps/cloud-web/netlify/artifacts.local`, which must be Git-ignored;
- `AGNG_ARTIFACT_GUARD_INVOCATION_ID`: non-secret invocation identity for local checked builds;
- `AGNG_ARTIFACT_GUARD_COMMIT`: exact 40-character Git commit.

The `agng-netlify-artifact-guard-evidence-v4` `onPostBuild` record proves the staged files observed
by the last user Build plugin. It is a readiness guard, not upload authority. The member Edge root
may contain only `manifest.json` with exactly `{"functions":[],"version":1}`; no executable Edge
Function is allowed. Every nonmember Edge root must be empty.

Every explicit checked build is provider-write-free and must have no `deploy-config` filesystem
node. Its v4 evidence therefore records a null provider deploy ID and, for the member, omits the
`deployConfig` root entirely. During the later `--no-build` member deploy, the patched CLI captures
the just-created provider deploy ID and skew-protection token in one frozen, per-invocation memory
object without mutating `process.env`. It passes that object directly to the guard, which requires
the token to equal `NEXT_DEPLOYMENT_ID`, materializes exactly
`.netlify/deploy-config/deploy-config.json`, and admits only the pinned 158-byte Next
skew-protection JSON with SHA-256
`9ff4a08752f58bba3b829a41fcbed066fc67412971b9504d878051267ed87c9d`. The pre-upload evidence
synthesizes the repository-relative path, byte count, digest, provider deploy ID, and only a
SHA-256 of the token. The token is never logged or persisted. Nonmember and safe-baseline deploys
must not contain this file or provider authority. Both token aliases are exact-sensitive scan inputs:
the raw value is rejected from every serialized configuration, static file, Function archive entry,
and raw or decoded regional Blob byte even though only its digest is retained as evidence.

The member unit may contain exactly 15 official Next regional deploy-cache seeds beneath
`.netlify/deploy/v1/blobs/deploy`, with semantic keys `/_global-error`, `/_not-found`, `/about`,
`/auth/callback`, `/confirmation`, `/index`, `/method`, `/privacy`, `/recovery`, `/sign-in`,
`/sign-up`, `/status`, `/terms`, `404.html`, and `500.html`. The filenames are the canonical
unpadded base64url encodings of those exact keys. The guard enforces the closed APP_PAGE and
static-error JSON schemas, exact segment paths, canonical base64, fatal UTF-8, decoded secret and
local-path scans, matching route/static 404 and 500 HTML, empty metadata, no duplicates, at most
128 KiB per file, at most 2 MiB total, and an exact SHA-256 per file. The legacy
`.netlify/blobs/deploy` and v1 `.netlify/v1/blobs/deploy` roots must be empty. All three Blob roots
must be empty for every nonmember unit.

The pinned deploy patch imports `sanitizeNetlifyDeployConfig`,
`freezeNetlifyRegionalBlobPayload`, and `guardNetlifyPreUpload`. After the v4 post-build record is
written, the freeze helper reads each permitted regional file once into a captured `Buffer` held by
a frozen entry, verifies the recorded file identity, and derives both the direct-upload entry and
Blob attestation from those same bytes. The narrow patched `@netlify/build` uploader accepts only
those closed-shape frozen entries and rechecks SHA-256 immediately before copying each captured
Buffer into a provider Blob; it never rereads a source path. The pre-upload guard accepts captured
static/Function byte maps plus their checked SHA-256 maps and requires exact path, count, byte, and
SHA-256 equality with the complete post-build publish and Function inventories. It rereads the
literal Function manifest, root and canonical site-copy `netlify.toml`, and raw `_headers` and
`_redirects` control files through stable no-follow descriptors, binds the final sanitized upload
configuration, binds the same regional attestation, and for the member requires the same
deploy-config bytes at the sole canonical upload path and the sole corresponding
provider-authority entry. It writes
`apps/cloud-web/netlify/artifacts.local/<unit>/<site>/<provider-deploy>/<commit>.preupload.json`. It
uses `agng-netlify-preupload-evidence-v4` and stores only a SHA-256 of the guard nonce, never the
nonce itself.
`AGNG_GUARDED_DEPLOY_PATCH_V1` is the checked patch sentinel.

Before Netlify parses `_headers` or `_redirects`, the patch copies each present file into a private
mode-0700 temporary directory as a mode-0600 snapshot, keeps no-follow descriptors open, and parses
only those snapshot paths. It rejects every parser error. Finalization compares the descriptor and
path device/inode/mode/link/size and nanosecond modification/change times, exact directory
inventory, and captured bytes before returning the raw buffers; cleanup closes descriptors and
removes the directory. The guard loader similarly captures the hash-bound guard and core module
through stable descriptors, permits the one exact relative core import and no other local import,
rewrites that edge to a data URL, and imports only the captured in-memory graph. Post-build and
pre-upload artifact roots are exact repository-relative paths; nested control-file exposure,
relocation, aliasing, and suffix-only matches are rejected.

Provider-bearing deploys may be entered only through the tracked guarded launcher with
the fixed, externally observed target-inventory SHA-256 required by every runner action. After its
source, dependency, toolchain, evidence, provider-identity, and target-digest gates pass, the
launcher invokes the patched local `netlify-cli@26.2.0` by running the hash-bound Node executable
against `node_modules/netlify-cli/bin/run.js`. Direct runner invocation, `pnpm exec netlify`, global
or package-on-demand CLIs, and ambient site selection are forbidden. The launcher first executes a
guarded provider-write-free build, revalidates the sealed unit and active remote containment, and
then invokes `netlify deploy --prod --no-build` for those exact outputs. The CLI creates only the
metadata production deploy record needed to obtain its 24-hex ID and skew token, but only after a
provider-independent phase-one guard has revalidated every current post-build artifact, exact
configuration, zero-error frozen control parse, and regional-Blob attestation. Guarded `--build`,
preallocated deploy IDs, and source-ZIP upload are rejected, so a phase-one failure leaves no atomic
deploy record. No artifact bytes move during allocation. The patch then rescans the frozen Blob
bytes against the in-memory token, sanitizes the virtual Netlify configuration, rejects
database-migration and executable Edge-Function authority, materializes
the member-only provider-bound config, freezes and guards the member regional seeds plus
source-backed static and Function objects, verifies their CLI hash keys, and scans those exact
bytes plus canonical non-byte metadata. Only after the complete pre-upload guard succeeds does the
narrow uploader write the frozen regional entries, register the guarded static/Function inventory,
and transfer the requested static/Function bytes, in that order. The ordinary Netlify build-core
Blob uploader is disabled. Live site metadata must report
`functions_region=us-east-2`, and per-Function region overrides are forbidden.

Directories beneath `apps/cloud-web/netlify/artifacts.local` are mode `0700`; evidence files are
mode `0600`. The fixed path is Git-ignored and cannot be replaced by an arbitrary ignored path.
The application imports no general AG:NG Blob client and intentionally places no corpus body,
member record, or provider credential in the cache seeds. This does not eliminate Blob authority:
the pinned official Next adapter can get and set its current-deploy cache through Netlify Blobs at
runtime. The precise breadth of the provider token and Netlify's remote storage behavior are
opaque. Regional entries are written sequentially, so failure can leave a partial provider-side
set. A direct cancellation is deduplicated only after provider acknowledgement; a rejected inner
cancellation is preserved with the original failure and retried once by the outer build boundary.
Neither an attempted nor an acknowledged cancellation locally proves immediate Blob cleanup,
record removal, or absence of provider billing. Pre-upload evidence therefore proves only the
captured, hash-bound local payload observed by the guard. Provider API
identity/state reconciliation and live route/header/auth checks are still required; this ledger
alone does not prove byte-for-byte remote persistence, atomicity, or cleanup.

The local trust boundary assumes the owner-controlled workstation, operating system, repository,
and checked toolchain are trusted while a release runs. A malicious concurrent process already
executing as the same macOS user could race broader workspace state outside these narrow stable-read
seams and is out of scope; do not run guarded releases beside untrusted same-UID software.
