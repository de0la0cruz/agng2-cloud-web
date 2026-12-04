# Safe-baseline release checkpoints

The `safe-baseline-v1` production sequence uses a durable local checkpoint below the separate,
ignored, mode-`0700` `apps/cloud-web/netlify/safe-release.local/safe-baseline-v1/` evidence tree. A release identity binds
the source commit, target inventory, four site identities, safe-baseline artifact evidence, and
provider-projection evidence.

Each `baseline`, `successor`, and `restore` checkpoint records the exact ordered unit, release role,
deterministic attempt key, bound deploy IDs, state, and a minimal projected provider readback. The
mode-`0600` genesis is immutable. Every later revision is a separately named, immutable,
hash-linked record. A contender writes and fsyncs a non-authoritative candidate, hard-links it to
the deterministic next-revision name, and fsyncs the release directory before it may authorize a
provider mutation. Only one process can claim that revision; losers replay the winning chain and
reconcile without deploying. A crash before the hard link leaves an ignored candidate, while a
crash after it leaves a complete authoritative revision whose candidate alias is securely reaped.
Malformed, non-contiguous, or ambiguous state stops the release.

Before a deploy is created, its unit becomes `attempting` and its deterministic attempt title is
passed to Netlify as the deploy title. On resume, an `attempting` deploy is never blindly recreated:
exactly one projected deploy with that title may be adopted. Zero or multiple matches fail closed.
An `identified` deploy resumes local/provider evidence verification, while a `completed` deploy is
re-read and skipped. Restore uses reverse deploy order and resumes only against the exact bound
baseline/successor identities.

Completed provider evidence also binds the closed, digest-only
`agng-netlify-safe-baseline-containment-v1` record. The record's own hash covers its six projected
containment digests, and the checkpoint provider-evidence hash covers that entire record.
Checkpoint files contain no authorization token, provider response body, environment value, source
body, or secret. They are local operational evidence and must remain ignored by Git.

After all baseline, successor, and reverse-order restore steps complete, the runner writes and
fsyncs one aggregate mode-`0600` seal beneath `safe-release.local/sealed-releases-v1/`. The seal
binds the same commit and targets, all three checkpoint hashes, the exact baseline and successor
deploy IDs, every per-unit containment hash, and the redacted operator-reviewed member Identity
site-URL/`/auth/callback` dashboard fact. A valid fsynced pending seal is recovered atomically after
interruption; a conflicting or malformed pending seal fails closed. Normal `build-scan` and
`deploy` both require this same-commit seal even though their transient artifact evidence remains
under—and may replace—the independent `artifacts.local` tree. `build-scan` is deliberately
provider-free. Before the first corrected deploy mutation, `deploy` freshly re-reads all four exact
sealed baseline IDs, requires each to remain the current publish, repeats every closed containment
readback, and compares the resulting full record and digest with the baseline checkpoint and seal.
Any deleted, superseded, or changed rollback base stops the complete rollout before mutation. The
same proof repeats immediately before each unit mutates. Afterward, a noncurrent rollback check
requires that sealed deploy to remain available with explicitly empty Function/schedule inventories
and the same atomic 404 digest before the runner advances or emits rollback guidance. Loss raises
`AGNG_NETLIFY_CONTAINMENT_REQUIRED`; an exclusive release window remains operationally mandatory.
