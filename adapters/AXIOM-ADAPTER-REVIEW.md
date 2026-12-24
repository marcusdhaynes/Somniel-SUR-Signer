# Axiom adapter review branch (fixture-only)
No central production entry point uses these modules. Existing production signer
policy, workflows, discovery, ledger and MeTABolic key remain unchanged.

## Actual source workflow audit
Axiom main .github/workflows/pages.yml currently has jobs build and deploy only.
It creates normal public/ assets, copies seven eligible files plus sw.js and
.nojekyll, rewrites SW build hash, uploads github-pages artifact and deploys.
It does **not** yet produce axiom-qualified-web (single axiom-web.tar member
with exact seven files and source-commit.txt), a separate immutable request,
or Public delivery / exact Axiom bytes job with byte-for-byte delivery proof.
Do not use normal Pages archive as a qualified descriptor. Current central safe
TAR reader intentionally rejects hidden entries, so don't weaken it just to
accept .nojekyll in the ordinary Pages archive. The separately qualified archive
and independent live bytes verification are the proposed path.

Fixture checks actual pinned Axiom draft publisher output with separately
reconstructed central descriptor from ZIP/TAR, exact app/source/attempt/artifact,
protected main/workflow digest, required gates, live bytes, legacy and v2
history evidence. All GitHub API/live inputs are in-memory fixture evidence;
this is not independent network evidence, and cannot be called by central-cli.

Registry uses public pinned legacy shared and MeTABolic SPKI identities,
canonical P-256 SPKI fingerprints, and independently reviewed other-app
records. It rejects any reuse, ID collision, app duplication, and input
representing an already registered Axiom app (rotation needs separate review).
Tests use fixed standard curve public points; no signing or new private key.

Outstanding policy/implementation gates:
- Axiom PR #1 is disabled and no reviewed qualified workflow digest exists.
- Axiom-specific public pin and independent key custody/rotation/recovery,
  app-scoped GitHub reader authority, protected signer environment and durable
  Axiom ledger namespace are not provisioned. No extension of active
  MeTABolic-only policy or credentials has been authorized or attempted.
- Extend central discovery/evidence reader in separate review to obtain
  immutable request, exact attempt, qualified archive, authenticated
  deployment/live bytes, protected legacy and v2 history, and final
  revalidation; no app-controlled claims or fixture evidence may become
  signing authority. Keep separate Axiom state/results namespace, reject
  stale/duplicate build and ensure exact durable replay.
- Unchanged interface retains previous signed manifest without new signature;
  staging history/atomic publication must preserve existing web and legacy
  releases. Activate no signing or delivery until independently approved
  production key/pin and exact same-permanent-cert Android, actual HTTPS,
  silent content activation and rollback end-to-end gates.
