# Somniel SUR Signer

Default-disabled, app-scoped content signing research and qualification. Pilot policy is MeTABolic v2 only, and no production key, credential or schedule is configured by this commit.

The signer workflow is a **manual-dispatch-only**, default-disabled activation candidate under `.github/workflows/sur-sign.yml`. It accepts no inputs and cannot run its jobs unless invoked from protected main in this exact repository and the repository variable `SUR_SIGNER_ENABLED` is the literal `true`. No schedule is installed. The separate fixture workflow runs local synthetic tests, with read-only repository permission, no environment secrets and no signing or release. The existing legacy feeds, native APK signing certificate and app deployments are unchanged.

See [CENTRAL-PROTOTYPE.md](CENTRAL-PROTOTYPE.md) for the design and security/provisioning gates. Review the template and actual GitHub API metadata, protect trusted branches and signer environments, establish independent durable key custody, initialize and protect the result ledger, and verify an exact permitted pilot before enabling anything. Keep the legacy channel read-only.

Local fixture: Node 24 and Git, then `node --test central.test.mjs`. Source checksums are in `CENTRAL-SHA256SUMS.txt`; production and fixture evidence are distinct.
