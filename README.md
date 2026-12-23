# Somniel SUR Signer

Default-disabled, app-scoped content signing research and qualification. Pilot policy is MeTABolic v2 only, and no production key, signer state, credential or schedule is configured by this commit.

The signer workflow is an inert template under `templates/sur-sign.yml`; GitHub Actions only recognizes workflow files under `.github/workflows/`. The only installed workflow runs local synthetic tests, with read-only repository permission, no environment secrets and no signing or release. The existing legacy feeds, native APK signing certificate and app deployments are unchanged.

See [CENTRAL-PROTOTYPE.md](CENTRAL-PROTOTYPE.md) for the design and security/provisioning gates. Review the template and actual GitHub API metadata, protect trusted branches and signer environments, establish independent durable key custody, initialize and protect the result ledger, and verify an exact permitted pilot before enabling anything. Keep the legacy channel read-only.

Local fixture: Node 24 and Git, then `node --test central.test.mjs`. Source checksums are in `CENTRAL-SHA256SUMS.txt`; production and fixture evidence are distinct.
