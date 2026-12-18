# Cryptographic review dossier: index

This is preparation for a person's cryptographic review, not a review. Nothing here approves a design, and no person has reviewed this code. Each linked dossier is a map of facts with file:line, prepared to help a human reviewer; none of them claims the code is correct or secure. Synthetic data only. Open and provisional decisions stay in `docs/DECISIONS.md`; this index decides nothing.

Each dossier names the commit it was prepared against; the line numbers of every dossier in this set are those of origin/main at 9c57a4e. Check it against current main before relying on a line number.

## Cryptographic primitives and wrappers

- [internal/crypto](dossiers/crypto.md)
- [internal/crypto/mtls](dossiers/crypto-mtls.md)
- [internal/crypto/samples](dossiers/crypto-samples.md)

## Authorization, receipts, manifests, provenance, audit

- [internal/authorization](dossiers/authorization.md)
- [internal/authorization/qr](dossiers/authorization-qr.md)
- [internal/receipts (including receiptstest)](dossiers/receipts.md)
- [internal/manifest (manifest signing and verification)](dossiers/manifest.md)
- [internal/provenance](dossiers/provenance.md)
- [internal/audit](dossiers/audit.md)
- [internal/printer](dossiers/printer.md)

## Transfer pipeline

- [internal/queue (and internal/queue/pkgrecord)](dossiers/queue.md)
- [internal/retrieval](dossiers/retrieval.md)
- [internal/routing](dossiers/routing.md)
- [internal/policy](dossiers/policy.md)
- [internal/storage](dossiers/storage.md)
- [internal/api](dossiers/api.md)
- [internal/ingestion](dossiers/ingestion.md)

## Commands

- [cmd/control](dossiers/cmd-control.md)
- [cmd/gateway](dossiers/cmd-gateway.md)
- [cmd/promotion](dossiers/cmd-promotion.md)
- [cmd/receiver](dossiers/cmd-receiver.md)
- [cmd/source (with cmd/source/internal/journal)](dossiers/cmd-source.md)
- [cmd/opener](dossiers/cmd-opener.md)
- [cmd/transferctl](dossiers/cmd-transferctl.md)

## Integration and deployment

- [integration/cds](dossiers/integration-cds.md)
- [deploy/podman (appliance script and demotool)](dossiers/deploy-podman.md)
- [deploy/digitalocean/l4](dossiers/deploy-digitalocean-l4.md)

## Tools, vectors and tests

- [tools/refdecode.py and tools/test_refdecode.py, with the rule 7 import lint they are read against](dossiers/tools-refdecode.md)
- [tools/rulecheck](dossiers/tools-rulecheck.md)
- [tests/fixtures/vectors](dossiers/fixtures-vectors.md)
- [tests/acceptance (cryptographic surface)](dossiers/acceptance-crypto.md)
- [tests/soak/ledger](dossiers/soak-ledger.md)
- [.paseo/plugins/playbooks](dossiers/plugin-playbooks.md)

