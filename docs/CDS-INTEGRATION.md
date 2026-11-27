# Cross-domain integration

The authoritative contract is `clapet/docs/CDS-INTEGRATION.md`, the clapet
contract, version 1. This file says how the platform uses it. If the two
ever disagree, clapet's file wins and this one is fixed.

## Mapping

| Platform concept | clapet |
| --- | --- |
| Route HIGH | flow `route-high`, egress interface `high` |
| Route LOW | flow `route-low`, egress interface `low` |
| Transfer id (UUIDv7, lowercase) | file name `<transfer-id>.pkg` |
| Encrypted package | the file; opaque to clapet |
| SOURCE's CDS interface | `<source-spool>/route-high/` and `<source-spool>/route-low/` |
| Gateway's CDS interface | `<high-spool>/` or `<low-spool>/` |

## Rules the platform adds

1. **SOURCE writes to exactly one flow directory per transfer**, chosen from
   the validated authorization and SOURCE's own policy. If the HIGH flow
   directory is unavailable, the transfer fails. It is never written to
   `route-low`.
2. **`sent/` means CDS_SUBMITTED.** SOURCE records that event and nothing
   stronger. No SOURCE state may be named or displayed as delivered.
3. **`rejected/` means TRANSFER_FAILED at the CDS**, with the reason taken
   from the audit log if SOURCE is permitted to read it, otherwise unknown.
4. **A gateway accepts a file only if** the package's signed route matches
   the gateway's configured route and the inner transfer id equals the file
   name. Anything else is quarantined locally and reported as WRONG_ROUTE or
   QUARANTINED.
5. **A gateway moves each accepted file out of the spool into its own
   queue**, then treats the transfer id as the idempotency key for upload.
6. **The package size limit is the flow's `max_size`** (64 MiB by default).
   SOURCE rejects larger inputs before encryption.
7. **clapet's audit log is egress-side information.** It is collected on the
   gateway side. It is not shown on SOURCE.

## Development and test

- Local and CI runs start the real `clapet-sim` binary on temporary
  directories. Adapter tests that do not run against it do not count.
- `integration/cds/mock` copies files between two directories for unit tests
  of other packages. It is compiled only under the `cdsmock` build tag and
  exits at start-up if the configuration's environment is `production`.
- clapet is built from `clapet/` in this repository.
