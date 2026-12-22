# OpenBao release and recovery readiness

The original installation remains blocked on recovery evidence and the missing operations AppRole. Preserve [hardening and key custody](OPENBAO_HARDENING.md). Do not rerun bootstrap, initialize over an existing mount, regenerate keys or provision credentials on that installation.

## Operator checklist

1. Record approval, cluster identity, image digest, Raft peer state, volume identity, mount paths, certificate chain, backup date and matching database recovery point. Keep tokens, shares, secret IDs and private keys out of reports.
2. Verify an original Raft backup exists with a protected hash manifest. Confirm encryption, access logging, retention, protected off-host storage, separate unseal custody and independent decryption access. The snapshot alone cannot establish recoverability.
3. Obtain explicit authorization for a new isolated restoration environment and the selected snapshot. Block production routing, discovery and queue access. Verify the destination volume, isolated network and matching key custody independently. Follow the [OpenBao snapshot procedure](https://openbao.org/docs/commands/operator/raft/) for the pinned version. Stop on a seal or identity mismatch.
4. Validate TLS chain, hostnames, expiry and trust, controlled unseal, Raft leadership, an authorized canary and persistence across restart. Record timings and integrity results. Avoid reading unrelated secrets.
5. Confirm API, inventory and operations policies separately, including denied cross-role operations, root rejection and purge. Keep operations disabled on the original installation until its missing role is independently approved and verified. The security worker gets no vault role.
6. Reconcile restored references and credential revisions with the database. Identify credentials that a restore could reintroduce. Plan approved replacement, staged validation, rotation and revocation by the credential owners. Preserve an approved fallback until reconciliation is complete.
7. Record operator sign-off, evidence locations, recovery time, recovery point, remaining gaps and cleanup authorization. Require separate approval for any change to original infrastructure.

## Disposable rehearsal

A new isolated TLS instance was initialized with synthetic roles. Runtime role checks, write denial, management purge, restart, unseal and persistence passed. A synthetic marker was written before a Raft snapshot. A second isolated instance used an offline copy of this disposable store and its matching test keys. The marker was changed there, the matching snapshot was restored and the original marker was verified through TLS. The original installation was outside the rehearsal.
