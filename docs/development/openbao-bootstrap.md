---
title: "Development: OpenBao Bootstrap (Day-0)"
linkTitle: "OpenBao bootstrap"
weight: 10
---

Procedure companion for the day-0 bootstrap of the root OpenBao: initialise
**exactly once**, get U (the root unseal key) into its barrier, form the Raft
ring, turn on auditing and configuration, retire the root token. The design
lives in 4.2 (cluster), 4.3 (TPM seal policy) and 4.5 (the normative day-0
step list); the ceremony protocol is pinned to OpenBao 2.7.3 in design 12.7
and machine-proven by the `bao-init-pgp` check. The Tier 0 root itself is a
separate ceremony — [Tier 0 root CA ceremony](../root-ca-ceremony/).

## Options (deployer-selectable, defaults as designed)

| Choice | Options | Default |
| ------ | ------- | ------- |
| Seal/unseal model | **A**: U sealed in every node's TPM (design 11.2); **B**: shared network HSM (11.3); **C**: physical HSM per node (11.4); **D**: operator-driven manual unseal (11.5) | **A** — the only option keeping both unattended reboot and no runtime secrets (11.7). D is a recorded opt-in (design 10): a site sets `trust.tpmUnseal.enable = false` |
| Init share handling | Baseline: `-key-shares=1 -key-threshold=1`, U delivered EK-bound to the TPMs (4.5 step 4). Operator-held seal (model D, or an M-of-N migration): `init -key-shares=N -key-threshold=M -pgp-keys=…` with the artifacts wrapped to the roster (design 12.7) | Per the seal model |
| Escrow of U | Offline media, 3-of-5 (4.5 step 3, 4.1 escrow set) | Offline media |

The root CA's own shares are a different question (card-held, design 4.1
Option A′); U's escrow stays offline media per design 4.5.

## Before the ceremony

- [ ] Closures built from a reviewed revision; three nodes booted into their
      signed closure; the bootstrap node identified (`bootstrapNode`,
      [Consuming](../consuming/)).
- [ ] Hardware enrolled: each TPM's EK certificate chain verified against the
      receiving inventory and fingerprint-compared (design 4.5 step 1) — a
      rogue machine must never receive U.
- [ ] Operator-model roots only: the roster validated (design 12.5 — unique
      fingerprints per root, armored encryption-subkey keys) and a test-key
      rehearsal done (below).
- [ ] Ceremony workstation with the pinned `bao`/`gpg` toolchain; transcript
      and video recording per design 7.6.

## Procedure (baseline: model A, TPM path)

1. Start the bootstrap node's OpenBao (module-managed; boots sealed and
   uninitialised — `bao status` reports `initialized: false`).
2. **Initialise exactly once** on the bootstrap node (design 4.5 step 2).
   Baseline: the ceremony tool runs
   `bao operator init -key-shares=1 -key-threshold=1` — U and the initial
   root token exist only in the tool's memory. Operator-held seal instead:
   `bao operator init -key-shares=N -key-threshold=M
   -pgp-keys=<roster armored pubs, roster order> -root-token-pgp-key=<officer
   key>`; the response is ciphertext-only (design 12.7) — go to 2a.
   a. **Write out the encrypted artifacts**: one per-operator PKESK file plus
      a key-free sha256 manifest (design 12.3), handed to operators out of
      band — never committed, never placed on a node. Enrolment verification:
      each holder decrypts their own artifact with their card and confirms the
      share shape. That decryption **is** the binding proof — the init
      response carries no fingerprint echo (design 12.7), so artifact-to-
      operator binding is roster order plus this check.
3. Escrow U: Shamir 3-of-5 for the five custodians on offline media; verify
   by reconstructing from three shares before continuing (4.5 step 3).
4. Deliver U to each TPM (4.5 step 4): `tpm2_makecredential` against each
   node's verified EK and node-created attestation key; the node runs
   `tpm2_activatecredential`, recovers U in RAM and **immediately seals it
   locally** under the design 4.3 policy; only the sealed blob reaches disk.
   Pinned by `tpm-seal` and `bao-cluster`.
5. Unseal and join nodes 2 and 3 (4.5 step 5; `joinPeers` empty on the
   bootstrap node, pointing at it elsewhere).
6. Enable the two audit devices (4.5 step 6, design 7.7). Steps 1–5 happen
   before any audit device can exist; their audit record is the transcript
   and video, which must cover every command and output except secret values.
7. Bootstrap configuration (4.5 step 7): cert auth, the CI role, admin roles
   bound to admin certificates, mounts, `pki-*` intermediates (CSRs to Tier 0
   for signing), Transit keys and their policies, rate-limit quotas. CI
   applies further configuration from the repository afterwards.
8. Revoke the root token (4.5 step 8); the tool zeroizes memory and exits.

## What the node services need

The Tier 1 nodes (`trust.nodeCerts`, `trust.spire`) expect this configuration,
with the root token, before etcd, Patroni and SPIRE can start. `<host>` is each
node's host name. Run it between steps 6 and 8.

1. The two mounts and their intermediates. The keys stay in OpenBao; each
   request goes to Tier 0, which signs it with a
   [`bao-intermediate` ticket](../tier0-cli/#the-openbao-intermediates):

   ```sh
   for m in pki-infra pki-spire; do
     bao secrets enable -path=$m -max-lease-ttl=8760h pki
     bao write -field=csr $m/intermediate/generate/internal \
       common_name="<root_of_trust> <env>-$m CA" key_type=ec key_bits=384 > $m.csr
   done
   # carry the requests to Tier 0, bring back issued/<ticket id>/chain.pem
   bao write pki-infra/intermediate/set-signed certificate=@pki-infra.chain.pem
   bao write pki-spire/intermediate/set-signed certificate=@pki-spire.chain.pem
   ```

2. One signing role per certificate the nodes ask for: `node-<host>` for each
   node, and `spire-db-client` with `allowed_domains=spire-server`.

   ```sh
   bao write pki-infra/roles/node-<host> allowed_domains=<host> \
     allow_bare_domains=true allow_subdomains=false allow_localhost=false \
     allow_ip_sans=false key_type=ec key_bits=256 ttl=168h max_ttl=168h
   ```

3. Certificate logins, pinned to the transport CA:

   | Name           | Common names   | Policy: `update` on                                    |
   | -------------- | -------------- | ------------------------------------------------------ |
   | `node-<host>`  | `<host>`       | `pki-infra/sign/node-<host>`, `…/sign/spire-db-client` |
   | `spire-server` | all node names | `pki-spire/root/sign-intermediate`                     |

   ```sh
   bao auth enable cert
   bao policy write node-<host> node-<host>.hcl
   bao write auth/cert/certs/node-<host> certificate=@transport-ca.pem \
     allowed_common_names=<host> token_policies=node-<host> token_ttl=15m
   ```

4. The SPIRE database, once Patroni has a leader (on the leader):

   ```sh
   sudo runuser -u patroni -- psql -h /run/patroni-pg -U postgres \
     -c 'CREATE ROLE spire LOGIN' -c 'CREATE DATABASE spire OWNER spire'
   ```

`lab/trust-lab configure` does these steps in the [lab](../lab/).

## Operator-driven variant (model D)

- The site sets `trust.tpmUnseal.enable = false` (design 11.5); OpenBao boots
  **sealed** and stays sealed until operators unseal.
- Sealed window: operators decrypt their own artifact on-card and submit via
  the transports and rules of [Operator unseal](../operator-unseal/) — mlocked
  buffers, stdin only, never argv. Threshold M-of-N, server-side
  reconstruction; duplicate shares do not advance progress.
- Migrating an existing 1/1 seal to M-of-N: the `rotate-keys` nonce flow
  (design 8.3, 12.7) — the master distributes the nonce, every current holder
  submits their own share, optionally directly from their own machine; the
  completion response carries the new wrapped artifacts in the same format.
  (`pgp_fingerprints` echoes the rotation's wrapping keys and is null when
  none are supplied.)
- The rollout gate parks on `waiting for operator` while sealed (downstream
  self-update semantics, design 11 D).

## Verify and hand over

- `bao status`: initialized, and unsealed (model A) or parked-sealed (model
  D, as designed); the health endpoints answer.
- Cold-boot test: a full power cycle unseals unattended under model A; under
  model D it parks and waits for operators.
- Audit devices write (check both sinks, design 7.7); the revoked root token
  is denied; the unauthenticated generate-root recovery path behaves per
  design 8.
- Transcript plus manifest hashes go into the ceremony record (design 12.3).

## Rehearsal and tests

Every real ceremony rehearses against **test keys** first — the scripted form
of the rehearsal is the `bao-init-pgp` fast check (no VM, no KVM; CI builds
it), which pins design 12.7 end to end against OpenBao 2.7.3:

- test PGP public keys stand in for the roster operator keys, in the design
  12.5 inventory shape (encryption-subkey pubs, unique fingerprints);
- wrapped init returns shares and root token **only as PGP ciphertext** — no
  plaintext, no fingerprint echo, recovery fields empty;
- the ceremony **writes out the encrypted artifacts** with a key-free sha256
  manifest (design 12.3);
- a 3×3 binding matrix proves per-recipient encryption and roster order:
  artifact *j* opens with operator *j*'s key and no other;
- the root token decrypts with op1's key and authenticates as root;
- raw 66-hex-char shares unseal the node at threshold 2-of-3.

```
nix build -L .#checks.x86_64-linux.bao-init-pgp
```

VM-level coverage: `manual-unseal` (model D: sealed boot, threshold
behaviour, in-place re-unseal) and `bao-cluster` (model A: EK-bound delivery,
cold start, tamper-stays-sealed) — [Testing](../testing/).

## See also

- Design 4.2/4.3/4.5 (cluster, seal policy, day-0 steps), 7.7 (audit),
  8.x (recovery), 10 (model D opt-in), 11 (seal models), 12.2/12.3/12.5/12.7
  (tooling, records, roster, protocol).
- [Tier 0 root CA ceremony](../root-ca-ceremony/),
  [Operator unseal](../operator-unseal/), [TPM tools](../tpm-tools/),
  [Testing](../testing/).