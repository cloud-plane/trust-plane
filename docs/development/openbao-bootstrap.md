---
title: "Development: OpenBao Bootstrap (Day-0)"
linkTitle: "OpenBao bootstrap"
weight: 10
---

Procedure companion for the day-0 bootstrap of the root OpenBao: initialise
**exactly once**, get U (the root unseal key) into its barrier, form the Raft
ring, turn on auditing and configuration, retire the root token. The design
lives in 4.2 (cluster), 4.3 (TPM seal policy) and 4.5 (the normative day-0 step
list); the ceremony protocol is pinned to OpenBao 2.7.3 in design 12.7 and
machine-proven by the `bao-init-pgp` check. The Tier 0 root itself is a separate
ceremony — [Tier 0 root CA ceremony](../design/tier0/runbook.md).

## Options (deployer-selectable, defaults as designed)

| Choice              | Options                                                                                                                                                                                                                                                   | Default                                                                                                                                                                |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Seal/unseal model   | **A**: U sealed in every node's TPM (design 11.2); **B**: shared network HSM (11.3); **C**: physical HSM per node (11.4); **D**: operator-driven manual unseal (11.5)                                                                                     | **A** — the only option keeping both unattended reboot and no runtime secrets (11.7). D is a recorded opt-in (design 10): a site sets `trust.tpmUnseal.enable = false` |
| Init share handling | Baseline: `-key-shares=1 -key-threshold=1`, U delivered EK-bound to the TPMs (4.5 step 4). Operator-held seal (model D, or an M-of-N migration): `init -key-shares=N -key-threshold=M -pgp-keys=…` with the artifacts wrapped to the roster (design 12.7) | Per the seal model                                                                                                                                                     |
| Escrow of U         | Offline media, 3-of-5 (4.5 step 3, 4.1 escrow set)                                                                                                                                                                                                        | Offline media                                                                                                                                                          |

The root CA's own shares are a different question (card-held, design 4.1 Option
A′); U's escrow stays offline media per design 4.5.

## Before the ceremony

- [ ] Closures built from a reviewed revision; three nodes booted into their
      signed closure; the bootstrap node identified (`bootstrapNode`,
      [Consuming](consuming.md)).
- [ ] Hardware enrolled: each TPM's EK certificate chain verified against the
      receiving inventory and fingerprint-compared (design 4.5 step 1) — a rogue
      machine must never receive U.
- [ ] Operator-model roots only: the roster validated (design 4.1.3 — unique
      fingerprints per root, armored encryption-subkey keys) and a test-key
      rehearsal done (below).
- [ ] Ceremony workstation with the pinned `bao`/`gpg` toolchain; transcript and
      video recording per design 4.1.4.

## Procedure (baseline: model A, TPM path)

1. Start the bootstrap node's OpenBao (module-managed; boots sealed and
   uninitialised — `bao status` reports `initialized: false`).
2. **Initialise exactly once** on the bootstrap node (design 4.5 step 2).
   Baseline: the ceremony tool runs
   `bao operator init -key-shares=1 -key-threshold=1` — U and the initial root
   token exist only in the tool's memory. Operator-held seal instead:
   `bao operator init -key-shares=N -key-threshold=M -pgp-keys=<roster armored pubs, roster order> -root-token-pgp-key=<officer key>`;
   the response is ciphertext-only (design 12.7) — go to 2a. a. **Write out the
   encrypted artifacts**: one per-operator PKESK file plus a key-free sha256
   manifest (design 12.3), handed to operators out of band — never committed,
   never placed on a node. Enrolment verification: each holder decrypts their
   own artifact with their card and confirms the share shape. That decryption
   **is** the binding proof — the init response carries no fingerprint echo
   (design 12.7), so artifact-to- operator binding is roster order plus this
   check.
3. Escrow U: Shamir 3-of-5 for the five custodians on offline media; verify by
   reconstructing from three shares before continuing (4.5 step 3).
4. Deliver U to each TPM (4.5 step 4): `tpm2_makecredential` against each node's
   verified EK and node-created attestation key; the node runs
   `tpm2_activatecredential`, recovers U in RAM and **immediately seals it
   locally** under the design 4.3 policy; only the sealed blob reaches disk.
   Pinned by `tpm-seal` and `bao-cluster`.
5. Unseal and join nodes 2 and 3 (4.5 step 5; `joinPeers` empty on the bootstrap
   node, pointing at it elsewhere).
6. Enable the two audit devices (4.5 step 6, design 7.7). Steps 1–5 happen
   before any audit device can exist; their audit record is the transcript and
   video, which must cover every command and output except secret values.
7. Bootstrap configuration (4.5 step 7): cert auth, the CI role, admin roles
   bound to admin certificates, mounts, `pki-*` intermediates (CSRs to Tier 0
   for signing), Transit keys and their policies, rate-limit quotas. Further
   changes are [committed and applied by an operator](#changing-it).
8. Revoke the root token (4.5 step 8); the tool zeroizes memory and exits.

## What the node services need

The Tier 1 nodes (`trust.nodeCerts`, `trust.spire`) expect this configuration
before etcd, Patroni and SPIRE can start. Do it between steps 6 and 8. What
OpenBao must hold is
[declared in the site repository](#the-declared-configuration); every command
takes the token on stdin, and the site options of
[Operator unseal](operator-unseal.md) (`--site-dir`, `--node`):

```sh
alias token='gpg --decrypt root-token.pgp'
```

1. Look at what is missing. `verify` changes nothing; for each object it says
   why the nodes need it and which `bao` command makes it by hand:

   ```sh
   token | trust-ops bao verify
   ```

2. Make it. `apply` writes only what differs, then verifies again:

   ```sh
   token | trust-ops bao apply --actor <you>
   ```

   | Object                          | What it is                                                                     |
   | ------------------------------- | ------------------------------------------------------------------------------ |
   | mounts `pki-etcd`, `pki-db`, `pki-spire` | PKI engines: etcd's CA, PostgreSQL's CA, SPIRE's CA |
   | auth `cert`                     | A node logs in with its transport certificate                                  |
   | role `node-<host>`              | In `pki-etcd` and `pki-db`: that host name only, for seven days                |
   | role `spire-db-client`          | In `pki-db`: a certificate for `spire-server` only                             |
   | login `node-<host>`             | Common name `<host>`: may use its own roles and `spire-db-client`              |
   | login `spire-server`            | Any node: may use `pki-spire/root/sign-intermediate`                           |
   | policy `bao-verify`             | Read access to everything `verify` compares, for the identity that runs it     |

3. The CA keys. Each is generated inside OpenBao and stays there.

   etcd and PostgreSQL each trust a self-signed CA of their own
   ([design 13.5](../design/tier1/federation.md#135-which-ca-each-verifier-trusts)).
   `generate-ca` prints the public certificate:

   ```sh
   token | trust-ops bao generate-ca --mount pki-etcd --actor <you> > pki/pki-etcd.pem
   token | trust-ops bao generate-ca --mount pki-db --actor <you> > pki/pki-db.pem
   ```

   SPIRE's CA is an intermediate. Its request goes to Tier 0, which signs it
   with a
   [`bao-intermediate` ticket](../design/tier0/cli.md#the-openbao-intermediates).
   The ticket's `subject_cn` is the one `csr` prints. If the root ceremony set
   `ca_names`, repeat them with `--organization`, `--unit` and `--country`:

   ```sh
   token | trust-ops bao csr --mount pki-spire --actor <you> > pki-spire.csr
   # Tier 0: trust-ops-tier0 ca sign; bring back issued/<ticket id>/cert.crt.pem
   token | trust-ops bao import-signed --mount pki-spire --actor <you> cert.crt.pem
   ```

   Commit the three files and name them in `issuers`: until then `verify`
   reports the CAs as unknown.

   Then pin the datastore CAs on the nodes and deploy. etcd, Patroni and SPIRE
   do not start without them:

   ```nix
   trust.spireDb.tls.caFile = ./pki/pki-db.pem;
   trust.spireDb.etcdTls.caFile = ./pki/pki-etcd.pem;
   ```

   The two CAs last one year:
   [replace them](#replacing-a-datastore-ca) before that.

4. The SPIRE database, once Patroni has a leader (on the leader):

   ```sh
   sudo runuser -u patroni -- psql -h /run/patroni-pg -U postgres \
     -c 'CREATE ROLE spire LOGIN' -c 'CREATE DATABASE spire OWNER spire'
   ```

`lab/trust-lab configure` runs these steps in the [lab](lab/index.md).

## Replacing a datastore CA

A node's `trust-ca-expiry` unit fails 60 days before the CA that signs ends.
The pinned file then holds, for a while, the old and the new certificate; the
first one signs
([design 13.5](../design/tier1/federation.md#135-which-ca-each-verifier-trusts)).
Do the steps for `pki-etcd` and `pki-db` alike or one after the other. Each
step is a commit; deploy one node at a time and check the cluster in between.

1. Make the new CA and append it to the file, after the old one. Commit, render
   `bao.json`, deploy.

   ```sh
   token | trust-ops bao generate-ca --mount pki-db --next --actor <you> >> pki/pki-db.pem
   token | trust-ops bao verify     # exit 0
   ```

2. Move the new certificate to the top of the file. Commit, render, deploy,
   then switch the signer and renew on every node:

   ```sh
   token | trust-ops bao apply --actor <you>
   sudo env TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew   # each node
   sudo trust-node-certs check                                    # each node
   ```

   Go on only when `check` succeeds on every node.

3. Delete the old certificate from the file. Commit, render, deploy. `verify`
   now reports the old issuer and its key as `unknown`; name both:

   ```sh
   token | trust-ops bao verify
   token | trust-ops bao apply --actor <you> \
     --prune pki-db/issuer/<id> --prune pki-db/key/<id>
   ```

   The old key is gone after this.

## Retiring the root token

Declare who logs in, so that there is a way in without the root token:

```nix
identities = {
  admins.alice = { certificate = ./pki/identities/alice.pem; operator = true; };
  ci = ./pki/identities/ci.pem;
  emergency = ./pki/identities/emergency.pem;
};
```

Each certificate is a self-signed leaf with client authentication usage, pinned
as it is; a CA is refused.

| Login       | For                             | May                                                                 | Token     |
| ----------- | ------------------------------- | ------------------------------------------------------------------- | --------- |
| `<person>`  | a named admin, key on PIV 9a    | read what `verify` compares; with `operator`, look after Raft peers | 1 h (4 h) |
| `ci`        | applying the merged repository  | write mounts, auth methods, policies, roles, logins, PKI            | 15 min    |
| `emergency` | sealed break-glass (design 7.4) | everything                                                          | 1 h       |

**`ci` is root in effect:** whoever writes policies can grant themselves
anything. For now it is run by an operator who applies the merged repository;
keep its key as you would the root token. Who else may hold it, and whether a
quorum is needed per change, is not decided (design 7.5).

`login` prints a token to be piped on. With a card it uses PIV 9a:

```sh
trust-ops bao login --as alice --card-serial 1234 | trust-ops bao verify
trust-ops bao login --as ci --client-cert ci.pem --client-key ci.key \
  | trust-ops bao apply --actor <you>
```

Then, once `verify` reports nothing:

```sh
{ token; echo
  trust-ops bao login --as ci --client-cert ci.pem --client-key ci.key
} | trust-ops bao retire-root --actor <you>
```

`retire-root` reads the root token and the writer's token, one per line, and
revokes the root token only if OpenBao is as declared, the second token is not
root and can write policies, and no other root token exists. There is no
override. It checks the one writer it is given: log in once as `emergency` too,
then seal that key.

An admin is removed by removing the entry and running
`apply --prune auth/cert/certs/<name>`. Tokens already issued live up to four
hours.

### A new root token

A quorum of share holders can make one (design 7.4). The `api` listener allows
this without a token. `bao operator generate-root` of OpenBao 2.7 does not use
these endpoints and is answered `403`, so call them directly:

```sh
gr() { curl -sf --cacert root.pem "$BAO_ADDR/v1/sys/generate-root/$1" "${@:2}"; }
attempt=$(gr attempt -X POST)          # keep .nonce and .otp
nonce=$(jq -r .nonce <<<"$attempt")

# each share holder, until the reply says "complete": true
gpg --decrypt <you>.pgp | jq -Rc --arg nonce "$nonce" '{key: ., nonce: $nonce}' \
  | gr update -d @- > reply.json

# the token is .encoded_token XOR .otp
encoded=$(jq -r .encoded_token reply.json)
while (( ${#encoded} % 4 )); do encoded+="="; done
mapfile -t x < <(base64 -d <<<"$encoded" | od -An -v -tu1 -w1)
mapfile -t y < <(jq -r .otp <<<"$attempt" | tr -d '\n' | od -An -v -tu1 -w1)
for i in "${!x[@]}"; do printf "\\$(printf %03o $(( x[i] ^ y[i] )))"; done
```

Revoke it when the task is done.

## The declared configuration

`lib.mkBaoConfig` renders what the root OpenBao must hold into `bao.json` of the
site directory: the baseline above, derived from the fleet and its audit
devices, plus what the site adds.

```nix
baoConfig = trust-plane.lib.mkBaoConfig {
  inherit pkgs fleet;
  transportCa = ./pki/transport-ca.pem;
  issuers.pki-etcd = ./pki/pki-etcd.pem;
  issuers.pki-db = ./pki/pki-db.pem;
  issuers.pki-spire = ./pki/pki-spire.pem;
  modules = [
    {
      policies.operators = builtins.readFile ./policy/operators.hcl;
      objects."auth/cert/certs/ci" = {
        certificate = builtins.readFile ./pki/admin-ca.pem;
        allowed_common_names = [ "ci" ];
        token_policies = [ "bao-verify" ];
      };
    }
  ];
  committed = ./roster/bao.json;
};
# checks.x86_64-linux.bao-config = baoConfig.check;       the file is current
# packages.x86_64-linux.write-bao-config = baoConfig.write;  renders it
```

### Changing it

An operator applies the configuration from the merged git content. Nodes that
pull their NixOS configuration do not apply it: it lives in OpenBao's storage,
and writing it needs a login.

1. Change the site's `modules`, render with `write-bao-config`, and commit
   `bao.json` with the change.
2. After review, take the digest from the signed commit:
   `git show <commit>:<path>/bao.json | sha256sum`.
3. `bao login --as alice`, piped to `bao verify`: exit 2, and only the changes
   you expect.
4. `bao login --as ci`, piped to `bao apply`, with `--prune <id>` for each
   removal.
5. `bao verify` again: exit 0.

[The lab's day 2](lab/tier1-day2.md#change-the-openbao-configuration) has the
commands.

A change is a reviewed commit of `bao.json` (design 7.5). The file is public:
never put a secret in it, it is in the Nix store. Pass its digest from the
signed commit as `--config-sha256` to `verify` and `apply`, so that a changed
copy is refused; without it they warn and print the digest.

`trust-ops bao verify` treats it as the whole truth and exits 2 on any finding:

| Finding   | Meaning                                                                                                                                                                                             |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `missing` | Declared, not there                                                                                                                                                                                 |
| `differs` | A declared setting is different, or one nobody declared is not at its default                                                                                                                       |
| `unknown` | Not declared: a mount, auth method, audit device, policy, role, login, group, quota, key, issuer, namespace, or an entity with policies of its own. Also anything of a type `verify` cannot inspect |

The built-in engines and token authentication are not declared, but their
settings must be at their defaults. On `pki` mounts the CRL and automatic tidy
settings must be too, and the default issuer must be the declared one.

It inspects `pki` and `transit` mounts and `cert`, `approle`, `jwt`/`oidc` and
`token` auth; any other type is a finding. It does **not** look at plugin
registrations, `sys/config`, password policies, identity OIDC providers or MFA,
or the settings of single issuers, and it cannot compare values OpenBao does not
return.

`apply` writes declared mounts, auth methods, policies and objects, and resets
undeclared settings on them. It deletes only what is named, for example
`--prune sys/policies/acl/old`; mounts, auth methods and audit devices are
removed by hand. Audit devices come from OpenBao's server configuration and are
only verified.

`verify` is a check at one moment. Something added and removed between two runs
is seen only in the audit log. Nothing runs it on a schedule yet.

## Operator-driven variant (model D)

- The site sets `trust.tpmUnseal.enable = false` (design 11.5); OpenBao boots
  **sealed** and stays sealed until operators unseal.
- Sealed window: operators decrypt their own artifact on-card and submit via the
  transports and rules of [Operator unseal](operator-unseal.md) — mlocked
  buffers, stdin only, never argv. Threshold M-of-N, server-side reconstruction;
  duplicate shares do not advance progress.
- Migrating an existing 1/1 seal to M-of-N: the `rotate-keys` nonce flow (design
  8.3, 12.7) — the master distributes the nonce, every current holder submits
  their own share, optionally directly from their own machine; the completion
  response carries the new wrapped artifacts in the same format.
  (`pgp_fingerprints` echoes the rotation's wrapping keys and is null when none
  are supplied.)
- The rollout gate parks on `waiting for operator` while sealed (downstream
  self-update semantics, design 11 D).

## Verify and hand over

- `bao status`: initialized, and unsealed (model A) or parked-sealed (model D,
  as designed); the health endpoints answer.
- Cold-boot test: a full power cycle unseals unattended under model A; under
  model D it parks and waits for operators.
- Audit devices write (check both sinks, design 7.7); the revoked root token is
  denied; the unauthenticated generate-root recovery path behaves per design 8.
- Transcript plus manifest hashes go into the ceremony record (design 12.3).

## Rehearsal and tests

Every real ceremony rehearses against **test keys** first — the scripted form of
the rehearsal is the `bao-init-pgp` fast check (no VM, no KVM; CI builds it),
which pins design 12.7 end to end against OpenBao 2.7.3:

- test PGP public keys stand in for the roster operator keys, in the design 12.5
  inventory shape (encryption-subkey pubs, unique fingerprints);
- wrapped init returns shares and root token **only as PGP ciphertext** — no
  plaintext, no fingerprint echo, recovery fields empty;
- the ceremony **writes out the encrypted artifacts** with a key-free sha256
  manifest (design 12.3);
- a 3×3 binding matrix proves per-recipient encryption and roster order:
  artifact _j_ opens with operator _j_'s key and no other;
- the root token decrypts with op1's key and authenticates as root;
- raw 66-hex-char shares unseal the node at threshold 2-of-3.

```
nix build -L .#checks.x86_64-linux.bao-init-pgp
```

VM-level coverage: `manual-unseal` (model D: sealed boot, threshold behaviour,
in-place re-unseal) and `bao-cluster` (model A: EK-bound delivery, cold start,
tamper-stays-sealed) — [Testing](testing.md).

## See also

- Design 4.2/4.3/4.5 (cluster, seal policy, day-0 steps), 7.7 (audit), 8.x
  (recovery), 10 (model D opt-in), 11 (seal models), 12.2/12.3/12.5/12.7
  (tooling, records, roster, protocol).
- [Tier 0 root CA ceremony](../design/tier0/runbook.md),
  [Operator unseal](operator-unseal.md), [TPM tools](tpm-tools.md),
  [Testing](testing.md).
