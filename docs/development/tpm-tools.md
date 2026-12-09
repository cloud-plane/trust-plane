---
title: "Development: TPM Tools"
linkTitle: "TPM tools"
weight: 3
---

`pkgs/trust-tpm-tools/default.nix` is a `callPackage` that builds one
`symlinkJoin` containing seven `writeShellApplication`s:
`trust-tpm-{enroll,makecredential,seal,receive,unseal,lock}` and
`trust-openbao-unseal`. `common.sh` is **inlined into every script** (not
sourced from disk) so shellcheck sees all shared definitions; each script mutes
only the checks it legitimately trips (`SC2034`, `SC2329`).

## Runtime contract

All overridable; defaults live in `common.sh`.

| Variable               | Default                     | Meaning                                   |
| ---------------------- | --------------------------- | ----------------------------------------- |
| `TRUST_SEALED_DIR`     | `/var/lib/trust/sealed`     | sealed public/private blobs (0700)        |
| `TRUST_POLICY_PCRS`    | `7`                         | measured-boot PCRs the secret is bound to |
| `TRUST_LOCK_PCR`       | `14`                        | extended after release; blocks re-release |
| `TRUST_OPENBAO_SOCKET` | `/run/openbao/openbao.sock` | local unix socket of OpenBao              |
| `TRUST_UNSEAL_TIMEOUT` | `600`                       | seconds the unseal helper keeps retrying  |

Persistent handles: EK `0x81010001`, AK `0x81010002`. All working state lives in
a `mktemp -d` under `/dev/shm` (tmpfs), cleaned by an EXIT trap; the plaintext
secret never touches disk or argv (it goes through pipes/stdin).

## Tool flow

Design 4.5 describes the ceremony; the VM tests mirror it.

```
enroll node            makecredential (admin ws, no TPM)      receive (node)
EK + persistent AK     EK-bound credential from secret  -->  activatecredential
 + ak.name.hex         (secret stays on the admin box)        (AK authenticates to
                                                             EK), then immediately:
                                                                   seal < secret
seal < secret              unseal                    lock
policy session over        load + policy session      extend lock PCR
POLICY_PCRS+LOCK_PCR,      over same PCRs,           with fixed marker -> no
create under primary,      print secret to stdout     process can release again
store pub/priv blobs       until reboot
```

## OpenBao integration

`trust-openbao-unseal` ties the tools to OpenBao: it refuses to run without a
sealed object, exits `3` (unit: `RestartPreventExitStatus`) when the TPM refuses
the release (tampered boot chain or lock taken; only a reboot helps), otherwise
loops until `sys/seal-status` is unsealed, sending the key to `sys/unseal`
through a pipe, then locks the TPM.

## Manual hardware check

`tests/hardware/tpm-smoke.sh` runs enrol and lists EK/AK against a real
`/dev/tpmrm0`. It is manual and not part of the flake.
