# Encrypted root, replacing the data volume

Status: implemented. Date: 2026-12-22. Changes design 4.3
(`docs/design/building.md`).

This is piece 0 of the dev lab work. The lab, the ceremony, the OpenBao
bootstrap, the verification and the operations rehearsal each get their own
spec.

## Problem

The root filesystem is not encrypted, and Secure Boot verifies the boot image,
not the filesystem it mounts. Both `trust.dataVolume` and the Secure Boot
signing key in `/var/lib/sbctl` depend on that filesystem. Someone with access
to the disk can copy the key, or edit root and boot the unchanged signed image.
PCR 7 is then what it was, and the TPM releases the data volume key.

This is an analysis of the configuration. No test has demonstrated it.

## Decision

The whole root filesystem is one LUKS2 volume, unlocked by the TPM in the
initrd. `trust.dataVolume`, `trust-data-volume`, the `data-volume` check and the
`RequiresMountsFor` wiring are removed.

## Module `trust.diskEncryption`

| Option   | Default                               |
| -------- | ------------------------------------- |
| `enable` | `false`; the Tier 1 profile enables it |
| `device` | `/dev/disk/by-partlabel/trust-root`   |
| `pcrs`   | `[ 7 ]`                               |

It sets:

- `boot.initrd.luks.devices.cryptroot` with `tpm2-device=auto` and
  `tpm2-measure-pcr=yes`;
- an assertion that `/` is `/dev/mapper/cryptroot`, that the initrd is systemd,
  and that initrd emergency access is off.

It installs `trust-disk`:

- `trust-disk enroll` replaces any TPM key slot with one bound to `pcrs` and to
  PCR 15 holding its initial value (all zeros). It asks for the recovery
  passphrase and refuses when Secure Boot is off.
- `trust-disk status` prints the key slots and the PCRs they are bound to.

### Why PCR 15

The initrd extends PCR 15 with the key of the volume it just unlocked. The TPM
slot asks for PCR 15 before that extension, so:

- a running system cannot unseal the key again;
- a substituted root volume leaves a different value in PCR 15, so whatever it
  runs cannot open the real disk.

## Installation

Done from the installer, by hand in production and by the lab script in dev:

1. Partition: `ESP` and `trust-root`.
2. `cryptsetup luksFormat` with the recovery passphrase, open it as
   `cryptroot`, make the filesystem.
3. `sbctl create-keys` inside the new root, so the private key is never written
   to an unencrypted disk.
4. `nixos-install`.
5. Enrol the Secure Boot keys in the firmware and switch Secure Boot on.
6. First boot: enter the recovery passphrase at the console.
7. `trust-disk enroll`, reboot, and the node unlocks by itself.

After a Secure Boot key change, boot with the passphrase and run
`trust-disk enroll` again.

Existing nodes are reinstalled. There is no in-place conversion.

## What stays

- TPM sealing of the OpenBao unseal key (PCR 7 and 14) and of the node
  certificate keys.
- The signed PCR 11 policy stays on the roadmap.

## Not covered

- An older signed boot image with a known flaw still matches PCR 7 (needs the
  PCR 11 policy).
- Whoever holds the recovery passphrase and the disk reads everything.
- Root on a running node, memory and TPM bus attacks.

## Tests

A `disk-encryption` check replaces `data-volume`, on a VM with a TPM whose root
is the encrypted volume:

1. Before enrolment, boot stops at the passphrase prompt.
2. After enrolment, boot is unattended and nothing is readable on the raw disk.
3. The running system cannot unlock the volume with the TPM slot.
4. A substituted root volume cannot open the original volume header with the
   TPM.
5. With another PCR 7 value the TPM refuses; the recovery passphrase works.
6. `trust-disk enroll` again restores unattended boot.

Tests 3 and 4 are the proof of the design; if `tpm2-measure-pcr` does not behave
as described, the design is revisited before anything else is built.

Open risk: whether the lanzaboote test image used by `secure-boot` can carry an
encrypted root. If it cannot, `disk-encryption` uses the boot loader of the
NixOS test framework and `secure-boot` keeps covering PCR 7 under Secure Boot.
The gap between them is then recorded in `docs/ROADMAP.md`.

## Documents to update

`docs/design/building.md` (4.3), `docs/ROADMAP.md`, `docs/development/`
(`consuming.md`, `testing.md`, `overview.md`, `repository.md`), `README.md`,
`.github/workflows/ci.yml`, the host placeholders and the fleet template.
