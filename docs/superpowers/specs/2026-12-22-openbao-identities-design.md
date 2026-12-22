# OpenBao identities and root token retirement

Status: implemented. Date: 2026-12-22. Implements design 4.5 steps 7 and 8 and
parts of 7.3, 7.4 and 7.5.

## Problem

`trust-ops bao verify` and `apply` take a token on stdin. The only token a
bootstrapped cluster has is the root token. Design 7.4 says no root token exists
after day 0, but nothing declares another way in, so it cannot be revoked.

## Decision

Declare a small set of certificate logins in `lib.mkBaoConfig`, add the two
commands stock tools cannot do, and revoke the root token once another writer
is proven to work.

### Identities

| Login       | Who                               | Certificate                         | Policy          | Token TTL / max |
| ----------- | --------------------------------- | ----------------------------------- | --------------- | --------------- |
| `<person>`  | each named admin                  | self-signed on PIV 9a, pinned       | `bao-verify`, optionally `bao-operator` | 1 h / 4 h |
| `ci`        | whoever applies the merged repository; an operator for now | self-signed | `bao-ci` | 15 min / 15 min |
| `emergency` | sealed break-glass (7.4)          | self-signed on a token in the safe  | `bao-emergency` | 1 h / 1 h       |

Nodes are to pull their configuration and apply it from within; OpenBao's
configuration stays a push by an operator from the merged repository. So there
is no `drift` login: a node running `verify` on a timer, with a read-only login,
is later work. Who may hold `ci`, and whether writing needs a quorum, is decided
later; neither changes the mechanism.

Every certificate is pinned as a leaf, so no CA can mint another identity.

| Policy          | Grants                                                                      |
| --------------- | --------------------------------------------------------------------------- |
| `bao-verify`    | what exists today: read everything `verify` compares                        |
| `bao-operator`  | Raft configuration and autopilot state, `sys/storage/raft/remove-peer`      |
| `bao-ci`        | write mounts, auth methods, ACL policies, roles, logins, quotas, PKI import |
| `bao-emergency` | everything, including `sudo`                                                |

**`bao-ci` is equivalent to root.** Whoever may write policies may grant
themselves anything. Narrowing its paths does not change that. What protects it
is custody of its key, the reviewed commit that is applied (7.5), the 15 minute
token and the audit log. It gets no write on `sys/audit`: audit
devices come from the server configuration.

Design 7.5 wants no person to write trust-changing objects. With an operator
holding `ci` that is not met yet.

Design 7.3 attaches policies through identity groups. Groups name entity ids
that OpenBao generates at first login, so they cannot be declared in advance.
Policies are attached to the certificate logins instead. Design 7.3 should be
amended to say so.

### Declaration

```nix
baoConfig = trust-plane.lib.mkBaoConfig {
  inherit pkgs fleet transportCa;
  identities = {
    admins.alice = { certificate = ./pki/operators/alice.pem; operator = true; };
    ci = ./pki/ci.pem;
    emergency = ./pki/emergency.pem;
  };
};
```

Evaluation fails when `identities` is set and `ci` or `emergency` is missing,
when two identities share a certificate, or an admin takes a reserved name; the
build fails when a certificate is a CA. Matching admin certificates against the
roster's `operator_cert_sha256` is not implemented.
Offboarding is removing the entry: `verify` then reports the login as `unknown`,
and `apply --prune auth/cert/certs/<name>` deletes it. Tokens already issued expire within 4 hours;
revoking them earlier is by hand.

### Commands

`trust-ops bao login --node N --as NAME` with `--card-serial` or
`--client-cert`/`--client-key`. It calls `auth/cert/login` and prints the token
on stdout, so it composes with the other commands:

```sh
trust-ops bao login --as alice --card-serial 1234 | trust-ops bao verify
```

It is needed because the stock `bao` CLI reads a client key from a file and
cannot sign with a PIV card. The card signing code exists for the operator
listener.

`trust-ops bao retire-root --actor A` reads two lines from stdin: the root
token, then a token from a `ci` or `emergency` login. It revokes the root token
only when all of these hold:

1. `verify` reports nothing;
2. the second token is not root and can write ACL policies
   (`sys/capabilities-self`);
3. no other token with the `root` policy exists.

Afterwards it confirms that the root token is refused. It records the
revocation in the audit log. There is no `--force`.

### Bootstrap order

1. Each admin and the officers generate certificates; they are committed.
2. `apply` with the root token, intermediates, commit, `verify` clean.
3. `ci` or `emergency` logs in.
4. `retire-root`.
5. Test the `emergency` login once, then seal the token.

Getting a root token again is `generate-root` with a quorum of shares (7.4), by
the HTTP procedure in `openbao-bootstrap.md`.

## Risks

- A wrong certificate in every writing identity locks everyone out until
  `generate-root`. `retire-root` checks one writer, not all.
- OpenBao 2.7.3 answers `sys/generate-root/attempt` without a token only with
  `disable_unauthed_generate_root_endpoints = false`, which the `api` listener
  sets. Its CLI calls `sys/generate-root-token/*`, which needs a token.
  Removing the old endpoints would remove the quorum path: the end-to-end test
  catches that.
- A `ci` key in a file can be copied. Where it is kept is left to the decision
  on who holds it.

## Tests

`trust-ops-e2e`, on real OpenBao with software keys: each login gets exactly
its policies; an admin can verify but not write; `ci` can apply; an
unpinned certificate is refused; `retire-root` refuses with drift, with a
read-only second token and with a second root token; after it the root token is
refused and `generate-root` still works. The card path is a manual check.

The lab gets software identities, retires its root token in `configure`, and
uses `ci` and an operator login in the phases that now read it.

## Out of scope

The CI pipeline, the node's scheduled `verify`, the pull of node
configurations, the admin CA hardening, Transit
keys, quotas, the `bao-admin-*` roles of 7.3, and alerting on emergency use.
