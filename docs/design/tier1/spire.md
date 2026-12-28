---
title: "Root of Trust: Workload Registration"
linkTitle: "Workload Registration"
weight: 7
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

## 14. SPIRE workload registration

**Status: designed, not implemented.**

A registration entry decides which process receives which identity. It is as
trust-changing as an OpenBao policy, so it is declared in git, approved by two
people and applied by the site itself: CI has no access to SPIRE. Nobody is at
the keyboard when a change is applied, unlike with the OpenBao configuration
([7.5](../administration.md)).

```text
downstream repository (main)          one Tier 1 node of the site
  spire/<trust domain>.json   <----  fetch (read only)
  approval tags                      verify approvals, then the whole file
                                     compare with SPIRE, apply the differences
                                       |
                                     SPIRE server admin socket (local)
```

### 14.1 Declaration

One JSON file per site, `spire/<trust domain>.json`, committed as it is applied:
nothing renders or templates it, so what the approvers signed is what SPIRE
gets.

```json
{
  "trust_domain": "site-a.prod.cloud",
  "entries": [
    {
      "name": "keystone",
      "spiffe_id": "spiffe://site-a.prod.cloud/ns/keystone/sa/keystone",
      "parent_id": "spiffe://site-a.prod.cloud/node/iam",
      "selectors": ["k8s:ns:keystone", "k8s:sa:keystone"],
      "federates_with": ["site-b.prod.cloud"],
      "x509_svid_ttl": 3600
    }
  ]
}
```

Optional fields are `federates_with`, `dns_names`, `hint`, `x509_svid_ttl` and
`jwt_svid_ttl` (seconds).

The file is validated as a whole before anything is written. It is refused if:

- it is not the file of the site's own trust domain, or `trust_domain` differs;
- it has a field that is not listed here, or a key twice;
- a name does not match `[a-z0-9-]{1,63}` or appears twice;
- `spiffe_id` or `parent_id` is not a well-formed ID of the site's trust domain;
- `selectors` is empty, or two entries have the same SPIFFE ID, parent and
  selectors (SPIRE holds only one of them);
- `federates_with` names a trust domain that is not a declared peer
  ([13.3](federation.md));
- `entries` is empty.

`admin`, `downstream` and `storeSVID` cannot be expressed. An identity that may
change SPIRE, or sign for the trust domain, is a change to this design and not a
line in the file.

Node entries, which group agents under a parent ID (`parent_id` is
`spiffe://<trust domain>/spire/server`), are declared the same way. Their
selectors depend on the node attestor, which is not chosen yet
([item A10](../assumptions.md)).

Every entry is written out. There is no template that makes entries per pod or
per new Kubernetes namespace.

### 14.2 Approval

A commit is applied only if:

- the commit is signed by an allowed signer (the author);
- annotated tags on it are signed by **at least two other** allowed signers, one
  of them a security officer (the rule of [7.5](../administration.md));
- it is on the tracked branch and descends from the commit accepted before.

Signatures are SSH signatures of the hardware-backed keys of
[7.3](../administration.md), and the signer is identified by the key, not by the
name written in the commit or tag.

**The allowed signers, their roles, the threshold, the repository, the branch,
the trust domain and the peers come from the node's NixOS configuration, never
from the fetched repository.** Otherwise one commit could change who may approve
it.

The newest commit on the branch that meets these rules is the one applied, so an
unapproved commit on top does not block an approved one below it. Undoing a
change is a new, approved commit.

### 14.3 Apply

A timer runs the reconciler. Each run:

1. fetches the branch and picks the commit ([14.2](#142-approval));
2. reads and validates the file ([14.1](#141-declaration));
3. checks that SPIRE holds a bundle for every `federates_with` peer;
4. lists the entries in SPIRE and compares every field;
5. records the commit as accepted;
6. deletes, then updates, then creates;
7. records the commit as applied if every operation succeeded.

A run compares and repairs even without a new commit, from the local clone, so a
manual edit is put back while the git server is unreachable.

- **Entry ID** is `git.<name>`. A change to an entry, its selectors and SPIFFE
  ID included, is an update in place. A rename is a delete and a create.
- **SPIRE is reached through the `spire-server entry` commands** with JSON input
  and output. A refused entry does not change their exit status, so the status
  of every result is checked.
- **The comparison is a closed world**, as for OpenBao. A field of a declared
  entry that is neither declared nor the default is a finding, including a field
  the tool does not know.

| Found in SPIRE                       | What happens                               |
| ------------------------------------ | ------------------------------------------ |
| declared entry missing or different  | written as declared                        |
| `git.` entry that is not declared    | deleted                                    |
| any other entry that is not declared | reported and alerted, deleted only by name |

The last row covers a manual break-glass entry: it stays until a person removes
it (`--prune`) or it expires. Deleting `git.` entries without asking is safe to
do unattended because their removal from git was approved.

**Limit on deletions.** A run that would delete more managed entries than the
node's configuration allows (proposed default: 5) writes nothing. An operator
applies such a change by hand, naming the number.

**Failure.** A refused commit or file changes nothing: SPIRE keeps the entries
of the last accepted one, and an alert is raised. A failed write leaves the
others done, and the next run retries.

**Removal is not immediate.** A deleted entry stops being renewed. An SVID
already issued stays valid until it expires, so the delay is the timer interval
plus the SVID lifetime.

**Break-glass removal.** To delete a declared entry without waiting for
approvals, an operator stops the timer first, or the next run restores the
entry. A commit that removes it follows within the time of
[7.4](../administration.md).

### 14.4 Where it runs

**One node per site runs the reconciler**, named in the configuration. The SPIRE
servers of a site share one database, so writers that have fetched different
commits undo each other's changes. If that node is down, no changes are applied
and nothing is repaired; SPIRE keeps its entries, and moving the role is a
reviewed configuration change.

The admin socket gives full control of SPIRE, so the reconciler is as privileged
as SPIRE's administrator. It runs as its own hardened unit, listens on nothing,
and needs the network only to reach the git server. It checks signatures before
it parses the file.

The operator's commands are `trust-ops spire verify` (compare and report, write
nothing) and `trust-ops spire apply`. The unit logs the accepted and applied
commit, every write and every finding to the audit stream
([7.7](../administration.md)).

### 14.5 Limits

- A git server that withholds new commits keeps the site on the old ones. An
  alert on failed fetches and on the age of the applied commit is needed; a
  server that keeps answering with stale history is not detected.
- The rollback check rests on the accepted commit recorded on the node. A
  rebuilt node, or a newly named one, has none and takes the newest approved
  commit the server offers.
- SPIRE's datastore is not protected from whoever controls the PostgreSQL leader
  or the SPIRE server host.

### 14.6 Not using spire-controller-manager

`spire-controller-manager` 0.7.1 also reconciles entries without Kubernetes,
from a directory of manifests. A spike against SPIRE 1.16.0 showed behaviour
that a root of trust cannot accept without a second validator in front of it:

- a manifest it cannot render (a malformed selector) has its live entry deleted;
- an empty directory deletes every managed entry;
- a misspelled field and a second document in a file are ignored silently;
- `admin` and `downstream` entries are created on request;
- entries outside its ID prefix are invisible to it, and without a prefix it
  deletes them.

With the validator, two parsers would have to agree on every file, and the
closed world of [14.3](#143-apply) would still be missing. It remains the
candidate if Kubernetes workloads ever need entries generated per pod, which
means running it inside the cluster with administrator rights in SPIRE.

### 14.7 Verification

A VM test covers, at least: an approved change applied and an SVID fetched by a
workload; a commit without the author's signature, with too few approvals, with
an approval by a removed signer, and an older commit, all refused; each
rejection of [14.1](#141-declaration) leaving SPIRE unchanged; a manual edit and
a manual delete repaired; a foreign entry reported and kept; the deletion limit;
a refused write giving a failed unit; and the git server being unreachable.
