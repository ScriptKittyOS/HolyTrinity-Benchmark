# Checking a lab record against a log checkpoint

`verify_receipt.py` and `verify_receipt.exs` check one record: its signature, under a key you supplied. (The Elixir
checks are in `verify_receipt_checkpoint.exs`, beside it, which it loads only when a checkpoint flag is given.) With the
flags below they also check what the transparency log of the evaluation environment says of that record. The log,
its checkpoints and its witnesses exist in the evaluation environment only. `bin/lab-verify` (Requisition's lab
record checker) and requisition-aws's `bin/verify_offline.py` take the same flags and hand them to
`verify_receipt.py`.

## What is checked

The checks run only after the record's own signature verified. In this order:

1. **Inclusion under a checkpoint the log key signed and the evaluation environment's witnesses cosigned.** The
   checkpoint is a C2SP signed note (origin, tree size, base64 SHA-256 root). Your policy file names the log's
   Ed25519 key and the keys of the witnesses of the evaluation environment you rely on. The checkpoint must carry a
   valid line of every log key, under the checkpoint's own origin, and its witness cosignatures (C2SP
   tlog-cosignature, Ed25519, type 0x04) must meet your quorum, in the evaluation environment. A line of a key your
   policy does not name is ignored, and a line of a key it names that does not verify refuses the checkpoint. The
   record's leaf must then be included under the checkpoint's root by the RFC 9162 inclusion proof given. The leaf
   is `"requisition.lab.log.leaf.v1\n" || u32be(|P|) || P || u16be(|S|) || S || u16be(|C|) || C`, where P is the
   signed bytes, S the signature and C the co-signature (empty when there is none). Leaf and node hashes are
   RFC 9162's, with SHA-256.
2. **Consistency with the tree you hold.** If the checkpoint is larger than the tree size you hold, the RFC 9162
   consistency proof given must show that the checkpoint's tree extends your tree (your size and root).
3. **Not older than the tree you hold.** A checkpoint smaller than the tree size you hold is refused. One of the same
   size with a different root is refused too.

What a pass shows: the record is in the log's tree at the checkpoint's size, and that tree is an append-only
extension of the tree you hold. Nothing more. In particular a pass does not show:

- that no larger checkpoint exists, or that the checkpoint is the log's newest;
- that the act the record describes ran, or ran once;
- anything about any record other than this one.

## Who can cheat, and what catches it

A log operator can show different histories ("forks") to different parties. A consistency proof covers only the two
trees it connects: the one you hold and the checkpoint given. On its own it cannot show that someone else was shown a
different tree. In the evaluation environment, witness cosignatures are what make a fork detectable: each witness
cosigns only checkpoints consistent with what it has already cosigned, so a fork shown to you has to be cosigned by
your witnesses on a history they have not cosigned elsewhere. In the evaluation environment, as anywhere, that holds
only for witness keys you configure yourself, at a threshold you choose, and only as far as those witnesses are
independent of the log. This program cannot tell where a witness runs in the evaluation environment: a cosignature
shows what a key signed, never who holds the key.

## The inputs

Yours, the relying party's, never taken from the bundle under test:

- `--witness-policy FILE`: in the C2SP policy format (`log <vkey>`, `witness <name> <vkey>`, `group <name>
  <N|any|all> <member>...`, `quorum <name|none>`, `#` comments), the log key, the keys of the evaluation
  environment's witnesses you rely on, the groups and the quorum. At least one `log` line is required. A group's N is
  a decimal from 1 to the number of its members, written with no sign and no leading zero (`+2` and `02` are usage
  errors). How the file is read, and what makes it a usage error (exit 2), is the next section.
- `--held-size N --held-root ROOT`: the largest tree size you hold and its base64 SHA-256 root.
- `--held-state FILE`: instead of the two flags, a file you keep, `{"origin": ..., "root": ..., "size": ...}`. An
  absent file means nothing is held, and the output says so.
- `--write-held-state`: after a full pass, write the checkpoint's origin, size and root to the `--held-state` file,
  if its size is larger than the held size. Never written otherwise, and never lowered. Only the outermost tool of a
  run writes it: `bin/lab-verify` and `verify_offline.py` never hand the flag to the tool they run, and write the file
  themselves once their own verdict is a pass, so a record they refuse never moves it.

The held-state file resists a rollback only as far as the file itself does. If it is lost or reset, the next
checkpoint is compared with nothing. If it is restored from a backup, copied from an older machine, or written by
someone else, the next checkpoint is compared with that older or chosen state, and check 3 proves only "not older than
that". The file carries no signature or checksum of its own, so nothing in it shows where it came from. Keep it where
you keep other security state. It is never written in place: the tool takes a lock file beside it, `<file>.lock`
(created, never waited on: if it exists the run is a usage error, exit 2, naming it, for you to remove when no other
run holds it), reads the file again, and only when it is still what the run read at its start replaces it with a
temporary file written in the same folder, flushed, synced and renamed over it. A file another run changed meanwhile
is left as it is, and the answer says so (`the held-state file changed during this run; not written`; the verdict
stands). If the write cannot be made, the run is a usage error (exit 2) and the file is as it was.

**The witness policy, read by one rule.** Both verifiers read a policy by the same text, so they read the same
bytes to the same policy or both refuse them (usage, exit 2):

1. Every byte is printable ASCII (0x20 to 0x7E) or LF (0x0A). Any other byte, wherever it is (a tab, a CR, a
   no-break or other Unicode space, a letter outside ASCII, in a name or in a comment), and the policy is not read.
2. Lines are split on LF. A line's comment starts at its first `#`. Fields are split on the space alone, and empty
   fields are dropped, so two spaces between fields are one separator.
3. Each line has exactly its kind's fields: `log <vkey>` two, `witness <name> <vkey>` three, `quorum <name>` two
   (`quorum none` included), `group <name> <N|any|all> <member>...` four or more. A trailing field is not ignored.
4. One key is one component. A group names a member once. No two `log` or `witness` lines carry the same raw public
   key (the key's bytes after its type byte), whatever their names or key types: one key under two witness names,
   one raw key under two vkey names, one log key on two `log` lines, and a log key used again as a witness key are
   each refused. No witness or group is named `none`, the word `quorum none` gives its own meaning.
5. One path per witness of the evaluation environment. The quorum reaches each witness of the evaluation
   environment by one path: a witness that the quorum reaches by two paths (a group and that witness under one
   parent, two groups that both name it, or a group named by two groups, at any depth) is refused,
   `checkpoint_witness_reached_twice`. A group the quorum does not reach is not judged by this rule. Nesting that
   reaches each witness of the evaluation environment once is read. The quorum is then counted over distinct keys
   under distinct names, each in one place, so one cosignature never fills two places of a quorum.

From the bundle under test:

- `--checkpoint NOTE`: the cosigned checkpoint (`GET /v1/log/checkpoint`, its `cosigned.note`).
- `--inclusion-proof FILE`: `{"hash": "sha256", "leaf_index", "tree_size", "leaf_hash", "proof": [base64...]}`
  (`GET /v1/log/inclusion`).
- `--consistency-proof FILE`: `{"hash": "sha256", "old", "new", "proof": [base64...]}` from your held size to the
  checkpoint's (`GET /v1/log/consistency`).
- `--key-transition FILE`: the log's signed key-transition record, when the log's key changed (served with its
  inclusion proof).
- `--held-to-transition-proof FILE`: `{"hash": "sha256", "old", "new", "proof": [base64...]}` from your held size to
  the key-transition record's previous size (`GET /v1/log/consistency`), when the size you hold is below it.

The checkpoint, the inclusion proof and the policy go together. A held size needs its root, a consistency proof needs a
held size, and a proof to the transition point needs a held size and the key-transition record. Anything else is a
usage error (exit 2).

A file given to one of these flags is given, whatever JSON value it holds. A file that holds `false`, `null`, `0`,
`""` or `[]` is a proof or a key-transition record of the wrong form and is refused as one
(`checkpoint_proof_malformed`, `checkpoint_transition_unendorsed`; a held-state file of that form is a usage error);
it is never taken for the flag left out. A member written as `null` is present in the same way: a proof's `hash` is
absent or `"sha256"`, so `"hash": null` is `checkpoint_proof_malformed`; a `leaf_hash` that is written must be the
record's leaf hash (`checkpoint_inclusion_invalid`); and the record's `cosignature`, where it is written, is the
base64 text of the co-signature or an object whose `signature` is that text, so `null`, `{}` and
`{"signature": null}` are `checkpoint_leaf_malformed`.

**A key change.** A checkpoint signed by a key your policy does not name is refused, unless the log's key-transition
record is given. That record must name the checkpoint's origin and carry the old key's Ed25519 endorsement of the
new key, over `0x00 || "requisition.lab.log.key_transition.v0\n" || origin "\n" || previous size "\n" || base64
previous root "\n" || base64 new key "\n"`. The old key must be a log key your policy names. The endorsed new key
then stands in for it, and only from the point the old key endorsed it at: a checkpoint it signs must be at least the
record's previous checkpoint size (else `checkpoint_before_transition`), and at that size must carry the record's
previous root (else `checkpoint_transition_root_mismatch`). If the tree size you hold is below that point, two RFC 9162
consistency proofs are needed. `--held-to-transition-proof` must show that the tree at the record's previous size and
root extends your tree (else `checkpoint_consistency_unproven` when it is not given, `checkpoint_consistency_invalid`
when it does not verify): the old key's endorsement of that point does not show it. Check 2 then runs from the
transition point: `--consistency-proof` must start at the record's previous size and root. If the tree size you hold is
that point, the record's previous root must be your root (else `checkpoint_split_view_at_held_size`).

## Log version 1

The log of the evaluation environment also keeps its tree over SHA-384, over the same leaves, and from its first
checkpoint of version 1 it signs a text of version 1 with one ML-DSA-87 key (`GET /v1/log/checkpoint`, its
`note_v1`): three lines, the origin, the tree size and the base64 SHA-384 root, and one signature line whose key type
is the 42 bytes `0xff || "requisition.lab.log.checkpoint.v1/mldsa87"` and whose signature is ML-DSA-87 (FIPS 204, the
empty context) over the text. A checkpoint of the evaluation environment whose root line is the base64 of 48 bytes is
read as one of version 1 (the record format specification, section 8.6):

- your policy names the log's key of version 1 as `log <name>+<key hash>+<base64 of the type and the 2,592-byte
  key>`, beside or instead of an Ed25519 one; the log keys whose line the checkpoint must carry are your keys of the
  checkpoint's version (a policy with no key of that version: `checkpoint_no_trusted_signature`); so, in the
  evaluation environment, a policy that names both the log's Ed25519 key and its key of version 1 passes a checkpoint
  of version 0 that the Ed25519 key alone signed, and to have the ML-DSA-87 line decide you name the log's key of
  version 1 alone (a checkpoint of version 0 is then refused `checkpoint_no_trusted_signature`);
- no witness of the evaluation environment cosigns a text of version 1, so the policy asks for none (`quorum none`),
  or its quorum is not met;
- the inclusion and consistency proofs are those of the SHA-384 tree (`"hash": "sha384"`, 48-byte hashes; another
  hash is `checkpoint_proof_malformed`), and the tree you hold is given by its SHA-384 root (a SHA-256 root held for
  a checkpoint of version 1, or a SHA-384 one for a checkpoint of version 0, is a usage error, exit 2);
- a text of version 1 with more than three lines is `checkpoint_note_malformed`.

**A key change of version 1** is not a record: the log of the evaluation environment serves it as the object
`transition_v1` with the new key's first checkpoint, and every one it made, oldest first, as `transitions_v1` with
every checkpoint after it. Give it to
`--key-transition`. In the evaluation environment it has exactly eight members, `type` (`requisition.lab.log.key_transition.v1`), `origin`,
`previous_checkpoint_size`, `previous_checkpoint_root_sha384`, `previous_public_key`, `new_public_key`, `endorsement`
and `confirmation`, two different keys of 2,592 bytes, and two ML-DSA-87 signatures over `0x00 ||
"requisition.lab.log.key_transition.v1\n" || origin "\n" || previous size "\n" || base64 previous SHA-384 root "\n"
|| hex SHA-384 of the previous key "\n" || hex SHA-384 of the new key "\n"`: the endorsement by the old key, which
must be a log key of version 1 your policy names, and the confirmation by the new key. Neither key alone makes a
change (`checkpoint_transition_unendorsed`). The new key then stands in for the old one with the bounds of a key change
above, over the SHA-384 tree. In the evaluation environment, a key change of version 1 given with a checkpoint of
version 0, or a key-transition record of version 0 with a checkpoint of version 1, is refused
`checkpoint_transition_unendorsed`: its old key is not a key of the checkpoint's version your policy names, even when
the policy names it as a key of the other version.

For a checkpoint of the evaluation environment, `verify_receipt.py` checks ML-DSA-87 with the file it vendors.
`verify_receipt.exs` checks it with its runtime's crypto when that has it (OTP 28 on OpenSSL 3.5 or later); on a
runtime without it a checkpoint of version 1 of the evaluation environment is not judged: exit 2,
`mldsa87_unavailable_in_runtime`.

## Refusals

Every refusal exits 5 (TRUST NOT ESTABLISHED). The record's signature checked out; what is not established is the
log's account of it. The last line names the code:

- `checkpoint_note_malformed`: the checkpoint is not a signed note (not UTF-8, a control character, no blank line, 0
  or more than 16 signature lines, a line that is not `— <name> <base64>`, two lines of one name and key, a text
  that is not origin, decimal size, base64 SHA-256 or SHA-384 root, or a text of version 1 of more than three
  lines).
- `checkpoint_signature_invalid`: a line of a key your policy names does not verify.
- `checkpoint_no_trusted_signature`: no line is by a key your policy names, or a log key your policy names did not
  sign.
- `checkpoint_origin_mismatch`: a log key's line verifies, but the checkpoint is for another origin (a signature line
  relabelled from another log).
- `checkpoint_quorum_not_met`: in the evaluation environment, the witnesses that cosigned do not meet your quorum.
- `checkpoint_algorithm_unsupported`: your policy names an ML-DSA-44 (type 0x06) key of an evaluation environment
  witness; these verifiers compute Ed25519 only.
- `checkpoint_witness_reached_twice`: your policy's quorum reaches one witness of the evaluation environment by more
  than one path (rule 5 of the policy above).
- `checkpoint_transition_unendorsed`: the key-transition record does not name this log, both keys and an
  endorsement, or its endorsement is not by a log key your policy names.
- `checkpoint_before_transition`: the checkpoint the new key signed is smaller than the point the old key endorsed
  it at.
- `checkpoint_transition_root_mismatch`: the checkpoint the new key signed has that point's size and another root.
- `checkpoint_proof_malformed`: a proof is not an object over the SHA-256 tree, its sizes are not those of the
  evaluation environment's checkpoint (and your held size, or the transition point's), or its hashes are not base64
  SHA-256.
- `checkpoint_leaf_malformed`: the record's signature or co-signature is not canonical base64 under 65,536 bytes.
- `checkpoint_inclusion_invalid`: the proof's leaf hash is not this record's, or the proof does not take the
  record's leaf to the checkpoint's root.
- `checkpoint_older_than_held`: the checkpoint's size is below the size you hold.
- `checkpoint_split_view_at_held_size`: the checkpoint has the size you hold and a different root.
- `checkpoint_consistency_unproven`: the evaluation environment's checkpoint is larger than the size you hold and no
  consistency proof is given; or the size you hold is below a key transition's point and no proof from your tree to
  that point is given.
- `checkpoint_consistency_invalid`: the consistency proof does not show the evaluation environment's checkpoint tree
  extending yours, or the proof to a key transition's point does not show the endorsed tree extending yours.

`bin/lab-verify` passes these through unchanged. A record whose own signature is ML-DSA-87 (the evaluation
environment's post-quantum seat) takes `bin/lab-verify`'s other path, where `verify_receipt.py` does not run, so the
flags are refused there by name, `lab_checkpoint_unchecked_mldsa87`. `verify_offline.py` reports a checkpoint refusal
as `verdict: FAIL (the log checkpoint: <code>)`, exit 6.

A pass prints, after the receipt's own verdict, lines beginning `log checkpoint:` (the origin, size and root, the log
key, the cosigners from the evaluation environment, the record's leaf index, the comparison with your held size), and
last `log checkpoint: all checks held: inclusion, witness quorum, not older than the held size`.

## Not checked

- In the evaluation environment, ML-DSA-44 witness cosignatures (type 0x06): refused by name, above.
- In the evaluation environment, the log's ML-DSA-87 note line and the SHA-384 root of its four-line note of version
  0: proofs against that note are checked over the SHA-256 tree, the one its witnesses cosign. The SHA-384 root of
  the evaluation environment's log is checked through its checkpoint of version 1 (above).
- In the evaluation environment, a tree you held under version 0 (a SHA-256 root) against a checkpoint of version 1:
  nothing proves the SHA-384 root of that size from the SHA-256 one. Take the SHA-384 root of a size you hold from the
  evaluation environment's checkpoint of version 1 of that size.
- A record whose own signature is ML-DSA-87 in the evaluation environment, through `bin/lab-verify` and
  `verify_offline.py`: refused by name.
- Whether the checkpoint is the log's newest, or how old it is: cosignature times are not compared with any clock.
- That the key-transition record itself is included in the log, or its own signature by the new key. The old key's
  endorsement is what is checked.
- When the evaluation environment's checkpoint is larger than the transition point and the tree size you hold is above
  that point, or nothing is held, the root the key-transition record names for that point: it is compared with nothing,
  and the checkpoint is checked against your tree alone (or against no tree). A checkpoint of the evaluation environment
  at the point must carry that root (`checkpoint_transition_root_mismatch`), whatever you hold.
- Who runs a witness of the evaluation environment, or whether those witnesses are independent of the log or of each
  other.

## Vectors

`spec/generators/checkpoint.v1/` in the Requisition repository holds 26 cases of section 8.6 (log version 1) made by
the evaluation environment's own code: 5 that pass, 19 that are refused and 2 usage errors (the specification's
vectors V-8-72 to V-8-92 and V-8-95 to V-8-99).

`lab/checkpoint-vectors/` in the Requisition repository holds 39 cases made by the evaluation environment's own code
(its `PROVENANCE.md` says how): 6 that pass and 33 that are refused, each with the verdict every verifier above must give. The tests run all four
verifiers over every case.
