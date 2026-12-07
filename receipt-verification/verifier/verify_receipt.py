#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""verify_receipt.py — check a Trinity authority receipt's Ed25519 signature, or a record of version 1's signatures.

    python3 verify_receipt.py --receipt RECEIPT.json --registry REGISTRY.json [--allow-classical-only] [--at TIME]
        [--pq-required-from TIME]
        [--checkpoint NOTE --inclusion-proof PROOF.json --witness-policy POLICY
         [--held-size N --held-root ROOT | --held-state FILE [--write-held-state]]
         [--consistency-proof PROOF.json] [--key-transition RECORD.json [--held-to-transition-proof PROOF.json]]]
    python3 verify_receipt.py --receipt RECORD.json --registry KEYS.json --floor nss|commercial [--at TIME]

Python standard library only, and one pinned file beside it (vendor/mldsa.py, read only to check an ML-DSA-87
signature: THE RULE THIS FILE BOUNDS, below). No pip installs, no network. Tested with Python 3.11 and 3.12.

This is the SECOND, INDEPENDENT implementation. verify_receipt.exs is the reference. Two
implementations exist so an examiner who distrusts one can run the other, and so neither can drift
unnoticed — a shared corpus is run through both in CI and their verdicts must agree.

EXIT CODES AND EVERY VERDICT CASE ARE DEFINED IN ONE PLACE: VERDICTS.md, beside this file. It is
the single source, it is parsed by the cross-check test, and this header cites it rather than
restating it. Four copies of one rule is how the copies drift.

The numbers are frozen at 0, 1, 2, 5, 6 and no others may be introduced; 0, 1, 2 and 6 are this
project's proposal and are PROVISIONAL. The one distinction to
carry in your head while reading the code below: `1` accuses the receipt, `5` declines to judge it,
and collapsing them tells an examiner a receipt was forged when it was merely unverifiable.

PATTERN CREDIT — default-distrust posture, refusal with a distinct code when signer trust is not
established from bundle-local key material, flaws disclosed unprompted:

    Nathan Howard (Third Level IT / thirdlevel.ai)
    VIRP verifier, v0.1.0
    https://github.com/nhowardtli/virp/releases/tag/v0.1.0-verifier

HAND-ROLLED CRYPTO, DECLARED. The Ed25519 verification below is the RFC 8032 section 6 reference
construction, written out because Python's standard library has no Ed25519 and requiring a package
would break the no-installs property this file exists to provide. It is a NAMED EXCEPTION to the
rule against second implementations, and the exception is bounded by the cross-check corpus: this
file and verify_receipt.exs must agree on every case, including known-bad signatures, wrong keys
and truncated input. Verification only — this file never signs anything.

STRICT VERIFICATION. Before it computes the Ed25519 equation (RFC 8032 section 5.1.7) this file
refuses: a non-canonical encoding of the public key A or of R, an A or R of small order, an A of
mixed order, and an S that is not below L (see `_refusal`). Without these refusals the identity
key (01 00 .. 00) verifies R = [S]B for every message, so a signature under it proves nothing.
VERDICTS.md states the rule and its verdict. Scalar multiplication is in extended coordinates
(RFC 8032 section 5.1.4), with one inversion at the end.

THE RULE THIS FILE BOUNDS — the verifier-primitive rule (stated 2026-09-20; two exceptions added
2026-12-03, and no others). Nothing a stranger is asked to check may
require a primitive this file cannot compute from the standard library: SHA-2/SHA-3/SHAKE, the
hand-written Ed25519 above, hash-based signatures. The two exceptions, both for the signatures of a
record of version 1 (RECORD VERSION 1, below): (1) ML-DSA-87 of FIPS 204, the pure form with the empty
context, checked by the pure-Python verifier vendor/mldsa.py beside this file, loaded by its path and
refused unless its bytes hash to MLDSA_SHA256 (it is the file the offline verifier kit ships and pins
the same way); (2) ECDSA over P-384 with SHA-384 (FIPS 186-5 section 6.4.2), VERIFY ONLY, written out
in this file as Ed25519 is, held to published vectors and to Erlang/OTP's :crypto by the source tree's tests
(not shipped with every copy of this file).
BLS, pairing-based proofs, X.509 and COSE/CBOR stay OUT — a construction that "gives the verifier X"
adds a verification domain to a file whose stated exceptions are these three. The import list below is
the whole of what this file may reach (the vendored file's own imports are of the standard library
too), and the cross-check test pins it exactly. A record of version 0 needs neither exception: it is
judged as before, and the vendored file is read only when an ML-DSA-87 signature is checked.

VERDICT CODES. Every exit-1 and exit-5 message this file writes ends with a line
`verdict_code: <code>`, the same code verify_receipt.exs and the issuing system name for that
input, written to STDERR with the message. The cross-check test compares the codes, not only the
exits, on every corpus row. Exit 0 and 6 carry no code, and exit 2 none but the key file form's
(`key_algorithm_unknown`: a usage error that names the form of an input it read).

ONE PUBLIC KEY, ONE STANDING. The key_id is outside the signed bytes, so a presenter chooses the entry
that judges a receipt. Two defences, both stated in VERDICTS.md: where the signed metadata names a
key_id, the receipt's key_id must be that text (key_id_mismatch, exit 1); and a key's standing is its
public key's: every entry of the registry that holds the same public key is judged with the named one,
and the strictest of them decides (a compromised, retired, example or unknown status of any of them; the
latest valid_from and the earliest valid_to).

THE REGISTRY IS ONE TRUST ROOT (default deny). Once the named entry has passed its own checks (its
status, its fingerprint, its key, its window), every other entry of the registry must pass its own form:
an object, a key_id that is text, a public_key that is canonical base64 of its algorithm's length (32
bytes for ed25519, 2,592 for mldsa87), a public_key_fingerprint that is the SHA-256 of those bytes, a
valid_from that is an instant and a valid_to that is null or an instant. A registry with an entry that
fails it is refused as a whole (key_file_malformed, exit 5): no entry is ever dropped in silence, so a
compromised entry written in a form this file does not read never leaves its key's standing.

POST-QUANTUM BY POLICY AND A STRIPPED CO-SIGNATURE. For a record of version 0 signed before the cutover
instant (THE CUTOVER INSTANT, below), this file checks no ML-DSA-87 signature. When the
registry holds an entry whose algorithm is mldsa87, a post-quantum signature over the receipt is expected,
and this file does not establish one: it answers pq_missing (exit 5) unless --allow-classical-only is given.
A receipt whose signed metadata.cosign.status is "signed" and that carries no co-signature was stripped
(cosignature_stripped, exit 5), whatever flag is given: a member "cosignature" that is not an object whose
signature, key_id, signed_payload and receipt_hash are text (null, empty, of another type) is none. No flag
lifts the stripped refusal, and only --allow-classical-only, the relying party's own choice, lifts the
expectation; no caller has another way past either. bin/lab-verify runs this file with --allow-classical-only,
judges the post-quantum expectation itself, and reads a cosignature_stripped answer as this file's last
refusal (every check before it held). THE KEY FILE FORM:
every object in the registry's entries names its algorithm exactly ed25519 or mldsa87, else the registry
is not read (exit 2, key_algorithm_unknown), so a misspelt algorithm never switches the expectation off.

THE CUTOVER INSTANT. --pq-required-from TIME (one instant, YYYY-MM-DDTHH:MM:SSZ) is the relying party's
instant from which a record of version 0 must carry a verified ML-DSA-87 signature: a receipt whose signed
occurred_at is at or after it is refused (pq_missing, exit 5) unless its co-signature verifies here (a member
cosignature over the same signed_payload and receipt_hash, the signed metadata.cosign naming its key_id with the
status "signed", the registry naming that key_id once as an mldsa87 entry whose standing lets it sign at
occurred_at, and the ML-DSA-87 signature valid), and --allow-classical-only does not lift that refusal. Before
the instant, and with no instant given, a record of version 0 is judged exactly as before. PQ_REQUIRED_FROM_DEFAULT
is the instant taken when none is given: None. No cutover instant is built in; a relying party gives one with
--pq-required-from.

RECORD VERSION 1. A receipt with a member signatures is a record of version 1 (the record format
specification, sections 3.5 and 7.5): {signed_payload, receipt_hash, signatures}, receipt_hash the SHA-384 of
the signed bytes (96 lower-case hex digits), each signature line {key_id, algorithm, signature}. It is judged
under the relying party's floor (--floor): nss rests the verdict on an ML-DSA-87 line alone; commercial requires
an ML-DSA-87 line and an ECDSA P-384 line, both of which must verify. A line under a key the key file does not
name is not looked at; a line of an algorithm this file does not know is refused when the key file names its
key; an Ed25519 key signs no record of version 1. THE KEY FILE IS ONE TRUST ROOT here too: once a line's own entry
has passed its checks, every other entry of the key file must be one this file reads: an object whose key_id,
algorithm and public_key_fingerprint are text, a public_key in canonical base64 whose SHA-384 is the fingerprint, and,
for an algorithm this file knows, that algorithm's raw form of the key (mldsa87: 2,592 bytes; ecdsa_p384: the 97 bytes
0x04 || X || Y of a point of P-384; ed25519: 32 bytes). Otherwise the key file is refused as a whole
(key_file_malformed, exit 5): an entry holding a key in another encoding (a compressed or hybrid point, a
SubjectPublicKeyInfo) is not read, so it cannot stand beside the same key in its raw form unjudged. An entry of an
algorithm this file does not know is read no further. VERDICTS.md ("Record version 1") states the order of the checks,
every code and its exit; the code is judge_v1 below. The instant of verification (a key's verify_until) is --at
when given, else this machine's clock, read once.

THE RUNTIME. This file checks Ed25519 in its own standard-library arithmetic, so no runtime can refuse the
algorithm to it, and it never answers "ed25519_unavailable_in_runtime": verify_receipt.exs's answer (exit 2,
nothing judged) on an Erlang/OTP whose OpenSSL runs in FIPS mode, which refuses EdDSA (VERDICTS.md). It checks
ML-DSA-87 with the vendored file: when that file is absent, or is not the pinned one, an ML-DSA-87 signature it
must check is not checked, and it answers exit 2, mldsa87_unavailable_in_runtime (nothing judged), as
verify_receipt.exs does on an Erlang/OTP whose crypto has no ML-DSA-87.

LOG CHECKPOINTS. With --checkpoint, a receipt that VERIFIED is also checked against a checkpoint of
the evaluation environment's transparency log: its inclusion under a checkpoint signed by the log key
and cosigned by the witnesses the relying party's policy names, and that the checkpoint is not older
than the tree the relying party holds. CHECKPOINTS.md, beside this file, states the checks, the
inputs, every refusal and what is not checked; the code is the section of that name below.

WHAT A PASS SAYS. Every exit 0 prints, after its verdict, one fixed sentence (PASS_LINE): a pass shows
the bytes were signed under the key supplied, and it is not permission to act. A deadline the signed
bytes carry is reported after it as what the record says, for a decision that allowed (the signed
verdict is "allow") and for a statement (a statement record with no signed verdict, and exp), each in its own words, and for no
other record; it is compared with nothing unless --at TIME is given (one instant, YYYY-MM-DDTHH:MM:SSZ;
any other value is a usage error, exit 2), and then the line says whether the record's window was open
at that instant. No exit depends on a time: an expired decision is still a valid record. VERDICTS.md
("What a pass says") states the rule and its rows; the code is the section of that name below.

NO INPUT ENDS IN A STACK TRACE. A runtime that dies on an uncaught exception exits 1, which
VERDICTS.md reserves for "the receipt is bad", and writes no code line. So every named member of the
receipt and of the registry is read through `member`, which answers None for anything that is not
an object, and every input file is read through `parse_json`, which refuses (exit 2, "cannot read
input") what verify_receipt.exs refuses. A last-resort guard at the bottom of this file turns an
exception nobody foresaw into exit 2 with a one-line message, never into 0 or 1.
"""

import base64
import hashlib
import json
import os
import re
import sys
import time

# THE READING RULE. One rule, stated in VERDICTS.md ("how an input is read") and applied by this
# file, by verify_receipt.exs and by the issuing system: what one of them reads, all three read, to
# the same value; what one refuses, all three refuse. The three numbers below are that rule's.
#
# The largest input file that is read, in bytes. A larger file is refused (exit 2) before it is
# parsed, and no more than this many bytes plus one are ever taken into memory.
MAX_INPUT_BYTES = 1048576
# A number is read as a JSON number, which has no NaN, no Infinity and no value beyond a double. An
# integer outside +-(2^53-1) is not read (the canonical form's integer range, and the one rule of every
# reader of these records: the issuing system's, lab-verify's, the libraries'; before this release the
# bound was 1024 characters).
MAX_INTEGER = 9_007_199_254_740_991
# The deepest nesting of arrays and objects that is read. Python's own recursion limit would
# otherwise decide, and decide differently from the other runtimes.
MAX_DEPTH = 64

EXIT_VERIFIED, EXIT_INVALID, EXIT_USAGE, EXIT_NO_TRUST, EXIT_COMPROMISED = 0, 1, 2, 5, 6

# --- RFC 8032 Ed25519 verification -------------------------------------------------------------
P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, P - 2, P)


D = -121665 * _inv(121666) % P
I = pow(2, (P - 1) // 4, P)


def _xrecover(y):
    xx = (y * y - 1) * _inv(D * y * y + 1)
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


BY = 4 * _inv(5)
B = [_xrecover(BY) % P, BY % P]


def _edwards(a, b):
    x1, y1 = a
    x2, y2 = b
    k = D * x1 * x2 * y1 * y2
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + k)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - k)
    return [x3 % P, y3 % P]


def _ext_add(p, q):
    """Unified addition in extended coordinates (X, Y, Z, T), RFC 8032 section 5.1.4: no inversion."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _scalarmult(point, e):
    """[e]point, as an affine [x, y]: double-and-add in extended coordinates, one inversion at the end."""
    result = (0, 1, 1, 0)
    addend = (point[0], point[1], 1, point[0] * point[1] % P)
    while e > 0:
        if e & 1:
            result = _ext_add(result, addend)
        addend = _ext_add(addend, addend)
        e >>= 1
    zi = _inv(result[2])
    return [result[0] * zi % P, result[1] * zi % P]


def _on_curve(point):
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def _decode_point(raw):
    """Decode a point as RFC 8032 section 5.1.3 requires, and no more leniently. Raises ValueError,
    beginning with the refusal's identifier, for: y >= p (`ed25519_non_canonical`), x = 0 with the
    sign bit set (`ed25519_non_canonical`), and no point on the curve for that y
    (`ed25519_not_on_curve`). The verdict is the same for all of them (see ed25519_verify)."""
    n = int.from_bytes(raw, "little")
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("ed25519_non_canonical: y >= p")
    x = _xrecover(y)
    point = [x, y]
    if not _on_curve(point):
        raise ValueError("ed25519_not_on_curve")
    if x == 0 and sign == 1:
        raise ValueError("ed25519_non_canonical: x = 0 with the sign bit set")
    if x & 1 != sign:
        point[0] = P - x
    return point


def _small_order(point):
    """True when [8]P is the identity: the point lies in the torsion subgroup of order 8. Decided by
    arithmetic (three doublings), never by a list of encodings."""
    for _ in range(3):
        point = _edwards(point, point)
    return point == [0, 1]


def _prime_order(point):
    """True when [L]P is the identity: P lies in the prime-order subgroup (no torsion component)."""
    return _scalarmult(point, Q) == [0, 1]


def _refusal(signature, public_key):
    """The identifier of the first reason `signature` / `public_key` is refused before the equation
    is computed, or None. A signature that is not 64 bytes or a key that is not 32 is refused as
    non-canonical, never raised. The identifiers:

      ed25519_non_canonical  A or R is not a canonical encoding (y >= p; x = 0 with the sign bit
                             set), or S >= L
      ed25519_not_on_curve   A or R is not a point
      ed25519_small_order    A or R is of small order: [8]P is the identity (decided by
                             arithmetic, never by a list of encodings)
      ed25519_mixed_order    A is not in the prime-order subgroup: [L]A is not the identity (A is
                             a multiple of B plus a point of small order). Such a key is refused
                             because implementations that reduce h modulo L and ones that do not
                             can otherwise disagree about the same signature, depending on h mod 8.
    """
    if len(signature) != 64 or len(public_key) != 32:
        return "ed25519_non_canonical"
    try:
        r = _decode_point(signature[:32])
        a = _decode_point(public_key)
    except ValueError as refusal:
        return str(refusal).split(":")[0]
    if _small_order(a) or _small_order(r):
        return "ed25519_small_order"
    if not _prime_order(a):
        return "ed25519_mixed_order"
    if int.from_bytes(signature[32:], "little") >= Q:
        return "ed25519_non_canonical"
    return None


def ed25519_verify(signature, message, public_key):
    """True when `signature` is a valid Ed25519 signature over `message` under `public_key`.

    Refuses, with False and before the equation, whatever `_refusal` names: a non-canonical
    encoding of A or R, A of small order (under the identity key every R = [S]B verifies for every
    message), R of small order, S >= L, A not in the prime-order subgroup. The verdict for all of
    them is `signature_invalid`.
    """
    if len(signature) != 64 or len(public_key) != 32:
        return False
    if _refusal(signature, public_key) is not None:
        return False
    r = _decode_point(signature[:32])
    a = _decode_point(public_key)
    s = int.from_bytes(signature[32:], "little")
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little")
    return _scalarmult(B, s) == _edwards(r, _scalarmult(a, h))


# --- verdicts ------------------------------------------------------------------------------------
# Order, and the whole of it, is VERDICTS.md's "the order the checks run in". Every trust question
# (exit 5) but the signing window precedes every accusation (exit 1), because an accusation requires
# standing. The compromised verdict (6) and the signing-window check come after the signature check,
# so only a receipt whose signature verified reaches them.
STATUSES = ("example", "active", "retired", "compromised")
ENVELOPE = ("signature", "key_id", "signed_payload", "receipt_hash")
IGNORED = ("public_key",)
TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def member(obj, name):
    """`obj[name]` when `obj` is a JSON object, and None for anything else (a list, a string, a
    number, null, a missing member). Every read of a named member of the receipt, the registry, a
    registry entry or the signed bytes goes through here, so a value of the wrong shape is an absent
    value and meets the same typed refusal an absent value meets. (The displayed-field check walks
    the receipt's own members, of two values already known to be objects; the note on exit 0 asks
    only whether the signed bytes, already known to be an object, carry sequence and
    previous_hash. The log checkpoint's inputs are not read through here: there a member written as
    null is present, as THE LOG CHECKPOINT CHECKS below say.)"""
    return obj.get(name) if isinstance(obj, dict) else None


def shown(value):
    """A value for a message: itself when it is text, otherwise a fixed phrase (never a repr of
    something the registry or the receipt chose the shape of)."""
    return value if isinstance(value, str) else "an unstated instant"


_SURROGATE = re.compile("[\ud800-\udfff]")


def _too_deep(text):
    """True when arrays and objects nest more than MAX_DEPTH deep, outside strings.

    ONE pass over the characters, with two flags: inside a string, and after a backslash inside a
    string. The time is linear in the length of the text whatever the text is; in particular a
    string that never ends is walked once, to the end of the text. A document that is not JSON may
    be counted wrongly here; it is then refused by the parser all the same."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "[" or char == "{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif char == "]" or char == "}":
            depth -= 1
    return False


def _object(pairs):
    seen = {}
    for name, value in pairs:
        if name in seen:
            raise ValueError("an object repeats the member name %r" % name)
        seen[name] = value
    return seen


def _constant(name):
    raise ValueError("%s is not a JSON number" % name)


def _integer(text):
    # 2^53-1 has 16 digits: a longer text is outside the range, and is never converted
    if len(text.lstrip("-")) > 16 or not -MAX_INTEGER <= int(text) <= MAX_INTEGER:
        raise ValueError("an integer outside +-(2^53-1)")
    return int(text)


def _float(text):
    # A negative zero written with an exponent and no fraction (`-0e5`). This reader keeps the
    # sign (-0.0); Erlang's reader, under verify_receipt.exs and the issuing system, drops it
    # (0.0). A text that two runtimes read to two values is not read. Written with a fraction
    # (`-0.0`, `-0.0e5`) every reader keeps the sign, and it is read.
    if text[:2] == "-0" and text[2:3] in ("e", "E"):
        raise ValueError("a negative zero written with an exponent and no fraction (%s)" % text)
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError("a number beyond the range of a double")
    return value


def parse_json(text):
    """The JSON value in `text`, or ValueError. Stricter than `json.loads` in exactly the ways
    verify_receipt.exs and the issuing system are: NaN, Infinity and numbers beyond a double are
    refused, and so is a negative zero written with an exponent and no fraction (`-0e5`: the two
    runtimes read it to two values); an object that repeats a member name is refused, at every
    depth, the names compared
    after their escapes are decoded (one JSON reader keeps the first occurrence and another the
    last, so a repeated name is two documents in one); an integer outside +-(2^53-1) is refused; a string holding an unpaired surrogate is
    refused; and nesting deeper than MAX_DEPTH is refused. The input files AND the signed bytes are
    read through here: there is one rule and no exception to it."""
    if _too_deep(text):
        raise ValueError("nested more than %d levels deep" % MAX_DEPTH)
    value = json.loads(
        text,
        object_pairs_hook=_object,
        parse_constant=_constant,
        parse_int=_integer,
        parse_float=_float,
    )
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _SURROGATE.search(item):
                raise ValueError("a string holds an unpaired surrogate")
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for name, inner in item.items():
                if _SURROGATE.search(name):
                    raise ValueError("a member name holds an unpaired surrogate")
                stack.append(inner)
    return value


def read_json(path):
    # a bounded read: a file larger than the bound is never taken into memory whole
    with open(path, "rb") as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("%s is larger than %d bytes" % (path, MAX_INPUT_BYTES))
    return parse_json(raw.decode("utf-8"))


def die(code, message, stream=sys.stderr, verdict_code=None):
    # stdout first: the public_key note is block-buffered on a pipe and would otherwise land
    # AFTER the verdict when a caller merges the streams
    sys.stdout.flush()
    if verdict_code is not None:
        message = message + "\n\nverdict_code: " + verdict_code
    print(message, file=stream)
    stream.flush()
    sys.exit(code)


# Base64 as verify_receipt.exs and the issuing system read it: groups of four characters of the
# standard alphabet, the last group padded with `=` to four, and nothing else. Python's decoder
# alone also takes a full group followed by stray `=`; the form is checked here, so that decoder
# does not decide. And CANONICAL: the text must be what encoding its bytes gives back, so the
# unused low bits of the last character are zero. A decoder drops those bits, so without this one
# signature or key has up to 16 spellings that read to the same bytes; a text that is not the
# encoding of its bytes has no bytes (VERDICTS.md, the reading rule).
_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\Z")


def b64(value):
    if not isinstance(value, str) or not _BASE64.match(value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        return None
    return raw if base64.b64encode(raw).decode("ascii") == value else None


def timestamp(value):
    """The instant, as a comparable tuple, or None when the form is not the accepted one.

    Only `YYYY-MM-DDTHH:MM:SSZ` is accepted. A verifier that accepts two spellings of an instant is
    a verifier whose two implementations eventually disagree about one of them, and the disagreement
    surfaces first on a real receipt rather than in the corpus. Not coerced, not guessed: refused.

    The form alone is not enough: the text must also be a real instant of the proleptic Gregorian
    calendar. Month 01 to 12, a day that month has in that year (year 0000 is a leap year), hour 00
    to 23, minute and second 00 to 59; there is no leap second and no 24:00:00. `2026-02-30` has
    the form, and comparing it as text would place it between two real days. The arithmetic is
    written out, the same in verify_receipt.exs, so no library decides.
    """
    if not isinstance(value, str) or not TS.match(value):
        return None
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    hour, minute, second = int(value[11:13]), int(value[14:16]), int(value[17:19])
    if month < 1 or month > 12 or hour > 23 or minute > 59 or second > 59:
        return None
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]
    if day < 1 or day > days:
        return None
    return (value[0:4], value[5:7], value[8:10], value[11:13], value[14:16], value[17:19])


# THE REGISTRY IS ONE TRUST ROOT (the header): the length of a public key by its algorithm (THE KEY FILE FORM has
# already refused any other algorithm)
KEY_BYTES = {"ed25519": 32, "mldsa87": 2592}


def entry_form_fault(item):
    """None when a registry entry passes its own form, else what fails, in words: an object; a key_id that is text; a
    public_key that is canonical base64 of its algorithm's length; a public_key_fingerprint that is the lowercase hex
    SHA-256 of those bytes; a valid_from that is an instant, and a valid_to that is null (or absent) or an instant."""
    if not isinstance(item, dict):
        return "is not an object"
    if not isinstance(member(item, "key_id"), str):
        return "has no key_id that is text"
    raw = b64(member(item, "public_key"))
    if raw is None or len(raw) != KEY_BYTES.get(member(item, "algorithm"), -1):
        return "has no public_key that is canonical base64 of its algorithm's length"
    if member(item, "public_key_fingerprint") != hashlib.sha256(raw).hexdigest():
        return "does not hash to its own public_key_fingerprint"
    if timestamp(member(item, "valid_from")) is None:
        return "has no usable valid_from"
    if member(item, "valid_to") is not None and timestamp(member(item, "valid_to")) is None:
        return "has an unreadable valid_to"
    return None


def shown_id(item):
    """An entry's key_id for a message: escaped, at most 128 characters, or a fixed phrase."""
    key_id = member(item, "key_id")
    return repr(key_id)[:128] if isinstance(key_id, str) else "none that is text"


def carries_cosignature(receipt):
    """True when the receipt carries a co-signature beside its envelope: a member cosignature that is an object whose
    signature, key_id, signed_payload and receipt_hash are text. Any other value (null, empty, a list, a number, an
    object without those four texts) is no co-signature."""
    cosignature = member(receipt, "cosignature")
    return isinstance(cosignature, dict) and all(isinstance(member(cosignature, name), str) for name in ENVELOPE)


def tagged(value):
    """Type-tagged form, so equality never merges an int with a float or a bool with 1.

    VERDICTS.md's canonical encoding never merges integers and floats; Python's `==` does, and
    `True == 1` as well. Comparing untagged would make a contradiction invisible on exactly the
    values an adversary would choose. A float is compared by its exact value AND its sign, so
    `-0.0` displayed over a signed `0.0` is a contradiction (`==` calls them equal).
    """
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        return ("float", value.hex())
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, list):
        return ("list", [tagged(v) for v in value])
    if isinstance(value, dict):
        return ("object", sorted((k, tagged(v)) for k, v in value.items()))
    return ("other", repr(value))


# --- WHAT A PASS SAYS: one text in verify_receipt.py, bin/lab-verify, verify_offline.py and verify_chain.py ---
# A pass is a statement about bytes and a key, and PASS_LINE says so after the verdict. A deadline the signed bytes
# carry is reported as what the record says, never compared with a clock, for two kinds of record and no other. The
# kind is read from the signed bytes (window_kind): a decision that allowed carries the verdict "allow" in its
# metadata (WINDOW_DECISION: its deadline is exec_not_after, or not_after when that is absent, and its start is
# decided_at); a statement is a record whose signed receipt_type is WINDOW_STATEMENT_TYPE and whose metadata carries
# no verdict member and carries exp (WINDOW_STATEMENT: its deadline is exp, its start nbf). Every other record has no
# window: a verdict that is not "allow" allowed nothing, a record of another kind that signs exp and no verdict is no
# statement, and a record with no verdict and no exp is neither kind (a caller grant signs not_after, the day the
# grant ends, which is no deadline for an execution). With an instant given (--at), that instant is compared with the signed values as text, which is
# chronological order for the one accepted form: the window is open from its start (a record that signs none has
# only its end compared) up to, and not at, its end. A member that is present and is not an instant of the accepted
# form is said so and is never compared. No exit depends on any of it.
PASS_LINE = (
    "A pass shows these bytes were signed under the key you supplied. It is not permission to act. "
    "Whether an action may run is decided by the issuing system when it runs."
)
# each kind: (the sentence its deadline is reported in, the members read as its end, the members read as its start)
WINDOW_DECISION = ("This decision allowed execution until %s.", ("exec_not_after", "not_after"), ("decided_at",))
WINDOW_STATEMENT = ("This statement was valid until %s.", ("exp",), ("nbf",))
# the signed receipt_type of a statement record, the only kind whose exp is reported
WINDOW_STATEMENT_TYPE = "requisition.lab.statement.v0"
WINDOW_INSTANT_SHAPE = "dddd-dd-ddTdd:dd:ddZ"


def window_instant(value):
    """True for exactly YYYY-MM-DDTHH:MM:SSZ (ASCII digits) that is a real instant of the proleptic Gregorian
    calendar: month 01 to 12, a day that month has in that year, hour 00 to 23, minute and second 00 to 59."""
    if not (isinstance(value, str) and len(value) == 20
            and all((c in "0123456789") if m == "d" else c == m for c, m in zip(value, WINDOW_INSTANT_SHAPE))):
        return False
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    if month < 1 or month > 12 or int(value[11:13]) > 23 or int(value[14:16]) > 59 or int(value[17:19]) > 59:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return 1 <= day <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


def window_kind(signed, metadata):
    """WINDOW_DECISION, WINDOW_STATEMENT or None: the kind of record a deadline is reported for. A signed verdict
    decides alone: a record that carries one is a decision, and it allowed only when the verdict is the text
    "allow". A record that carries none is a statement when its signed receipt_type is WINDOW_STATEMENT_TYPE and it
    carries exp, and is neither kind otherwise."""
    if "verdict" in metadata:
        return WINDOW_DECISION if metadata["verdict"] == "allow" else None
    if signed.get("receipt_type") != WINDOW_STATEMENT_TYPE:
        return None
    return WINDOW_STATEMENT if "exp" in metadata else None


def window_lines(signed, at=None):
    """The lines about the record's window that follow PASS_LINE; `at` is None or an accepted instant."""
    if not isinstance(signed, dict):
        signed = {}
    metadata = signed.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    sentence, end_names, start_names = window_kind(signed, metadata) or (None, (), ())
    end_name = next((name for name in end_names if name in metadata), None)
    if end_name is None:
        return [] if at is None else ["No time was compared: this record carries no execution window."]
    end = metadata[end_name]
    if not window_instant(end):
        return [
            "The signed %s is not a readable instant, so no deadline is reported." % end_name,
            "No time was compared." if at is None
            else "No time was compared: the signed %s is not a readable instant." % end_name,
        ]
    lines = [sentence % end]
    if at is None:
        return lines + ["No time was compared."]
    start_name = next((name for name in start_names if name in metadata), None)
    if start_name is None:
        if at < end:
            return lines + ["At %s the window was open (until %s; the record signs no start, so none was compared)." % (at, end)]
        return lines + ["At %s the window was closed (it ended at %s)." % (at, end)]
    start = metadata[start_name]
    if not window_instant(start):
        return lines + ["No time was compared: the signed %s is not a readable instant." % start_name]
    if at < start:
        return lines + ["At %s the window was closed (it opened at %s)." % (at, start)]
    if at >= end:
        return lines + ["At %s the window was closed (it ended at %s)." % (at, end)]
    return lines + ["At %s the window was open (from %s, until %s)." % (at, start, end)]
# --- end of WHAT A PASS SAYS ---


# --- THE LOG CHECKPOINT CHECKS (CHECKPOINTS.md, beside this file) --------------------------------
# Run only when --checkpoint is given, and only after the receipt itself VERIFIED (exit 0): an
# answer about the log needs a receipt whose signature checked out. Three checks, in this order:
#
#   (1) INCLUSION. The relying party's witness policy (--witness-policy, its own file; the format of
#       C2SP tlog-witness policies: "log <vkey>", "witness <name> <vkey>", "group <name> <N|any|all>
#       <member>...", "quorum <name|none>") names the log key and the witnesses. The checkpoint
#       (--checkpoint, a C2SP signed note) must carry a verifying line of every log key, under the
#       note's own origin, and cosignatures (C2SP tlog-cosignature, Ed25519 type 0x04) that meet the
#       policy's quorum. The receipt's leaf, "requisition.lab.log.leaf.v1\n" || u32be(|P|) || P ||
#       u16be(|S|) || S || u16be(|C|) || C (P the signed bytes, S the signature, C the co-signature,
#       empty when absent), must be included under the checkpoint's SHA-256 root by the RFC 9162
#       inclusion proof given (--inclusion-proof).
#   (2) CONSISTENCY and (3) NOT OLDER THAN THE HELD SIZE. The relying party passes the largest tree
#       size it already holds and that tree's root (--held-size and --held-root, or a held-state
#       file it keeps, --held-state). A checkpoint smaller than that is refused
#       (checkpoint_older_than_held); one of that size with another root is refused
#       (checkpoint_split_view_at_held_size); a larger one needs an RFC 9162 consistency proof from
#       the held tree (--consistency-proof) that verifies. This proves membership and append-only
#       growth between the trees the relying party holds and the checkpoint given, no more: that
#       no larger tree exists is not something a checkpoint can show.
#
# A key change of the log is followed only through the log's own signed key-transition record
# (--key-transition): the old key, named in the policy, endorses the new one at a point (a size and
# a root). When the held size is below that point, two RFC 9162 consistency proofs are required: from
# the held tree to the endorsed point's tree, against the endorsed root (--held-to-transition-proof),
# and from that point to the checkpoint (--consistency-proof). Without the first the checkpoint is
# refused (checkpoint_consistency_unproven): the endorsement alone does not show that the endorsed
# tree extends the tree the relying party holds. When the held size IS that point, the endorsed root
# must be the held root (else checkpoint_split_view_at_held_size). Every refusal exits 5
# (TRUST NOT ESTABLISHED): the receipt's signature checked out, and what is not established is the
# log's account of it. A witness key of type 0x06 (ML-DSA-44) is refused by name: ML-DSA is outside
# the primitives this file computes (THE RULE THIS FILE BOUNDS, above).
#
# LOG VERSION 1 (CHECKPOINTS.md, "Log version 1"; the record format specification, section 8.6). A checkpoint whose
# root line is the base64 of 48 bytes is one of log version 1: three lines (origin, size, the root of the log's SHA-384
# tree over the same leaves), signed by a log key of type 0xff || "requisition.lab.log.checkpoint.v1/mldsa87" (an
# ML-DSA-87 key; the signature is checked by the vendored file, THE RULE THIS FILE BOUNDS, exception 1). Against it
# the log keys whose line the checkpoint has to carry are the policy's keys of version 1, the proofs and the held root
# are those of the SHA-384 tree (a proof's hash is sha384), and a key change is the log's object of eight members
# (type requisition.lab.log.key_transition.v1) that the old key endorsed AND the new key confirmed, both over 0x00 ||
# "requisition.lab.log.key_transition.v1\n" || origin \n || size \n || base64 SHA-384 root \n || hex SHA-384 of the
# previous key \n || hex SHA-384 of the new key \n. Against a checkpoint of version 0 nothing changes: the policy's
# keys of version 0 (Ed25519, type 0x01) and the SHA-256 tree. A held root of the other tree's length is a usage error.
#
# Presence is the flag's and the member's, never the value's: a file given to a flag is given whatever
# JSON value it holds (false, null, 0, "" or [] is judged as a proof or a key-transition record of the
# wrong form), and a member written as null is present (a proof's hash is absent or "sha256"; its
# leaf_hash, where written, must be the receipt's leaf hash; the receipt's cosignature, where written,
# is a text or an object whose member signature is that text).

CHECKPOINT_FLAGS = ("--checkpoint", "--inclusion-proof", "--witness-policy", "--held-size", "--held-root",
                    "--consistency-proof", "--key-transition", "--held-state", "--held-to-transition-proof")
CHECKPOINT_LEAF_TAG = b"requisition.lab.log.leaf.v1\n"
CHECKPOINT_TRANSITION_TYPE = "requisition.lab.log.key_transition.v0"
CHECKPOINT_V1_TYPE = b"\xff" + b"requisition.lab.log.checkpoint.v1/mldsa87"
CHECKPOINT_TRANSITION_V1_TYPE = "requisition.lab.log.key_transition.v1"
CHECKPOINT_TRANSITION_V1_MEMBERS = sorted(["type", "origin", "previous_checkpoint_size", "previous_checkpoint_root_sha384",
                                           "previous_public_key", "new_public_key", "endorsement", "confirmation"])
# the tree of each log version: its hash, the length of a root, and the name a proof gives it
CHECKPOINT_TREES = {"sha256": (32, "SHA-256"), "sha384": (48, "SHA-384")}
# the kind of the log keys of each log version
CHECKPOINT_LOG_KINDS = {"sha256": "ed25519", "sha384": "mldsa87_v1"}
_CHECKPOINT_DECIMAL = re.compile(r"(0|[1-9][0-9]{0,17})\Z")
_CHECKPOINT_THRESHOLD = re.compile(r"[1-9][0-9]{0,17}\Z")
_CHECKPOINT_HEX4 = re.compile(r"[0-9a-f]{8}\Z")


class CheckpointRefused(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class CheckpointUsage(Exception):
    pass


def _cp_b64(value):
    """Canonical base64 only: the text must be what encoding its bytes gives back (b64, the one reader)."""
    return b64(value)


def _cp_hash(data, tree="sha256"):
    return hashlib.new(tree, data).digest()


def _cp_node(left, right, tree="sha256"):
    return _cp_hash(b"\x01" + left + right, tree)


def checkpoint_key_id(name, key_type, public):
    """C2SP signed-note's key ID: SHA-256(name || 0x0A || type || public key)[:4]."""
    return _cp_hash(name.encode("utf-8") + b"\n" + key_type + public)[:4]


def checkpoint_vkey(text):
    """A C2SP vkey <name>+<hex key id>+<base64(type || public key)>, as a dict, or None."""
    parts = text.split("+", 2)
    if len(parts) != 3 or parts[0] == "" or not _CHECKPOINT_HEX4.match(parts[1]):
        return None
    blob = _cp_b64(parts[2])
    if blob is None:
        return None
    key_type = blob[:1]
    if blob[:1] == b"\x01" and len(blob) == 33:
        kind = "ed25519"
    elif blob[:1] == b"\x04" and len(blob) == 33:
        kind = "cosig_ed25519"
    elif blob[:1] == b"\x06" and len(blob) == 1313:
        kind = "cosig_mldsa44"
    elif blob.startswith(CHECKPOINT_V1_TYPE) and len(blob) == len(CHECKPOINT_V1_TYPE) + MLDSA87_PUBLIC_BYTES:
        kind, key_type = "mldsa87_v1", CHECKPOINT_V1_TYPE
    else:
        return None
    name, key_id, public = parts[0], bytes.fromhex(parts[1]), blob[len(key_type):]
    if checkpoint_key_id(name, key_type, public) != key_id:
        return None
    return {"name": name, "id": key_id, "kind": kind, "public": public}


def checkpoint_policy(raw):
    """The relying party's witness policy, read as the lab reads one (its WitnessPolicy, verify
    mode), and requiring at least one log line. CheckpointUsage on a policy that does not read;
    CheckpointRefused (checkpoint_algorithm_unsupported) on a witness this file cannot check.

    THE POLICY READING RULE (CHECKPOINTS.md, "The witness policy"; the same text in verify_receipt.exs): every byte
    is printable ASCII (0x20 to 0x7E) or LF (0x0A), else the policy is not read, whatever the byte (a tab, a CR, any
    other space, a letter outside ASCII, in a name or in a comment). Lines are split on LF; a comment starts at a
    line's first `#`; fields are split on the space U+0020 alone, empty fields dropped.

    ONE KEY, ONE COMPONENT. A line has exactly its kind's fields (log 2, witness 3, quorum 2, group 4 or more); a
    group names a member once; no two log or witness lines carry the same raw public key (the bytes after the key
    type), whatever their names or key types; no component is named `none` (the word `quorum none` uses); and the
    quorum reaches each witness by one path (checkpoint_one_path: a refusal, checkpoint_witness_reached_twice). So a
    quorum is counted over distinct keys under distinct names, and one cosignature never meets two of its places."""
    if any(byte != 0x0A and not 0x20 <= byte <= 0x7E for byte in raw):
        raise CheckpointUsage("the witness policy holds a byte that is neither printable ASCII nor LF")
    text = raw.decode("ascii")
    logs, witnesses, components, quorum, publics = [], [], {}, None, set()

    def distinct(key, number):
        if key["public"] in publics:
            raise CheckpointUsage("the witness policy, line %d: a public key another log or witness line "
                                  "carries" % number)
        publics.add(key["public"])

    def named(name, number):
        if name in components:
            raise CheckpointUsage("the witness policy, line %d: the name %r is taken" % (number, name))
        if name == "none":
            raise CheckpointUsage("the witness policy, line %d: no component may be named none" % number)

    for number, line in enumerate(text.split("\n"), 1):
        fields = [field for field in line.split("#", 1)[0].split(" ") if field]
        if not fields:
            continue
        word = fields[0]
        if word == "log" and len(fields) == 2:
            key = checkpoint_vkey(fields[1])
            if key is None or key["kind"] not in ("ed25519", "mldsa87_v1"):
                raise CheckpointUsage("the witness policy, line %d: not a log vkey of log version 0 (Ed25519) or 1 "
                                      "(ML-DSA-87)" % number)
            distinct(key, number)
            logs.append(key)
        elif word == "witness" and len(fields) == 3:
            named(fields[1], number)
            key = checkpoint_vkey(fields[2])
            if key is None or key["kind"] not in ("cosig_ed25519", "cosig_mldsa44"):
                raise CheckpointUsage("the witness policy, line %d: not a witness cosigner vkey" % number)
            distinct(key, number)
            components[fields[1]] = ("witness", key)
            witnesses.append(key)
        elif word == "group" and len(fields) >= 4:
            name, threshold, members = fields[1], fields[2], fields[3:]
            named(name, number)
            if len(set(members)) != len(members):
                raise CheckpointUsage("the witness policy, line %d: a group names a member twice" % number)
            if threshold == "any":
                count = 1
            elif threshold == "all":
                count = len(members)
            elif _CHECKPOINT_THRESHOLD.match(threshold) and 1 <= int(threshold) <= len(members):
                count = int(threshold)
            else:
                raise CheckpointUsage("the witness policy, line %d: the threshold %r" % (number, threshold))
            if any(member not in components for member in members):
                raise CheckpointUsage("the witness policy, line %d: a member is not defined above it" % number)
            components[name] = ("group", count, members)
        elif word == "quorum" and len(fields) == 2:
            if quorum is not None:
                raise CheckpointUsage("the witness policy, line %d: a second quorum line" % number)
            quorum = fields[1]
        else:
            raise CheckpointUsage("the witness policy, line %d: not a policy line" % number)
    if quorum is None:
        raise CheckpointUsage("the witness policy has no quorum line")
    if quorum != "none" and quorum not in components:
        raise CheckpointUsage("the witness policy's quorum %r is not defined" % quorum)
    if not logs:
        raise CheckpointUsage("the witness policy has no log line: the log key is the relying party's to name")
    checkpoint_one_path(components, quorum)
    unsupported = [key["name"] for key in witnesses if key["kind"] == "cosig_mldsa44"]
    if unsupported:
        raise CheckpointRefused(
            "checkpoint_algorithm_unsupported",
            "the witness policy names ML-DSA-44 (type 0x06) witness key(s) %s; this verifier computes Ed25519 only"
            % ", ".join(sorted(unsupported)))
    return {"logs": logs, "witnesses": witnesses, "components": components, "quorum": quorum}


def checkpoint_one_path(components, quorum):
    """ONE PATH PER WITNESS (C1): CheckpointRefused (checkpoint_witness_reached_twice) when the quorum reaches one
    witness by more than one path: a group and the witness under one parent, two groups naming one witness, a group
    named by two groups, at any depth. Each witness of a quorum then stands for one place in it, and one cosignature
    never meets two. A component the quorum does not reach is not walked. The walk stops at the first witness reached
    again, so no component is expanded more than twice."""
    if quorum == "none":
        return
    seen, stack = set(), [quorum]
    while stack:
        name = stack.pop()
        component = components[name]
        if component[0] == "group":
            stack.extend(reversed(component[2]))
        elif name in seen:
            raise CheckpointRefused(
                "checkpoint_witness_reached_twice",
                "the witness policy reaches the witness %r from its quorum %r by more than one path; each witness "
                "is one place in a quorum" % (name, quorum))
        else:
            seen.add(name)


def checkpoint_note(raw):
    """A C2SP signed note carrying a checkpoint: (text, origin, size, root, [(name, raw)], tree). The tree is the log
    version's: sha256 for a root of 32 bytes (version 0, its text three lines or more), sha384 for a root of 48 bytes
    (version 1, its text exactly three lines)."""
    try:
        note = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CheckpointRefused("checkpoint_note_malformed", "the checkpoint is not UTF-8")
    if any(ord(ch) < 0x20 and ch != "\n" for ch in note) or "\x7f" in note:
        raise CheckpointRefused("checkpoint_note_malformed", "the checkpoint carries a control character")
    split = note.rfind("\n\n")
    if split < 0 or not note.endswith("\n"):
        raise CheckpointRefused("checkpoint_note_malformed", "no blank line between the text and the signatures")
    text, block = note[: split + 1], note[split + 2:]
    lines = block.split("\n")[:-1]
    if not lines or len(lines) > 16:
        raise CheckpointRefused("checkpoint_note_malformed", "%d signature lines (1 to 16)" % len(lines))
    signatures, seen = [], set()
    for line in lines:
        parts = line[2:].split(" ") if line.startswith("— ") else []
        signature = _cp_b64(parts[1]) if len(parts) == 2 and parts[0] != "" else None
        if signature is None or len(signature) < 5:
            raise CheckpointRefused("checkpoint_note_malformed", "a signature line is not '— <name> <base64>'")
        if (parts[0], signature[:4]) in seen:
            raise CheckpointRefused("checkpoint_note_malformed", "two signature lines of one name and key")
        seen.add((parts[0], signature[:4]))
        signatures.append((parts[0], signature))
    rows = text[:-1].split("\n")
    if len(rows) < 3 or "" in rows or not _CHECKPOINT_DECIMAL.match(rows[1]):
        raise CheckpointRefused("checkpoint_note_malformed", "the text is not origin, decimal size, root")
    root = _cp_b64(rows[2])
    if root is None or len(root) not in (32, 48):
        raise CheckpointRefused("checkpoint_note_malformed", "the root line is not a base64 SHA-256 or SHA-384 hash")
    if len(root) == 48 and len(rows) != 3:
        raise CheckpointRefused("checkpoint_note_malformed", "a checkpoint of log version 1 has exactly three lines")
    return {"text": text, "origin": rows[0], "size": int(rows[1]), "root": root, "signatures": signatures,
            "tree": "sha256" if len(root) == 32 else "sha384"}


def checkpoint_transition(record, origin, logs):
    """The new log key a key-transition record names, when its signed metadata carries the old key's
    endorsement and the old key is one of the policy's log keys: (old key, new key). The log's key change of log
    version 1 (an object whose type is requisition.lab.log.key_transition.v1) is read by checkpoint_transition_v1."""
    if isinstance(record, dict) and record.get("type") == CHECKPOINT_TRANSITION_V1_TYPE:
        return checkpoint_transition_v1(record, origin, logs)
    try:
        signed = parse_json(record["signed_payload"])
        meta = signed["metadata"]
        previous, new = _cp_b64(meta["previous_public_key"]), _cp_b64(meta["new_public_key"])
        endorsement = _cp_b64(meta["endorsement"])
        size, root = meta["previous_checkpoint_size"], meta["previous_checkpoint_root_sha256"]
        point = _cp_b64(root) if isinstance(root, str) else None
        usable = (signed["receipt_type"] == CHECKPOINT_TRANSITION_TYPE and meta["origin"] == origin
                  and None not in (previous, new, endorsement, point) and len(new) == 32 and len(point) == 32
                  and isinstance(size, int) and not isinstance(size, bool) and size >= 0)
    except (KeyError, TypeError, ValueError):
        usable = False
    if not usable:
        raise CheckpointRefused("checkpoint_transition_unendorsed",
                                "the key-transition record does not name this log's origin, both keys and an endorsement")
    old = [key for key in logs if key["public"] == previous and key["name"] == origin]
    message = (b"\x00" + ("%s\n%s\n%d\n%s\n" % (CHECKPOINT_TRANSITION_TYPE, origin, size, root)).encode("utf-8")
               + base64.b64encode(new) + b"\n")
    if not old or not ed25519_verify(endorsement, message, previous):
        raise CheckpointRefused("checkpoint_transition_unendorsed",
                                "the key change is not endorsed by a log key the witness policy names")
    return old[0], {"name": origin, "id": checkpoint_key_id(origin, b"\x01", new), "kind": "ed25519",
                    "public": new, "size": size, "root": point}


def checkpoint_transition_v1(record, origin, logs):
    """The new log key of a key change of log version 1: exactly its eight members, this origin, two different
    ML-DSA-87 keys, the old key's endorsement and the new key's confirmation both verifying over the message, the old
    key one of the policy's log keys of version 1 for this origin: (old key, new key)."""
    try:
        previous, new = _cp_b64(record["previous_public_key"]), _cp_b64(record["new_public_key"])
        endorsement, confirmation = _cp_b64(record["endorsement"]), _cp_b64(record["confirmation"])
        size, root = record["previous_checkpoint_size"], record["previous_checkpoint_root_sha384"]
        point = _cp_b64(root) if isinstance(root, str) else None
        usable = (sorted(record) == CHECKPOINT_TRANSITION_V1_MEMBERS and record["origin"] == origin
                  and None not in (previous, new, endorsement, confirmation, point)
                  and len(previous) == MLDSA87_PUBLIC_BYTES and len(new) == MLDSA87_PUBLIC_BYTES and previous != new
                  and len(point) == 48 and isinstance(size, int) and not isinstance(size, bool) and size >= 0)
    except (KeyError, TypeError, ValueError):
        usable = False
    if not usable:
        raise CheckpointRefused("checkpoint_transition_unendorsed",
                                "the key change of log version 1 does not name this log's origin, two keys and both "
                                "signatures")
    message = (b"\x00" + ("%s\n%s\n%d\n%s\n%s\n%s\n" % (
        CHECKPOINT_TRANSITION_V1_TYPE, origin, size, root, hashlib.sha384(previous).hexdigest(),
        hashlib.sha384(new).hexdigest())).encode("utf-8"))
    old = [key for key in logs if key["kind"] == "mldsa87_v1" and key["public"] == previous and key["name"] == origin]
    if not old or not mldsa87_verify(endorsement, message, previous):
        raise CheckpointRefused("checkpoint_transition_unendorsed",
                                "the key change is not endorsed by a log key of log version 1 the witness policy names")
    if not mldsa87_verify(confirmation, message, new):
        raise CheckpointRefused("checkpoint_transition_unendorsed",
                                "the key change is not confirmed by the new key it names")
    return old[0], {"name": origin, "id": checkpoint_key_id(origin, CHECKPOINT_V1_TYPE, new), "kind": "mldsa87_v1",
                    "public": new, "size": size, "root": point}


def _cp_cosignature(key, text, raw):
    """A type 0x04 checkpoint cosignature (C2SP tlog-cosignature): key id || u64be time || Ed25519
    over "cosignature/v1\\ntime <t>\\n" || the note text."""
    if len(raw) != 4 + 8 + 64:
        return False
    time = int.from_bytes(raw[4:12], "big")
    if time > 2 ** 63 - 1:
        return False
    message = ("cosignature/v1\ntime %d\n" % time).encode("utf-8") + text.encode("utf-8")
    return ed25519_verify(raw[12:], message, key["public"])


def _cp_satisfied(policy, name, signers):
    component = policy["components"][name]
    if component[0] == "witness":
        return (component[1]["name"], component[1]["id"]) in signers
    return sum(1 for member in component[2] if _cp_satisfied(policy, member, signers)) >= component[1]


def checkpoint_cosigned(policy, note, logs):
    """The policy's judgement of the note, as the lab's WitnessPolicy.verify_cosigned makes it: every
    line of a known key verifies and at least one does; every log key carries the note's origin as its
    name and signed it; the cosigners meet the quorum. `logs` are the log keys that must have signed.
    The list of the cosigners (key dicts), in note order."""
    keys = logs + policy["witnesses"]
    verified = []
    for name, raw in note["signatures"]:
        key = next((k for k in keys if k["name"] == name and k["id"] == raw[:4]), None)
        if key is None:
            continue
        if key["kind"] == "ed25519":
            ok = ed25519_verify(raw[4:], note["text"].encode("utf-8"), key["public"])
        elif key["kind"] == "mldsa87_v1":
            ok = mldsa87_verify(raw[4:], note["text"].encode("utf-8"), key["public"])
        else:
            ok = _cp_cosignature(key, note["text"], raw)
        if not ok:
            raise CheckpointRefused("checkpoint_signature_invalid",
                                    "the line of %s (key %s) does not verify" % (name, raw[:4].hex()))
        verified.append(key)
    if not verified:
        raise CheckpointRefused("checkpoint_no_trusted_signature",
                                "no line of the checkpoint is by a key the witness policy names")
    if not logs:
        raise CheckpointRefused("checkpoint_no_trusted_signature",
                                "the witness policy names no log key of log version %d, the checkpoint's"
                                % (0 if note["tree"] == "sha256" else 1))
    if any(key["name"] != note["origin"] for key in logs):
        raise CheckpointRefused("checkpoint_origin_mismatch",
                                "the checkpoint is for origin %r, not the log the witness policy names" % note["origin"])
    if any(key not in verified for key in logs):
        raise CheckpointRefused("checkpoint_no_trusted_signature",
                                "the log key the witness policy names did not sign the checkpoint")
    cosigners = [key for key in verified if key["kind"] not in ("ed25519", "mldsa87_v1")]
    if policy["quorum"] != "none" and not _cp_satisfied(
            policy, policy["quorum"], {(key["name"], key["id"]) for key in cosigners}):
        raise CheckpointRefused("checkpoint_quorum_not_met",
                                "the witness quorum %r is not met; cosigned by: %s" % (
                                    policy["quorum"], ", ".join(key["name"] for key in cosigners) or "no witness"))
    return cosigners


def checkpoint_leaf(receipt):
    """The receipt's leaf in the lab's log, or CheckpointRefused (checkpoint_leaf_malformed)."""
    payload = receipt["signed_payload"].encode("utf-8")
    signature = _cp_b64(receipt["signature"])
    # the member cosignature: a text, or an object whose member signature is that text; a record file without
    # the member has none. A member written as null, or an object without signature, is present and neither.
    co = b""
    if "cosignature" in receipt:
        cosignature = receipt["cosignature"]
        if isinstance(cosignature, dict):
            cosignature = cosignature.get("signature")
        co = _cp_b64(cosignature)
    if signature is None or co is None or len(signature) >= 65536 or len(co) >= 65536:
        raise CheckpointRefused("checkpoint_leaf_malformed",
                                "the receipt's signature or co-signature is not canonical base64 under 65,536 bytes")
    return (CHECKPOINT_LEAF_TAG + len(payload).to_bytes(4, "big") + payload + len(signature).to_bytes(2, "big")
            + signature + len(co).to_bytes(2, "big") + co)


def _cp_proof(document, sizes, tree="sha256"):
    """The proof hashes of a proof document over `tree` and whose sizes are `sizes`: for the SHA-256 tree its hash is
    absent or sha256 (a null is neither), for the SHA-384 tree of log version 1 its hash is sha384."""
    length, label = CHECKPOINT_TREES[tree]
    if not isinstance(document, dict) or document.get("hash", "sha256") != tree:
        raise CheckpointRefused("checkpoint_proof_malformed", "a proof that is not an object over the %s tree" % label)
    for name, value in sizes.items():
        found = member(document, name)
        if not isinstance(found, int) or isinstance(found, bool) or found != value:
            raise CheckpointRefused("checkpoint_proof_malformed", "the proof's %s is %r, not %d" % (name, found, value))
    hashes = member(document, "proof")
    out = [_cp_b64(h) for h in hashes] if isinstance(hashes, list) else None
    if out is None or any(h is None or len(h) != length for h in out):
        raise CheckpointRefused("checkpoint_proof_malformed", "the proof is not a list of base64 %s hashes" % label)
    return out


def checkpoint_verify_inclusion(leaf_hash, index, size, proof, root, tree="sha256"):
    """RFC 9162 section 2.1.3.2, over `tree`."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _cp_node(p, r, tree)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _cp_node(r, p, tree)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def checkpoint_verify_consistency(first, second, proof, first_root, second_root, tree="sha256"):
    """RFC 9162 section 2.1.4.2, for 0 < first < second, over `tree`."""
    if not 0 < first < second or not proof:
        return False
    path = [first_root] + proof if first & (first - 1) == 0 else list(proof)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _cp_node(c, fr, tree), _cp_node(c, sr, tree)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _cp_node(sr, c, tree)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


def checkpoint_check(receipt, inputs):
    """The three checks over the inputs read by main (raw bytes and JSON values); the lines a pass
    prints, or CheckpointRefused / CheckpointUsage."""
    policy = checkpoint_policy(inputs["witness-policy"])
    note = checkpoint_note(inputs["checkpoint"])
    tree = note["tree"]
    held = inputs.get("held")
    if held is not None and len(held[1]) != CHECKPOINT_TREES[tree][0]:
        raise CheckpointUsage("the held root is not a %s root, the root of the checkpoint's tree (log version %d)"
                              % (CHECKPOINT_TREES[tree][1], 0 if tree == "sha256" else 1))
    # the log keys of the checkpoint's log version (the policy's keys of the other version sign another text)
    logs, lines, new = [key for key in policy["logs"] if key["kind"] == CHECKPOINT_LOG_KINDS[tree]], [], None
    if "key-transition" in inputs:
        old, new = checkpoint_transition(inputs["key-transition"], note["origin"], logs)
        logs = [new if key is old else key for key in logs]
        lines.append("key transition at size %d: the log key %s endorsed the key %s"
                     % (new["size"], old["id"].hex(), new["id"].hex()))
    cosigners = checkpoint_cosigned(policy, note, logs)
    lines = ["origin %s, size %d, root %s %s%s" % (note["origin"], note["size"], tree,
                                                   base64.b64encode(note["root"]).decode("ascii"),
                                                   "" if tree == "sha256" else " (log version 1)")] + lines
    lines += ["signed by the log key %s+%s" % (key["name"], key["id"].hex()) for key in logs]
    lines.append("witness quorum %s met; cosigned by %s" % (
        policy["quorum"], ", ".join("%s (key %s)" % (k["name"], k["id"].hex()) for k in cosigners) or "no witness"))
    document = inputs["inclusion-proof"]
    index = member(document, "leaf_index") if isinstance(document, dict) else None
    if not isinstance(index, int) or isinstance(index, bool):
        raise CheckpointRefused("checkpoint_proof_malformed", "the inclusion proof has no integer leaf_index")
    proof = _cp_proof(document, {"tree_size": note["size"]}, tree)
    leaf_hash = _cp_hash(b"\x00" + checkpoint_leaf(receipt), tree)
    # leaf_hash, where the member is written (null included), must be this receipt's leaf hash
    if "leaf_hash" in document and _cp_b64(document["leaf_hash"]) != leaf_hash:
        raise CheckpointRefused("checkpoint_inclusion_invalid", "the proof's leaf_hash is not this receipt's leaf")
    if not checkpoint_verify_inclusion(leaf_hash, index, note["size"], proof, note["root"], tree):
        raise CheckpointRefused("checkpoint_inclusion_invalid",
                                "the receipt is not leaf %d of the tree of size %d" % (index, note["size"]))
    lines.append("the receipt is leaf %d of %d (RFC 9162 inclusion proof, %s)"
                 % (index, note["size"], CHECKPOINT_TREES[tree][1]))
    if held is not None and held[2] is not None and held[2] != note["origin"]:
        raise CheckpointUsage("the held-state file is for the log %r, not %r" % (held[2], note["origin"]))
    if new is not None:
        # the new key signs only checkpoints at or after the point the old key endorsed it at, and at that point the
        # endorsed root; a held tree older than that point must be proven extended by the endorsed tree, and is then
        # checked from it
        if note["size"] < new["size"]:
            raise CheckpointRefused("checkpoint_before_transition",
                                    "the checkpoint's size %d is below the key transition's size %d"
                                    % (note["size"], new["size"]))
        if note["size"] == new["size"] and note["root"] != new["root"]:
            raise CheckpointRefused("checkpoint_transition_root_mismatch",
                                    "size %d: the checkpoint's root is not the root the key transition names" % new["size"])
        if held is not None and held[0] == new["size"] and held[1] != new["root"]:
            raise CheckpointRefused("checkpoint_split_view_at_held_size",
                                    "size %d: the root the key transition names is not the held root" % held[0])
        if held is not None and held[0] < new["size"]:
            if "held-to-transition-proof" not in inputs:
                raise CheckpointRefused("checkpoint_consistency_unproven",
                                        "the held size %d is below the key transition at size %d and no proof from "
                                        "the held tree to the transition point is given (--held-to-transition-proof)"
                                        % (held[0], new["size"]))
            proof = _cp_proof(inputs["held-to-transition-proof"], {"old": held[0], "new": new["size"]}, tree)
            if not checkpoint_verify_consistency(held[0], new["size"], proof, held[1], new["root"], tree):
                raise CheckpointRefused("checkpoint_consistency_invalid", "the tree the key transition names at size %d "
                                        "does not extend the held tree of size %d" % (new["size"], held[0]))
            lines.append("held size %d is below the key transition at size %d: the transition's tree extends the held "
                         "tree (RFC 9162 consistency proof %d -> %d, --held-to-transition-proof); the checkpoint is "
                         "compared with the transition's tree (--consistency-proof from size %d)"
                         % (held[0], new["size"], held[0], new["size"], new["size"]))
            held = (new["size"], new["root"], held[2])
    if held is None:
        lines.append("%s: a checkpoint older than a size the relying party holds is not refused"
                     % ("the held-state file is absent: nothing held" if "held-state" in inputs else "no held size given"))
    elif note["size"] < held[0]:
        raise CheckpointRefused("checkpoint_older_than_held", "the checkpoint's size %d is below the held size %d"
                                % (note["size"], held[0]))
    elif note["size"] == held[0]:
        if note["root"] != held[1]:
            raise CheckpointRefused("checkpoint_split_view_at_held_size",
                                    "size %d: the checkpoint's root is not the held root" % held[0])
        lines.append("not older than the held size %d: the same root" % held[0])
    else:
        if "consistency-proof" not in inputs:
            raise CheckpointRefused("checkpoint_consistency_unproven",
                                    "the checkpoint is larger than the held size %d and no consistency proof is given"
                                    % held[0])
        proof = _cp_proof(inputs["consistency-proof"], {"old": held[0], "new": note["size"]}, tree)
        if not checkpoint_verify_consistency(held[0], note["size"], proof, held[1], note["root"], tree):
            raise CheckpointRefused("checkpoint_consistency_invalid", "the tree of size %d does not extend the held "
                                    "tree of size %d" % (note["size"], held[0]))
        lines.append("not older than the held size %d: consistent with it (RFC 9162 consistency proof)" % held[0])
    lines.append("all checks held: inclusion, witness quorum, not older than the held size")
    return ["log checkpoint: " + line for line in lines], note


def checkpoint_state_text(note):
    """The held-state file's text for a checkpoint: its origin, size and root (SHA-256, or SHA-384 for log version
    1)."""
    return json.dumps({"origin": note["origin"], "root": base64.b64encode(note["root"]).decode("ascii"),
                       "size": note["size"]}, sort_keys=True) + "\n"


def checkpoint_held(opts):
    """The held (size, root, origin or None) the relying party gives, from --held-size and --held-root or from
    --held-state (absent file: None); CheckpointUsage otherwise."""
    if "held-state" in opts:
        if "held-size" in opts or "held-root" in opts:
            raise CheckpointUsage("--held-state and --held-size/--held-root are two sources of one thing; give one")
        try:
            state = read_json(opts["held-state"])
        except FileNotFoundError:
            return None
        except (OSError, ValueError, UnicodeDecodeError) as error:
            raise CheckpointUsage("the held-state file is not readable: %s" % error)
        size, root, origin = member(state, "size"), member(state, "root"), member(state, "origin")
        if not isinstance(origin, str) or not isinstance(size, int) or isinstance(size, bool):
            raise CheckpointUsage("the held-state file is not {\"origin\", \"root\", \"size\"}")
        size, root_text = str(size), root
    elif "held-size" in opts or "held-root" in opts:
        if "held-size" not in opts or "held-root" not in opts:
            raise CheckpointUsage("--held-size and --held-root go together")
        size, root_text, origin = opts["held-size"], opts["held-root"], None
    else:
        return None
    root = _cp_b64(root_text) if isinstance(root_text, str) else None
    if not _CHECKPOINT_DECIMAL.match(size) or int(size) < 1 or root is None or len(root) not in (32, 48):
        raise CheckpointUsage("a held size is a decimal of at least 1, and a held root a base64 SHA-256 or SHA-384 "
                              "hash")
    return int(size), root, origin


# --- HELD-STATE: one text in verify_receipt.py, bin/lab-verify and verify_offline.py (CHECKPOINTS.md, "The held-state
# file"). Only the outermost tool of a run writes the file, and only once its final verdict is a pass; an inner tool is
# never handed --write-held-state. The write never lowers the file and never happens in place: under an exclusive lock
# file <file>.lock (created, never waited on), the file is read again; it is replaced, by a temporary file in its own
# directory flushed, synced and renamed over it, only when it is still what this run read at its start and it is
# absent, or names the same origin with a smaller size. The temporary file is created new, never through a name that
# is there (O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600 at its creation, a random name): a link planted beside the file is
# never written through, and the write is then refused. A test passes HELD_STATE_HOOK through runpy's init_globals to
# act between this run's read and its write; in every other run it is None.
HELD_STATE_HOOK = globals().get("HELD_STATE_HOOK")


def write_held_state(path, text, origin, size, before, read):
    """Write `text`, the state of the checkpoint judged (`origin`, `size`), to the held-state file at `path`. `before`
    is the file's JSON value as this run read it at its start (None: absent); `read` reads it again. Returns the line
    that says what happened, or None when there is nothing to write; ValueError (a usage error) when the lock file
    exists or the write fails, in which case the file is as it was."""
    if HELD_STATE_HOOK is not None:
        HELD_STATE_HOOK(path)
    lock = path + ".lock"
    try:
        os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        raise ValueError("cannot write the held-state file: %s exists (another run, or a stale lock to remove)" % lock)
    except OSError as error:
        raise ValueError("cannot write the held-state file %s: %s" % (path, error))
    temporary = None  # set once this run has created it: only a file this run made is ever removed
    try:
        try:
            now = read(path)
        except FileNotFoundError:
            now = None
        except (OSError, ValueError):
            now = ()  # no longer readable: not what this run read, and not this run's to replace
        if now != before:
            return "log checkpoint: the held-state file changed during this run; not written"
        held_size = before.get("size") if isinstance(before, dict) else None
        if before is not None and not (before.get("origin") == origin and isinstance(held_size, int)
                                       and not isinstance(held_size, bool) and held_size < size):
            return None
        name = os.path.join(os.path.dirname(os.path.abspath(path)),
                            ".%s.%s.tmp" % (os.path.basename(path), os.urandom(8).hex()))
        descriptor = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        temporary = name
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        return "log checkpoint: the held-state file now holds size %d" % size
    except OSError as error:
        raise ValueError("cannot write the held-state file %s: %s" % (path, error))
    finally:
        for leftover in (temporary, lock):  # the temporary is there only when the rename did not happen
            if leftover is None:
                continue
            try:
                os.remove(leftover)
            except OSError:
                pass
# --- end of HELD-STATE ---


def checkpoint_inputs(opts):
    """None without --checkpoint and its companions; else the inputs, read (CheckpointUsage when incomplete).
    JSON inputs are read by THE READING RULE (read_json)."""
    given = [flag[2:] for flag in CHECKPOINT_FLAGS + ("--write-held-state",) if flag[2:] in opts]
    if not given:
        return None
    for needed in ("checkpoint", "inclusion-proof", "witness-policy"):
        if needed not in opts:
            raise CheckpointUsage("--checkpoint, --inclusion-proof and --witness-policy go together")
    held = checkpoint_held(opts)
    if "consistency-proof" in opts and held is None and "held-state" not in opts:
        raise CheckpointUsage("--consistency-proof proves consistency with a held size: give one")
    if "held-to-transition-proof" in opts and (
            "key-transition" not in opts or (held is None and "held-state" not in opts)):
        raise CheckpointUsage("--held-to-transition-proof proves that a key transition's tree extends a held size: "
                              "give a held size and --key-transition")
    if "write-held-state" in opts and "held-state" not in opts:
        raise CheckpointUsage("--write-held-state writes the file --held-state names")
    inputs = {"held": held}
    for name in ("checkpoint", "witness-policy"):
        with open(opts[name], "rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise CheckpointUsage("%s is larger than %d bytes" % (opts[name], MAX_INPUT_BYTES))
        inputs[name] = raw
    for name in ("inclusion-proof", "consistency-proof", "key-transition", "held-to-transition-proof"):
        if name in opts:
            inputs[name] = read_json(opts[name])
    for name in ("held-state", "write-held-state"):
        if name in opts:
            inputs[name] = opts[name]
    if "write-held-state" in opts:
        # the file as this run read it, for the write's second read under the lock (HELD-STATE)
        try:
            inputs["held-before"] = read_json(opts["held-state"])
        except FileNotFoundError:
            inputs["held-before"] = None
        except (OSError, ValueError) as error:
            raise CheckpointUsage("the held-state file is not readable: %s" % error)
    return inputs


# --- ECDSA P-384 with SHA-384 verification (FIPS 186-5 section 6.4.2) -----------------------------------------------
# THE RULE THIS FILE BOUNDS, exception 2: verify only, for the ECDSA P-384 line of a record of version 1. The
# curve is P-384 of SP 800-186 section 3.2.1.4: y^2 = x^3 - 3x + b over the prime field of p, a group of prime order n
# (cofactor 1), so every point on the curve but the point at infinity is in the group. Points are added in Jacobian
# coordinates (X, Y, Z) for x = X/Z^2, y = Y/Z^3, with Z = 0 for the point at infinity, and one inversion at the end.
# Nothing here is secret, so nothing needs to run in constant time. THE FORMS (section 7.5 of the record format
# specification) are judged before the arithmetic: a public key is the 97 bytes 0x04 || X || Y with X and Y below p
# and the point on the curve (a compressed point, a SubjectPublicKeyInfo, anything else is no key); a signature is the
# 96 bytes r || s with 1 <= r, s <= n - 1 (a DER signature is no signature). Both s and n - s are accepted: there is
# no low-S rule.
P384_P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_G = (0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
          0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F)


def p384_public_key(raw):
    """(x, y) when `raw` is the 97 bytes 0x04 || X || Y of a point on P-384 with X and Y below p, else None."""
    if not isinstance(raw, bytes) or len(raw) != 97 or raw[0] != 4:
        return None
    x, y = int.from_bytes(raw[1:49], "big"), int.from_bytes(raw[49:], "big")
    if x >= P384_P or y >= P384_P or (y * y - (x * x * x - 3 * x + P384_B)) % P384_P != 0:
        return None
    return x, y


def p384_signature(raw):
    """(r, s) when `raw` is the 96 bytes r || s, big-endian, with 1 <= r, s <= n - 1, else None."""
    if not isinstance(raw, bytes) or len(raw) != 96:
        return None
    r, s = int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")
    if not (1 <= r < P384_N and 1 <= s < P384_N):
        return None
    return r, s


def _p384_double(point):
    x1, y1, z1 = point
    if z1 == 0 or y1 == 0:
        return (1, 1, 0)
    delta = z1 * z1 % P384_P
    gamma = y1 * y1 % P384_P
    beta = x1 * gamma % P384_P
    alpha = 3 * (x1 - delta) * (x1 + delta) % P384_P
    x3 = (alpha * alpha - 8 * beta) % P384_P
    z3 = ((y1 + z1) * (y1 + z1) - gamma - delta) % P384_P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P384_P
    return (x3, y3, z3)


def _p384_add(p1, p2):
    """p1 + p2 for any two points: either at infinity, equal (a doubling) or opposite (the point at infinity)."""
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1, z2z2 = z1 * z1 % P384_P, z2 * z2 % P384_P
    u1, u2 = x1 * z2z2 % P384_P, x2 * z1z1 % P384_P
    s1, s2 = y1 * z2 * z2z2 % P384_P, y2 * z1 * z1z1 % P384_P
    if u1 == u2:
        return _p384_double(p1) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % P384_P, (s2 - s1) % P384_P
    hh = h * h % P384_P
    hhh = h * hh % P384_P
    v = u1 * hh % P384_P
    x3 = (r * r - hhh - 2 * v) % P384_P
    y3 = (r * (v - x3) - s1 * hhh) % P384_P
    return (x3, y3, h * z1 * z2 % P384_P)


def p384_verify(signature, message, public_key):
    """True when `signature` (r || s) is a valid ECDSA P-384 signature with SHA-384 over `message` under `public_key`
    (0x04 || X || Y); False for every other input, a form refused before the arithmetic among them (FIPS 186-5 section
    6.4.2: e = SHA-384(M) as an integer, w = s^-1 mod n, R = (e w mod n) G + (r w mod n) Q, valid when R is not the
    point at infinity and its x mod n is r)."""
    point, pair = p384_public_key(public_key), p384_signature(signature)
    if point is None or pair is None:
        return False
    r, s = pair
    e = int.from_bytes(hashlib.sha384(message).digest(), "big")
    w = pow(s, -1, P384_N)
    u1, u2 = e * w % P384_N, r * w % P384_N
    g, q = (P384_G[0], P384_G[1], 1), (point[0], point[1], 1)
    both = _p384_add(g, q)
    total = (1, 1, 0)
    for bit in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        total = _p384_double(total)
        pick = ((u1 >> bit) & 1, (u2 >> bit) & 1)
        if pick == (1, 1):
            total = _p384_add(total, both)
        elif pick == (1, 0):
            total = _p384_add(total, g)
        elif pick == (0, 1):
            total = _p384_add(total, q)
    x, _, z = total
    if z == 0:
        return False
    return x * pow(z * z % P384_P, -1, P384_P) % P384_P % P384_N == r

# --- ML-DSA-87 verification: the vendored file (THE RULE THIS FILE BOUNDS, exception 1) --------------------------
# vendor/mldsa.py beside this file: Filippo Valsorda's pure-Python mldsa 1.0.1 (CC0-1.0 OR 0BSD), the file the offline
# verifier kit ships as verifier/vendor/mldsa.py and loads under the same pin. It is loaded by its path (python3 -I puts
# no directory on sys.path), only when an ML-DSA-87 signature is to be checked, and only when its bytes hash to
# MLDSA_SHA256; otherwise nothing is checked (MldsaUnavailable: exit 2, mldsa87_unavailable_in_runtime).
# The path is found when the file is first needed, from this file's own path; a caller that executes this file's
# source without one (to borrow its Ed25519 routine) has no vendored file beside it, and checks no ML-DSA-87.
MLDSA_RELATIVE = os.path.join("vendor", "mldsa.py")
MLDSA_SHA256 = "0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a"
# FIPS 204 Table 2: the raw public key and the signature of ML-DSA-87
MLDSA87_PUBLIC_BYTES, MLDSA87_SIGNATURE_BYTES = 2592, 4627
_MLDSA = []


class MldsaUnavailable(Exception):
    pass


def load_mldsa():
    """The vendored verifier as a module, read once; MldsaUnavailable when vendor/mldsa.py beside this file cannot be
    read or is not the pinned file."""
    if _MLDSA:
        return _MLDSA[0]
    here = globals().get("__file__")
    if not isinstance(here, str):
        raise MldsaUnavailable("this file was not run from a path, so no vendor/mldsa.py beside it can be found")
    path = os.path.join(os.path.dirname(os.path.abspath(here)), MLDSA_RELATIVE)
    try:
        with open(path, "rb") as handle:
            source = handle.read()
    except OSError as error:
        raise MldsaUnavailable("vendor/mldsa.py beside this file cannot be read (%s)" % error.strerror)
    if hashlib.sha256(source).hexdigest() != MLDSA_SHA256:
        raise MldsaUnavailable("vendor/mldsa.py beside this file is not the pinned file (its sha256 is %s; the pinned "
                               "sha256 is %s)" % (hashlib.sha256(source).hexdigest(), MLDSA_SHA256))
    name = "verify_receipt_vendored_mldsa"
    module = type(sys)(name)
    module.__file__ = path
    sys.modules[name] = module  # its dataclasses look the module up while the classes are built
    exec(compile(source, path, "exec"), module.__dict__)
    _MLDSA.append(module)
    return module


def mldsa87_verify(signature, message, public_key):
    """True when `signature` is a valid ML-DSA-87 signature over `message` under `public_key`: FIPS 204 Algorithm 3,
    the pure form, with the empty context. MldsaUnavailable when the vendored file is not there to check it."""
    mldsa = load_mldsa()
    try:
        mldsa.VerificationKey(public_key, parameters=mldsa.ParameterSet.ML_DSA_87).verify(signature, message)
    except (mldsa.VerificationError, ValueError):
        return False
    return True


# --- THE CUTOVER INSTANT (the header; VERDICTS.md, "The cutover instant") -------------------------------------------
# The instant taken when the relying party gives none: None. No cutover instant is built in; a relying party gives one
# with --pq-required-from.
PQ_REQUIRED_FROM_DEFAULT = None


def v0_post_quantum(receipt, payload, receipt_hash, metadata, entries, occurred):
    """(None, line) when the receipt's co-signature is a verified ML-DSA-87 signature over its own signed bytes, else
    (the reason in words, None). The co-signature: a member cosignature (carries_cosignature) over the same
    signed_payload and receipt_hash; the signed metadata.cosign names its key_id with the status "signed"; the
    registry names that key_id once, as an mldsa87 entry, and every entry that holds its public key lets it sign at
    occurred_at (status active, or retired with a valid_to; valid_from <= occurred_at < valid_to); its signature is
    canonical base64 of ML-DSA-87's size and verifies. Every entry of the registry has passed its own form (THE
    REGISTRY IS ONE TRUST ROOT) before this runs. MldsaUnavailable when the vendored file is not there."""
    if not carries_cosignature(receipt):
        return "the receipt carries no co-signature", None
    cosignature = receipt["cosignature"]
    if cosignature["signed_payload"] != payload or cosignature["receipt_hash"] != receipt_hash:
        return "its co-signature does not cover the receipt's own signed_payload and receipt_hash", None
    key_id = cosignature["key_id"]
    cosign = member(metadata, "cosign")
    if member(cosign, "status") != "signed" or member(cosign, "key_id") != key_id:
        return "the signed metadata.cosign does not name the co-signature's key_id with the status \"signed\"", None
    named = [e for e in entries if member(e, "key_id") == key_id]
    if len(named) != 1 or member(named[0], "algorithm") != "mldsa87":
        return "the registry does not name the co-signature's key_id %s once as an mldsa87 entry" % repr(key_id)[:128], None
    raw_key = b64(member(named[0], "public_key"))
    for other in [e for e in entries if isinstance(e, dict) and b64(member(e, "public_key")) == raw_key]:
        status, valid_to = member(other, "status"), member(other, "valid_to")
        if status not in ("active", "retired") or (status == "retired" and valid_to is None):
            return "an entry of the co-signing key carries the status %s" % repr(status)[:64], None
        if occurred < timestamp(member(other, "valid_from")) or (valid_to is not None and occurred >= timestamp(valid_to)):
            return "the receipt was signed outside the co-signing key's window", None
    signature = b64(cosignature["signature"])
    if raw_key is None or len(raw_key) != MLDSA87_PUBLIC_BYTES or signature is None \
            or len(signature) != MLDSA87_SIGNATURE_BYTES:
        return "the co-signature is not an ML-DSA-87 signature of its size under a key of its size", None
    if not mldsa87_verify(signature, payload.encode("utf-8"), raw_key):
        return "the ML-DSA-87 co-signature does not verify under key_id %s" % repr(key_id)[:128], None
    return None, ("ML-DSA-87 (FIPS 204) co-signature: valid under key_id %s (pure, empty context; checked by the "
                  "vendored mldsa 1.0.1, sha256 %s...)" % (repr(key_id)[:128], MLDSA_SHA256[:16]))


# --- RECORD VERSION 1 (the header; VERDICTS.md, "Record version 1") --------------------------------------------------
# The floors: the algorithms whose lines decide the verdict, each of which must have a line that verifies.
FLOORS = {"nss": ("mldsa87",), "commercial": ("mldsa87", "ecdsa_p384")}
V1_ALGORITHMS = ("mldsa87", "ecdsa_p384")
# the algorithms this file knows; a line of any other is refused when the key file names its key (an ed25519 line is
# known, and refused by the key's algorithm)
V1_KNOWN = V1_ALGORITHMS + ("ed25519",)
V1_LINE = ("key_id", "algorithm", "signature")
V1_V0_MEMBERS = ("signature", "key_id")
# the signed bytes of a record of version 1 are at most this many bytes, whatever the algorithm
V1_SIGNED_BYTES_BOUND = 4096
# THE KEY RULE OF VERSION 1, in its order: the first refusal over every entry that holds the line's public key decides
V1_KEY_RULE = ("key_algorithm_not_v1", "key_revoked", "key_status_unusable", "key_window_unreadable",
               "signed_instant_unreadable", "key_not_valid_at_signing", "key_verification_ended")
# the raw form of a key of each algorithm this file knows (THE KEY FILE IS ONE TRUST ROOT, the header)
V1_RAW_FORMS = {"mldsa87": "2,592 bytes", "ecdsa_p384": "the 97 bytes 0x04 || X || Y of a point of P-384",
                "ed25519": "32 bytes"}
V1_ALGORITHM_NAMES = {"mldsa87": "ML-DSA-87 (FIPS 204)", "ecdsa_p384": "ECDSA P-384 (FIPS 186-5, SHA-384)"}


def v1_instant(opts):
    """The instant of verification: --at when given, else this machine's clock, read once (UTC)."""
    if "at" in opts:
        return timestamp(opts["at"])
    return timestamp("%04d-%02d-%02dT%02d:%02d:%02dZ" % time.gmtime()[:6])


def v1_key_standing(entry, occurred, instant):
    """None when the entry lets its key sign the record at `occurred` and be verified at `instant`, else the first
    refusal in V1_KEY_RULE's order: its algorithm, its status, its window, the signed instant, the signing window, the
    verification window. A member written as null and an absent one are alike."""
    if member(entry, "algorithm") not in V1_ALGORITHMS:
        return "key_algorithm_not_v1"
    status, sign_until, verify_until = member(entry, "status"), member(entry, "sign_until"), member(entry, "verify_until")
    if status in ("compromised", "revoked"):
        return "key_revoked"
    if status not in ("active", "retired") or (status == "retired" and sign_until is None):
        return "key_status_unusable"
    valid_from = timestamp(member(entry, "valid_from"))
    signs_until = None if sign_until is None else timestamp(sign_until)
    verifies_until = None if verify_until is None else timestamp(verify_until)
    if (valid_from is None or (sign_until is not None and signs_until is None)
            or (verify_until is not None and verifies_until is None) or (verify_until is not None and sign_until is None)
            or (verifies_until is not None and verifies_until < signs_until)):
        return "key_window_unreadable"
    if occurred is None:
        return "signed_instant_unreadable"
    if occurred < valid_from or (signs_until is not None and occurred >= signs_until):
        return "key_not_valid_at_signing"
    if verifies_until is not None and instant >= verifies_until:
        return "key_verification_ended"
    return None


def v1_entry_form_fault(item):
    """None when a key file entry of version 1 is one this file reads, else what fails, in words: an object whose key_id,
    algorithm and public_key_fingerprint are text (the key_id not the empty text, which names no key), whose public_key
    is canonical base64, whose fingerprint is the SHA-384 of those bytes (lower-case hex), and, for an algorithm this
    file knows, whose key is that algorithm's raw form (THE KEY FILE IS ONE TRUST ROOT, the header). An entry of another algorithm is read no further. Its status and its
    window are the key rule's, for every entry that holds the public key of a line looked at."""
    if not isinstance(item, dict):
        return "is not an object"
    if not all(isinstance(member(item, name), str) for name in ("key_id", "algorithm", "public_key_fingerprint")):
        return "has no key_id, algorithm or public_key_fingerprint that is text"
    if member(item, "key_id") == "":
        return "has a key_id that is the empty text, which names no key"
    raw = b64(member(item, "public_key"))
    if raw is None:
        return "has no public_key that is canonical base64"
    if member(item, "public_key_fingerprint") != hashlib.sha384(raw).hexdigest():
        return "does not hash to its own public_key_fingerprint (the SHA-384 of its public_key, lower-case hex)"
    algorithm = member(item, "algorithm")
    if ((algorithm == "mldsa87" and len(raw) != MLDSA87_PUBLIC_BYTES)
            or (algorithm == "ecdsa_p384" and p384_public_key(raw) is None)
            or (algorithm == "ed25519" and len(raw) != KEY_BYTES["ed25519"])):
        return "does not hold the raw form of an %s key (%s)" % (algorithm, V1_RAW_FORMS[algorithm])
    return None


V1_EXITS = {
    "floor_missing": EXIT_USAGE, "floor_unknown": EXIT_USAGE, "mldsa87_unavailable_in_runtime": EXIT_USAGE,
    "envelope_malformed": EXIT_INVALID, "receipt_hash_mismatch": EXIT_INVALID, "line_algorithm_mismatch": EXIT_INVALID,
    "signature_malformed": EXIT_INVALID, "signed_bytes_over_bound": EXIT_INVALID, "signature_invalid": EXIT_INVALID,
}
V1_HEADINGS = {EXIT_USAGE: "usage: ", EXIT_INVALID: "SIGNATURE INVALID — ", EXIT_NO_TRUST: "TRUST NOT ESTABLISHED — "}


def v1_refuse(code, message):
    """Refuse a record of version 1: the exit is the code's (V1_EXITS; every other code is a trust question, 5)."""
    exit_code = V1_EXITS.get(code, EXIT_NO_TRUST)
    die(exit_code, V1_HEADINGS[exit_code] + message, verdict_code=code)


def judge_v1(receipt, registry, checkpoint, opts):
    """Judge a record of version 1 and exit. The order is VERDICTS.md's ("Record version 1"): the floor; the envelope
    and its receipt hash; the key file's entries; each line in the order of the envelope (a key_id that is the empty
    text or one the key file does not name: not looked at; named twice; an algorithm this file does not know; not its
    key's algorithm; a key of another algorithm than version 1's; an algorithm the floor does not name: not looked
    at; the key rule; the public key, its fingerprint and its form; every other entry of the key file read; the
    signature's form; the bound on the signed bytes; the signature); then the lines the floor requires. The first
    refusal is the verdict."""
    if checkpoint is not None:
        die(EXIT_USAGE, "usage: the log checkpoint is checked for a record of version 0 only; this record is of "
            "version 1")
    floor = opts.get("floor")
    if floor is None:
        v1_refuse("floor_missing", "a record of version 1 is judged under the floor the relying party gives, and none "
                  "was given: --floor nss (an ML-DSA-87 signature decides alone) or --floor commercial (an ML-DSA-87 "
                  "and an ECDSA P-384 signature, both of which must verify). Nothing was judged.")
    if floor not in FLOORS:
        v1_refuse("floor_unknown", "the floor %s is neither nss nor commercial. Nothing was judged." % repr(floor)[:64])

    payload, receipt_hash, lines = (member(receipt, "signed_payload"), member(receipt, "receipt_hash"),
                                    member(receipt, "signatures"))
    if (not isinstance(payload, str) or not isinstance(receipt_hash, str) or not isinstance(lines, list)
            or any(name in receipt for name in V1_V0_MEMBERS)
            or not all(isinstance(line, dict) and all(isinstance(member(line, n), str) for n in V1_LINE)
                       for line in lines)):
        v1_refuse("envelope_malformed", "the record of version 1 is not an envelope of signed_payload (text), "
                  "receipt_hash (text) and signatures (a list of lines, each an object whose key_id, algorithm and "
                  "signature are text), with no member signature or key_id of a record of version 0.")
    signed_bytes = payload.encode("utf-8")
    if hashlib.sha384(signed_bytes).hexdigest() != receipt_hash:
        v1_refuse("receipt_hash_mismatch", "the record's receipt_hash is not the SHA-384 of its signed bytes.")

    entries = member(registry, "entries")
    if not isinstance(entries, list):
        v1_refuse("registry_missing_key", "the key file carries no entries list.")

    try:
        signed = parse_json(payload)
    except ValueError:
        signed = None
    occurred = timestamp(member(signed, "occurred_at"))
    instant = v1_instant(opts)
    required, verified, report = FLOORS[floor], [], []

    for number, line in enumerate(lines, 1):
        key_id, algorithm = line["key_id"], line["algorithm"]
        shown_line = "line %d (key_id %s, %s)" % (number, repr(key_id)[:128], repr(algorithm)[:64])
        # A key_id that is the empty text names no key, whatever the key file holds under that text (as for version 0)
        named = [e for e in entries if member(e, "key_id") == key_id] if key_id != "" else []
        if not named:
            report.append("%s: not looked at: %s" % (shown_line, "a key_id that is the empty text names no key"
                                                     if key_id == "" else "the key file does not name its key"))
            continue
        if len(named) > 1:
            v1_refuse("registry_duplicate_key", "the key file names key_id %s %d times, so %s has no one key."
                      % (repr(key_id)[:128], len(named), shown_line))
        entry = named[0]
        if algorithm not in V1_KNOWN:
            v1_refuse("line_algorithm_unknown", "%s names an algorithm this verifier does not know, under a key the "
                      "key file names." % shown_line)
        if algorithm != member(entry, "algorithm"):
            v1_refuse("line_algorithm_mismatch", "%s names an algorithm that is not its key's (%s)."
                      % (shown_line, repr(member(entry, "algorithm"))[:64]))
        if algorithm not in V1_ALGORITHMS:
            v1_refuse("key_algorithm_not_v1", "%s is under a key of the algorithm %s, which signs no record of "
                      "version 1." % (shown_line, algorithm))
        if algorithm not in required:
            report.append("%s: not looked at: the floor %s rests on %s" % (shown_line, floor, " and ".join(required)))
            continue

        raw_key = b64(member(entry, "public_key"))
        group = [entry] + [e for e in entries if isinstance(e, dict) and e is not entry and raw_key is not None
                           and b64(member(e, "public_key")) == raw_key]
        reasons = [reason for reason in (v1_key_standing(e, occurred, instant) for e in group) if reason is not None]
        if reasons:
            reason = min(reasons, key=V1_KEY_RULE.index)
            v1_refuse(reason, "%s: the key rule of version 1 refuses its key (%s)." % (shown_line, reason))

        if raw_key is None:
            v1_refuse("public_key_malformed", "%s: the key's public_key is not canonical base64." % shown_line)
        if member(entry, "public_key_fingerprint") != hashlib.sha384(raw_key).hexdigest():
            v1_refuse("key_fingerprint_mismatch", "%s: the key's public_key does not hash to its public_key_fingerprint "
                      "(the SHA-384 of the raw key, lower-case hex)." % shown_line)
        if (len(raw_key) != MLDSA87_PUBLIC_BYTES if algorithm == "mldsa87" else p384_public_key(raw_key) is None):
            v1_refuse("public_key_malformed", "%s: the key's public_key is not the raw form of %s (%s)." % (
                shown_line, algorithm, "2,592 bytes" if algorithm == "mldsa87"
                else "97 bytes 0x04 || X || Y, X and Y below p, a point on P-384"))
        # THE KEY FILE IS ONE TRUST ROOT (the header): every other entry is one this file reads, or the file is not used
        for index, other in enumerate(entries):
            fault = None if other is entry else v1_entry_form_fault(other)
            if fault is not None:
                v1_refuse("key_file_malformed", "%s: the key file's entry %d (key_id %s) %s, so the key file is refused "
                          "as a whole: no entry is dropped in silence." % (shown_line, index, shown_id(other), fault))
        raw_signature = b64(line["signature"])
        if raw_signature is None or (len(raw_signature) != MLDSA87_SIGNATURE_BYTES if algorithm == "mldsa87"
                                     else p384_signature(raw_signature) is None):
            v1_refuse("signature_malformed", "%s: the signature is not the form of %s (%s)." % (
                shown_line, algorithm, "canonical base64 of 4,627 bytes" if algorithm == "mldsa87"
                else "canonical base64 of the 96 bytes r || s, 1 <= r, s <= n - 1; a DER signature is not one"))
        if len(signed_bytes) > V1_SIGNED_BYTES_BOUND:
            v1_refuse("signed_bytes_over_bound", "%s: the signed bytes are %d bytes; a record of version 1 signs at "
                      "most %d." % (shown_line, len(signed_bytes), V1_SIGNED_BYTES_BOUND))
        if algorithm == "mldsa87":
            try:
                valid = mldsa87_verify(raw_signature, signed_bytes, raw_key)
            except MldsaUnavailable as why:
                v1_refuse("mldsa87_unavailable_in_runtime", "%s: the ML-DSA-87 signature was not checked: %s. "
                          "Nothing was judged." % (shown_line, why))
            checked_by = "pure, empty context; checked by the vendored mldsa 1.0.1, sha256 %s..." % MLDSA_SHA256[:16]
        else:
            valid = p384_verify(raw_signature, signed_bytes, raw_key)
            checked_by = "SHA-384; checked by this file's arithmetic"
        if not valid:
            v1_refuse("signature_invalid", "%s: the signature does not check out against the key file's public key."
                      % shown_line)
        verified.append(algorithm)
        report.append("%s: VALID, %s (%s)" % (shown_line, V1_ALGORITHM_NAMES[algorithm], checked_by))

    missing = [name for name in required if name not in verified]
    if missing:
        v1_refuse("required_line_missing", "the floor %s requires a line that verifies under a key the key file names "
                  "for each of %s, and the record has none for %s." % (floor, ", ".join(required), ", ".join(missing)))

    if "allow-classical-only" in opts:
        report.append("--allow-classical-only lifts nothing for a record of version 1: the floor decides")
    print("VERIFIED — a record of version 1 under the floor %s: %s signature%s valid.\n" % (
        floor, " and ".join(V1_ALGORITHM_NAMES[name] for name in required), "s" if len(required) > 1 else ""))
    for text in report:
        print(text)
    print()
    for text in [PASS_LINE] + window_lines(signed, opts.get("at")):
        print(text)
    sys.exit(EXIT_VERIFIED)


def main(argv):
    # The messages carry characters outside ASCII. Under an ASCII or Latin-1 stream a strict encoder
    # would raise in the middle of a verdict, so a verified receipt could end in a stack trace; the
    # characters are written as escapes instead, and the verdict and its exit are unchanged.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    opts = {}
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag in ("--receipt", "--registry", "--at", "--floor", "--pq-required-from") + CHECKPOINT_FLAGS:
            if index + 1 >= len(argv):
                die(EXIT_USAGE, "usage: %s requires a value" % flag)
            opts[flag[2:]] = argv[index + 1]
            index += 2
        elif flag in ("--write-held-state", "--allow-classical-only"):
            opts[flag[2:]] = True
            index += 1
        else:
            # An argument this verifier does not take is refused, never skipped: a skipped "--att TIME" would be a
            # pass with no comparison where the caller asked for one, in silence. The argument is not echoed.
            die(EXIT_USAGE, "usage: argument %d is not one this verifier takes" % (index + 1))

    if "receipt" not in opts:
        die(EXIT_USAGE, "usage: verify_receipt.py --receipt RECEIPT.json --registry REGISTRY.json")

    # WHAT A PASS SAYS: the time is judged as an argument, before anything is read. It changes no verdict.
    if "at" in opts and not window_instant(opts["at"]):
        die(EXIT_USAGE, "usage: --at takes one instant of the form YYYY-MM-DDTHH:MM:SSZ")
    # THE CUTOVER INSTANT: judged as an argument, before anything is read, as --at is
    if "pq-required-from" in opts and not window_instant(opts["pq-required-from"]):
        die(EXIT_USAGE, "usage: --pq-required-from takes one instant of the form YYYY-MM-DDTHH:MM:SSZ")

    # DEFAULT DISTRUST. Without an independently supplied registry there is no basis to judge the
    # receipt, and taking the key from the bundle would be checking a signature against a key the
    # same party supplied. That is a refusal, not a verdict — hence 5, not 1.
    if "registry" not in opts:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — no --registry was supplied.\n\n"
            "This verifier refuses to check a signature against key material that arrived with the\n"
            "receipt. A key obtained from the same download as the evidence proves nothing:\n"
            "whoever produced the bundle chose both halves.\n\n"
            "Supply a registry you obtained INDEPENDENTLY of this receipt. It is published in\n"
            "the public repository, where every append is a dated commit you can walk and\n"
            "tampering is detectable against any older clone.\n\n"
            "A second channel — a Zenodo deposit carrying a DOI — is INTENDED and NOT YET LIVE.\n"
            "When it exists you will be able to cross-check one against the other, and\n"
            "disagreement between them will itself be an alarm. Until then there is one channel,\n"
            "and this tool says so rather than implying a check you cannot perform.",
            verdict_code="registry_not_supplied",
        )

    try:
        receipt = read_json(opts["receipt"])
        registry = read_json(opts["registry"])
    except (OSError, ValueError) as error:
        die(EXIT_USAGE, "cannot read input: %s" % error)

    # the log checkpoint's inputs (CHECKPOINTS.md), read now; judged only once the receipt verified
    try:
        checkpoint = checkpoint_inputs(opts)
    except CheckpointUsage as error:
        die(EXIT_USAGE, "usage: %s" % error)
    except (OSError, ValueError) as error:
        die(EXIT_USAGE, "cannot read input: %s" % error)

    if not isinstance(receipt, dict):
        die(EXIT_USAGE, "the receipt must be a JSON object")

    # RECORD VERSION 1: a receipt with a member signatures is judged by judge_v1, which exits
    if "signatures" in receipt:
        judge_v1(receipt, registry, checkpoint, opts)
    if "floor" in opts:
        die(EXIT_USAGE, "usage: --floor judges a record of version 1 (a receipt with a member signatures); this "
            "receipt is of version 0")

    payload, signature, key_id = (
        member(receipt, "signed_payload"),
        member(receipt, "signature"),
        member(receipt, "key_id"),
    )
    if not all(isinstance(v, str) for v in (payload, signature, key_id)):
        die(EXIT_USAGE, "receipt must carry signed_payload, signature and key_id")

    # The receipt may carry a public_key. It is NEVER used.
    if isinstance(member(receipt, "public_key"), str):
        print("note: the receipt carries a public_key; it is ignored. Trust comes from --registry.")

    entries = member(registry, "entries")
    # THE KEY FILE FORM: every object in the registry's entries names its algorithm exactly ed25519 or mldsa87, else the
    # registry is not read (a usage error naming the form of the input read); a misspelt algorithm would otherwise
    # switch the post-quantum expectation off in silence
    for index, item in enumerate(entries if isinstance(entries, list) else []):
        if isinstance(item, dict) and member(item, "algorithm") not in ("ed25519", "mldsa87"):
            die(EXIT_USAGE, "usage: the registry is not read: its entry %d names algorithm %r; a registry names ed25519 "
                "or mldsa87 only, and an entry without one is not read" % (index, repr(member(item, "algorithm"))[:64]),
                verdict_code="key_algorithm_unknown")
    if not isinstance(entries, list):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the registry carries no entries list.",
            verdict_code="registry_missing_key",
        )

    # A key_id that is the empty text names no key, whatever the registry holds under that text.
    matches = [e for e in entries if member(e, "key_id") == key_id] if key_id != "" else []

    if not matches:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the registry does not name key_id %r.\n\n"
            "This is not a statement that the receipt is bad. It is a statement that the registry\n"
            "you supplied gives no basis to judge it. The verifier does not fall back to any other\n"
            "key." % key_id,
            verdict_code="registry_missing_key",
        )

    # V-DUPKEY. Taking the first match would let DOCUMENT ORDER select the verdict, inside a file
    # whose governing rule is that entries are never removed or rewritten.
    if len(matches) > 1:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the registry names key_id %r %d times.\n\n"
            "The registry is append-only: an entry is never removed and never rewritten, so one\n"
            "key_id names one key. Two entries mean the file is internally inconsistent, and\n"
            "picking either one would let the ORDER of a document decide the verdict.\n"
            "Detected on key_id only. Two entries sharing a public key under DIFFERENT key_ids is\n"
            "not this error." % (key_id, len(matches)),
            verdict_code="registry_duplicate_key",
        )

    entry = matches[0]
    status = member(entry, "status")

    # DEFAULT DENY. The registry defines exactly four statuses. Unknown standing is not good
    # standing, and a status this verifier cannot interpret is a reason to refuse, never to pass.
    if (not isinstance(status, str) or status not in STATUSES
            or (status == "retired" and member(entry, "valid_to") is None)):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — key_id %r carries status %r%s.\n\n"
            "The registry defines exactly four: example, active, retired, compromised. A status\n"
            "outside that set, or absent, is standing this verifier cannot interpret. It refuses\n"
            "rather than treating the unrecognised as the benign. A retired key with no valid_to\n"
            "has no end to its window, and is no standing either."
            % (key_id, status, " with no valid_to" if status == "retired" else ""),
            verdict_code="key_status_not_active",
        )

    if status == "example":
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — key_id %r is an example key, not a trust root.\n\n"
            "Example entries demonstrate the registry's schema. They are generated from a published\n"
            "string, so their private half is not secret and anything they sign proves nothing."
            % key_id,
            verdict_code="key_is_example",
        )

    # The entry must hash to its own published fingerprint BEFORE its key, its window or a status of
    # active, retired or compromised is believed (an absent, undefined or example status is refused
    # first: VERDICTS.md, step 2). An entry failing its own integrity check may have been
    # substituted, and reporting a benign story read out of it would be the wrong answer.
    # an absent or non-string public_key is a fingerprint failure (the Elixir verifier's and the
    # issuing system's order; coalescing the absent key to `""` would hash to sha256(""), which
    # matches only a stated fingerprint equal to that value, and such an entry would then reach
    # the key-length check instead of failing as a fingerprint mismatch)
    published = member(entry, "public_key")
    raw_key = b64(published) if isinstance(published, str) else None
    stated = member(entry, "public_key_fingerprint")
    if raw_key is None or not isinstance(stated, str) or hashlib.sha256(raw_key).hexdigest() != stated:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — key_id %r does not hash to its own published fingerprint.\n\n"
            "public_key_fingerprint is sha256 over the RAW key bytes, lowercase hex. This entry\n"
            "fails its own integrity check, so nothing it states — its status, its window, its key —\n"
            "can be relied on." % key_id,
            verdict_code="key_fingerprint_mismatch",
        )

    # A public_key that is not 32 raw bytes is not an Ed25519 key. A defect in
    # the TRUST ROOT is a trust question, never an accusation of the receipt. The entry hashed
    # to its own fingerprint, so this is what the registry published.
    if len(raw_key) != 32:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — key_id %r publishes a public_key of %d bytes; an Ed25519\n"
            "public key is 32.\n\n"
            "The entry hashes to its own fingerprint, so this is what the registry published: not\n"
            "a key this verifier can check a signature against. Nothing the receipt says is judged."
            % (key_id, len(raw_key)),
            verdict_code="key_public_key_malformed",
        )

    valid_from, valid_to = timestamp(member(entry, "valid_from")), member(entry, "valid_to")
    if valid_from is None:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — key_id %r has no usable valid_from.\n\n"
            "Accepted form is YYYY-MM-DDTHH:MM:SSZ exactly. A window that cannot be read cannot\n"
            "place a receipt inside or outside it." % key_id,
            verdict_code="key_valid_from_unusable",
        )
    if valid_to is not None:
        valid_to = timestamp(valid_to)
        if valid_to is None:
            die(
                EXIT_NO_TRUST,
                "TRUST NOT ESTABLISHED — key_id %r has an unreadable valid_to.\n\n"
                "Accepted form is YYYY-MM-DDTHH:MM:SSZ exactly, or null for a key still signing."
                % key_id,
            verdict_code="key_valid_to_unreadable",
        )

    # THE REGISTRY IS ONE TRUST ROOT (above): every other entry passes its own form, or the registry is not used
    for index, other in enumerate(entries):
        if other is entry:
            continue
        fault = entry_form_fault(other)
        if fault is not None:
            die(
                EXIT_NO_TRUST,
                "TRUST NOT ESTABLISHED — entry %d of the registry (key_id %s) %s.\n\n"
                "The registry is one trust root: an entry this verifier cannot read is never dropped, because a\n"
                "compromised entry written in such a form would leave its key's standing in silence. The registry\n"
                "is refused as a whole, whichever entry the receipt names." % (index, shown_id(other), fault),
                verdict_code="key_file_malformed",
            )

    # ONE PUBLIC KEY, ONE STANDING (above): the other entries that hold this public key (each passed its own form)
    # are judged with it, by the same steps; the strictest decides
    group = [entry] + [
        other for other in entries
        if isinstance(other, dict) and other is not entry and b64(member(other, "public_key")) == raw_key
    ]
    for other in group[1:]:
        other_status = member(other, "status")
        if (not isinstance(other_status, str) or other_status not in STATUSES or other_status == "example"
                or (other_status == "retired" and member(other, "valid_to") is None)):
            die(
                EXIT_NO_TRUST,
                "TRUST NOT ESTABLISHED — key_id %r holds the public key that key_id %s also holds, under status %r.\n\n"
                "A key's standing is its public key's: one key under two ids takes the strictest standing of its\n"
                "entries, and a status this verifier cannot take for good standing is a reason to refuse."
                % (key_id, repr(member(other, "key_id"))[:128], other_status),
                verdict_code="key_is_example" if other_status == "example" else "key_status_not_active",
            )

    # the window of the public key: the latest valid_from and the earliest valid_to of its entries
    for other in group[1:]:
        # each other entry passed its own form (THE REGISTRY IS ONE TRUST ROOT), so its window reads
        other_from, other_to = timestamp(member(other, "valid_from")), member(other, "valid_to")
        valid_from = max(valid_from, other_from)
        if other_to is not None:
            valid_to = timestamp(other_to) if valid_to is None else min(valid_to, timestamp(other_to))

    # The signed bytes are read by the same rule as the input files. Bytes that are not read
    # (not JSON, an object repeating a member name, too deep, a number that is not read) carry no
    # readable occurred_at: a trust question, asked before anything accuses the receipt.
    unread = ""
    try:
        signed = parse_json(payload)
        if not isinstance(signed, dict):
            signed = None
            unread = "they are not a JSON object"
    except ValueError as error:
        signed = None
        unread = "they are not JSON that every implementation reads alike (%s)" % error

    occurred = timestamp(member(signed, "occurred_at"))
    if occurred is None:
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the signed bytes carry no readable occurred_at%s.\n\n"
            "occurred_at is the only signing time a receipt carries, and it is what the key's\n"
            "signing window is checked against. Accepted form is YYYY-MM-DDTHH:MM:SSZ exactly,\n"
            "and a real calendar instant; it is refused rather than coerced, so the\n"
            "implementations cannot drift." % (": " + unread if unread else ""),
            verdict_code="signed_occurred_at_unreadable",
        )
    metadata = member(signed, "metadata")
    if not isinstance(metadata, dict):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the signed bytes carry no metadata object.\n\n"
            "Every record of these verifiers signs its metadata as an object; bytes that do not are not a record\n"
            "this verifier can judge.",
            verdict_code="signed_metadata_missing",
        )

    # --- the receipt itself. From here to the signature check everything accuses the receipt, so
    # --- it runs only once the registry has given us the standing to make an accusation. The
    # --- compromised-key and signing-window verdicts after the signature check do not accuse it.
    expected_hash = member(receipt, "receipt_hash")
    if not isinstance(expected_hash, str):
        die(
            EXIT_INVALID,
            "SIGNATURE INVALID — the receipt carries no receipt_hash.\n\n"
            "A receipt states the digest of its own signed bytes. An absent field is not a check\n"
            "to be skipped; it is a receipt that declines to be held to anything.",
            verdict_code="receipt_hash_missing",
        )
    if hashlib.sha256(payload.encode("utf-8")).hexdigest() != expected_hash:
        die(
            EXIT_INVALID,
            "SIGNATURE INVALID — the receipt's own receipt_hash does not match its signed bytes.",
            verdict_code="receipt_hash_mismatch",
        )

    for key in receipt:
        if key in ENVELOPE or key in IGNORED or key not in signed:
            continue
        if tagged(receipt[key]) != tagged(signed[key]):
            die(
                EXIT_INVALID,
                "SIGNATURE INVALID — the receipt displays %r as %r, but the SIGNED bytes say %r.\n\n"
                "A reader takes the visible field for part of the receipt. The signature covers\n"
                "only the signed bytes, so a top-level field contradicting them is a claim no\n"
                "signature stands behind." % (key, receipt[key], signed[key]),
            verdict_code="displayed_field_mismatch",
        )

    # ONE PUBLIC KEY, ONE STANDING (above): where the signed metadata names a key_id, the receipt's is that text
    if "key_id" in metadata and metadata["key_id"] != key_id:
        die(
            EXIT_INVALID,
            "SIGNATURE INVALID — the receipt is presented under key_id %r, but the SIGNED bytes name key_id %s.\n\n"
            "The key_id beside the signed bytes chooses the entry that judges the receipt; the signed one is the\n"
            "receipt's own, and a receipt presented under another is a claim no signature stands behind."
            % (key_id, repr(metadata["key_id"])[:128]),
            verdict_code="key_id_mismatch",
        )

    # A signature that does not decode or is not 64 raw bytes is MALFORMED --
    # the taxonomy's word, the Elixir verifier's and the issuing system's; one that decodes and
    # fails the curve check is INVALID.
    raw_signature = b64(signature)
    if raw_signature is None or len(raw_signature) != 64:
        die(
            EXIT_INVALID,
            "SIGNATURE INVALID — malformed signature or key material.",
            verdict_code="signature_malformed",
        )
    if not ed25519_verify(raw_signature, payload.encode("utf-8"), raw_key):
        die(
            EXIT_INVALID,
            "SIGNATURE INVALID — the signature does not check out against the registry's public key.",
            verdict_code="signature_invalid",
        )

    # 6 asserts the signature IS cryptographically valid, so it cannot be reached over a failed
    # verification. It sits after the checks above for that reason and not by accident.
    compromised = [other for other in group if member(other, "status") == "compromised"]
    if compromised:
        entry = compromised[0]
        die(
            EXIT_COMPROMISED,
            "KEY COMPROMISED — the signature is cryptographically valid under key_id %r, but the\n"
            "registry marks that key compromised as of %s.\n\n"
            "WHAT THIS VERDICT CAN AND CANNOT ESTABLISH:\n\n"
            "  * The signature checks out against the published key.\n"
            "  * It does NOT establish that the issuer produced it. Anyone holding the compromised\n"
            "    private key could have.\n"
            "  * Separating a receipt signed BEFORE the compromise from one signed AFTER depends on\n"
            "    the signing time, which the receipt asserts about itself and an adversary holding\n"
            "    that key can backdate.\n\n"
            "Sound for honest history, advisory against a forger. Closing the gap requires anchoring\n"
            "signing times outside the issuing system; that is named future work.\n\n"
            "Exit code 6 is PROVISIONAL, pending reconciliation with the VIRP vocabulary."
            % (key_id, shown(member(entry, "status_changed_at"))),
            stream=sys.stdout,
        )

    # The window is half-open: valid_from <= occurred_at < valid_to. See VERDICTS.md for why the
    # published registries settle that convention rather than taste.
    if occurred < valid_from or (valid_to is not None and occurred >= valid_to):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the receipt says it was signed at %s, outside key_id %r's\n"
            "signing window [%s, %s).\n\n"
            "A retired key's signatures survive its retirement; a signature dated after the window\n"
            "closed was never covered by that rule. The window is half-open, so an occurred_at\n"
            "equal to valid_to is outside it.\n\n"
            "Sound for honest history, advisory against a forger: occurred_at is asserted by the\n"
            "receipt, and an adversary holding the key can backdate it."
            % (
                member(signed, "occurred_at"),
                key_id,
                member(entry, "valid_from"),
                member(entry, "valid_to"),
            ),
            verdict_code="signed_outside_key_validity",
        )

    # POST-QUANTUM BY POLICY AND A STRIPPED CO-SIGNATURE (above): after every other check, never hiding one; no flag
    # lifts the stripped refusal
    cosign = member(metadata, "cosign")
    if isinstance(cosign, dict) and member(cosign, "status") == "signed" and not carries_cosignature(receipt):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the signed metadata.cosign.status is \"signed\", and the receipt carries no\n"
            "co-signature (a member cosignature that is an object whose signature, key_id, signed_payload and\n"
            "receipt_hash are text): it was stripped. The receipt says it carries a post-quantum signature it does\n"
            "not carry.",
            verdict_code="cosignature_stripped",
        )
    # THE CUTOVER INSTANT (above): from the relying party's instant on, a verified ML-DSA-87 signature is required,
    # and no flag lifts that; before it, and with no instant, the receipt is judged as before
    cutover = opts.get("pq-required-from", PQ_REQUIRED_FROM_DEFAULT)
    pq_lines = []
    if cutover is not None and occurred >= timestamp(cutover):
        try:
            reason, pq_line = v0_post_quantum(receipt, payload, expected_hash, metadata, entries, occurred)
        except MldsaUnavailable as why:
            die(EXIT_USAGE, "usage: the receipt's ML-DSA-87 co-signature was not checked: %s. Nothing was judged." % why,
                verdict_code="mldsa87_unavailable_in_runtime")
        if reason is not None:
            die(
                EXIT_NO_TRUST,
                "TRUST NOT ESTABLISHED — the receipt says it was signed at %s, at or after %s, the instant from which a\n"
                "verified ML-DSA-87 (FIPS 204) signature is required, and none is established: %s.\n\n"
                "--allow-classical-only does not lift this: a record signed from that instant on carries a post-quantum\n"
                "signature that verifies, or it is refused." % (member(signed, "occurred_at"), cutover, reason),
                verdict_code="pq_missing",
            )
        pq_lines = [pq_line]
    elif "allow-classical-only" not in opts and any(isinstance(e, dict) and member(e, "algorithm") == "mldsa87"
                                                     for e in entries):
        die(
            EXIT_NO_TRUST,
            "TRUST NOT ESTABLISHED — the registry pins an ML-DSA-87 key, so a post-quantum signature over the receipt\n"
            "is expected, and this verifier checks no ML-DSA-87 signature (verify_offline.py does).\n\n"
            "--allow-classical-only accepts the Ed25519 signature alone under this registry.",
            verdict_code="pq_missing",
        )

    # A signature binds the receipt's position in its chain only when the signed bytes carry both
    # members. Nothing above requires either, so the note says which is absent.
    absent = [name for name in ("sequence", "previous_hash") if name not in signed]
    if absent:
        note = (
            "Note: the signed bytes carry no %s, so this signature does not bind the receipt's "
            "position in a chain." % " and no ".join(absent)
        )
    else:
        note = (
            "Note what this attests: the signed bytes carry the receipt's sequence and previous_hash, so\n"
            "a valid signature binds the receipt's POSITION IN ITS CHAIN as well as its content."
        )
    checkpoint_lines = []
    if checkpoint is not None:
        try:
            checkpoint_lines, judged = checkpoint_check(receipt, checkpoint)
        except CheckpointUsage as error:
            die(EXIT_USAGE, "usage: %s" % error)
        except MldsaUnavailable as why:
            die(EXIT_USAGE, "usage: the log checkpoint's ML-DSA-87 signature was not checked: %s. Nothing was judged."
                % why, verdict_code="mldsa87_unavailable_in_runtime")
        except CheckpointRefused as refusal:
            die(
                EXIT_NO_TRUST,
                "TRUST NOT ESTABLISHED — the log checkpoint: %s.\n\n"
                "The receipt's signature is valid under key_id %r. What is not established is the log's\n"
                "account of it: its inclusion under a checkpoint that the log key and the witnesses your\n"
                "policy names signed, not older than the tree size you hold." % (refusal, key_id),
                verdict_code=refusal.code,
            )
        held = checkpoint["held"]
        if "write-held-state" in checkpoint and (held is None or judged["size"] > held[0]):
            try:
                written = write_held_state(checkpoint["held-state"], checkpoint_state_text(judged), judged["origin"],
                                           judged["size"], checkpoint["held-before"], read_json)
            except ValueError as error:
                die(EXIT_USAGE, "usage: %s" % error)
            if written is not None:
                checkpoint_lines.append(written)

    print(
        "VERIFIED — signature is valid under key_id %r (status: %s).\n\n"
        "A retired key verifies exactly like an active one WITHIN ITS SIGNING WINDOW. Rotation does\n"
        "not invalidate receipts already issued; only new signing stops.\n\n"
        "%s" % (key_id, status, note)
    )
    for line in pq_lines + checkpoint_lines:
        print(line)
    print()
    for line in [PASS_LINE] + window_lines(signed, opts.get("at")):
        print(line)
    sys.exit(EXIT_VERIFIED)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except SystemExit:
        raise
    except BaseException as error:
        # Last resort, for an exception no check above foresaw. Exit 2 ("nothing was measured"),
        # because neither 0 nor 1 may be said of an input this file could not evaluate, and no
        # stack trace: the type of the exception is named so the defect can be reported.
        try:
            sys.stdout.flush()
            print(
                "internal error (%s): this verifier could not evaluate the input; nothing was measured."
                % type(error).__name__,
                file=sys.stderr,
            )
        finally:
            sys.exit(EXIT_USAGE)
