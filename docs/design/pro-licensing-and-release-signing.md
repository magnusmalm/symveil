# Pro licensing and release signing

This is a design note for planned hardening. It adds no signer, no verifier,
no key, and no CI step. It does not change the free-tier proxy.

## Context

The work is planned. It is not an emergency response, and it is not tied to
an incident.

On 2026-12-02 the NSA advised an immediate transition to post-quantum
cryptography for national-security systems:
[NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The same day, ONCD, NSA, and CISA said recent advances do not present an
immediate and widespread threat to the cryptography those advances affect:
[joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
Those two statements sit together. Start the transition in new signatures.
Do not treat the current software as already broken.

NIST approved the first post-quantum standards in 2024: FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). The announcement is
[Post-Quantum Cryptography FIPS Approved](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved).
FIPS 203 is a key-encapsulation mechanism. It is not a signature and this
note does not use it. FIPS 205 (SLH-DSA) is a signature this note does not
select. The post-quantum signature below is FIPS 204 (ML-DSA).

Parameter choice for national-security systems is the
[CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
Where that suite is the requirement, the post-quantum half is ML-DSA-87.
Everywhere else, the post-quantum half is ML-DSA-65. This note does not
decide that any deployment is in CNSA 2.0 scope.

## Current state

Checked at `f57aac9`, the current `main` of this free-tier repository.

`.github/workflows/ci.yml` is the only workflow. The `test` job checks
formatting, runs clippy, runs shellcheck on the launch scripts, checks that
the learn crate did not gain a network dependency, and runs the test suite,
including the leak measurement. The `bench` job runs `scripts/bench.sh
--quick` and is marked non-gating. Neither job signs a binary, publishes a
release, or reads a license. The workflow file does not name a signing key.

A search of this tree finds no license-key type, no license check, and no
release-signing step. Nothing here uses Ed25519 or ML-DSA. The `license`
field in the Cargo manifests is the Apache-2.0 package license, not a
product license. The word "signature" does appear on the proxy path: the
proxy forwards a model-issued thinking signature as opaque request bytes.
That value is not a SymVeil signature, and this note does not change that
path.

The Pro licensing implementation lives outside this repository. It was not
in the tree that was checked, and it has not been audited here. Its current
algorithm is unknown. This note specifies new signatures. It does not
describe that outside code.

## Signatures

Every signature the product will create or verify is one of these three.
The algorithm column is what this design starts with. The rotation section
is what adds the second algorithm. Nothing new uses RSA. Nothing new uses
ECDSA.

| Signature | Algorithm | Expected lifetime | Verifier |
| --- | --- | --- | --- |
| License token | Ed25519 over the canonical payload. After the rotation, the same payload also requires ML-DSA-65, or ML-DSA-87 where CNSA 2.0 applies. | The `exp` claim. The signer sets it at most 30 days ahead. | The Pro binary, with the public key set compiled into that binary. That program is not in this repo. |
| Update manifest | Same as the license token. | The `exp` claim. The signer sets it at most 7 days ahead. A newer manifest is what clients should use next. | The updater in the installed binary, before it acts on the manifest. |
| Release artifact | Same algorithms. The payload binds a file name, a byte length, and the SHA-384 of the file. The signature is not over the raw file bytes. | Until that artifact is withdrawn. No `exp`. The `kid` that signed it stays in the shipped public key set until then. | The updater, once the file is local, by hashing the file and checking the signature. The same check can be done offline with the shipped public keys. |

Ed25519 means pure Ed25519 as in RFC 8032. It is not Ed25519ph and not
Ed25519ctx. ML-DSA means pure ML-DSA as in FIPS 204, over the same canonical
payload bytes, not HashML-DSA. The payload is small, so both algorithms can
sign one byte string.

SHA-384 (FIPS 180-4) is the artifact digest stored inside the payload. It is
not the signature algorithm. SHA-256 is not used for these new blobs. CNSA
2.0 names SHA-384 and SHA-512, and SHA-384 is a reasonable digest for the
other builds as well.

## Signed blob

Each signed blob is one JSON object with two fields:

- `payload`. The object that is signed. The signature bytes do not cover
  anything outside this object.
- `signatures`. An array of signature objects. It is not signed.

Each signature object has three fields:

- `alg`. The algorithm name. The only names this design defines are
  `Ed25519`, `ML-DSA-65`, and `ML-DSA-87`.
- `kid`. A public key id. It is not secret. It selects one key of that
  `alg` from the verifier's key set. Examples: `ed25519-2026-a`,
  `mldsa65-2026-a`, `mldsa87-2026-a`.
- `sig`. Standard base64 (RFC 4648, with padding, no whitespace, no
  line breaks) of the raw signature.

The signed message is the RFC 8785 (JCS) canonical form of `payload`, as
UTF-8. Keys are sorted. There is no insignificant whitespace. Integers are
base 10 with no sign, no leading zero, and no decimal point. A verifier
rebuilds that byte string from the parsed payload and checks the signature
over those bytes. Pretty-printed JSON is not the signed message.

A license token signed with the first algorithm looks like this. The
signature value is a placeholder, not a signature.

```json
{
  "payload": {
    "exp": 1767225600,
    "kind": "license",
    "license_id": "example-license",
    "product": "symveil-pro",
    "v": 1
  },
  "signatures": [
    {
      "alg": "Ed25519",
      "kid": "ed25519-2026-a",
      "sig": "base64-of-the-raw-signature"
    }
  ]
}
```

`exp` here is `2026-01-01T00:00:00Z`, inside the 30-day rule only if the
token was signed no earlier than 30 days before that instant. `v` is the
payload format, starting at 1.

The canonical bytes for that payload are:

```text
{"exp":1767225600,"kind":"license","license_id":"example-license","product":"symveil-pro","v":1}
```

An update manifest uses `"kind":"manifest"` and lists artifacts. Each
artifact object has `name` (the file name only), `size` (byte length), and
`sha384` (lowercase hex). A release-artifact blob is a detached signature
with `"kind":"artifact"` and those same three fields for one file. The
verifier hashes the local file with SHA-384 and rejects the blob if the
digest or the length differs.

After the rotation, the same payload has two signature objects. Order does
not matter. The verifier looks up `alg` and `kid`. It does not trust
position.

```json
{
  "signatures": [
    {
      "alg": "Ed25519",
      "kid": "ed25519-2026-a",
      "sig": "base64-of-the-raw-ed25519-signature"
    },
    {
      "alg": "ML-DSA-65",
      "kid": "mldsa65-2026-a",
      "sig": "base64-of-the-raw-ml-dsa-65-signature"
    }
  ]
}
```

A CNSA 2.0 build uses `ML-DSA-87` and a `mldsa87-...` kid in that second
object instead. A single blob does not carry both ML-DSA parameter sets. A
verifier built for one set does not accept the other set's `alg`.

The verifier rejects a blob when any of these are true:

- A required `alg` is missing, or the same `alg` appears twice.
- `alg` is not a name this binary knows. `RS256`, `RS512`, `PS256`,
  `ES256`, `ES384`, `RSA`, and `ECDSA` are not known names, so they fail.
  An unknown name also fails. The verifier does not skip unknown algorithms.
- `kid` is missing from the trust set for that `alg`.
- The signature bytes do not verify under that public key.
- A license token or a manifest is expired, or its `exp` is further ahead
  than the maximum for that kind (30 days for a license, 7 days for a
  manifest).
- An artifact blob's `sha384` or `size` does not match the local file.

Failing closed on an unknown `alg` is what makes the `alg` field safe to
add. A blob cannot change algorithm by using a string the verifier was not
built to check.

## Keys

The private signing key stays offline. It is generated and used on a machine
that does not build the product and does not run CI. It is not committed,
not put in the workflow, and not compiled into a binary. `.github/workflows/ci.yml`
has nowhere to put it today, and this note does not add a place.

The binary ships the public key set. Each entry is `kid`, `alg`, and the raw
public key. An Ed25519 public key is 32 bytes. An ML-DSA-65 public key is
1952 bytes. An ML-DSA-87 public key is 2592 bytes (FIPS 204). The set can
hold more than one key for one algorithm, which is how a successor key is
distributed before it is used.

The first release that implements this note ships two Ed25519 public keys,
`ed25519-2026-a` and `ed25519-2026-b`. Signing uses `ed25519-2026-a`. The
private half of `ed25519-2026-b` stays offline and unused, as a successor.
Losing one private key does not require a new binary before a known
successor can sign.

## Rotation

Adding an algorithm takes a published window, because a binary that does not
know the new `alg` rejects any blob that contains it. Rotating a `kid`
inside an algorithm the verifier already trusts does not take that window
when the new public key is already in the shipped set.

1. Sign new license tokens, manifests, and artifact blobs with `Ed25519`
   only. The required set is that one algorithm.
2. Ship a binary that knows `ML-DSA-65` (or `ML-DSA-87` on a CNSA 2.0
   build), includes that public key, and still requires only `Ed25519`.
   That binary's own release blob is still signed with `Ed25519` only, so
   the previous binary can accept the update. If the ML-DSA signature is
   present, this binary checks it and rejects the blob when the check
   fails. Absence is still allowed.
3. In the notes for that release, publish the cutoff as a UTC instant. The
   same instant is compiled into the binary. The window is 90 days from the
   publication of that release to the cutoff. During those 90 days, signers
   still attach only the Ed25519 signature, so binaries that have not been
   updated keep working.
4. At the cutoff, signers attach both signatures, over the same canonical
   payload. Verifiers from step 2 require both. A blob with only Ed25519 is
   rejected. A blob that drops or forges the ML-DSA signature is rejected.
   Ed25519 stays required. This note does not retire it.
5. A binary from before step 2 does not know the new `alg`, so it rejects
   dual-signed blobs. That is why the 90 days exist. After the cutoff, an
   installation that did not take the step 2 update cannot verify new
   tokens, manifests, or artifact signatures until it is updated.

A later `kid` rotation uses the spare key if that public key is already
shipped. Otherwise it uses the same 90-day shape: ship the public key under
a signature from the current key, publish the cutoff, then start signing
with the new `kid`. Artifact signatures are the exception to a hard cutover.
The `kid` that signed an artifact stays trusted until that artifact is
withdrawn, even if new artifacts use a newer `kid`. License tokens and
manifests are short-lived, so they move to the new `kid` at the cutoff and
the old ones expire on their own `exp`.

The verifier's cutoff uses the local clock and the compiled instant. A clock
set backward only delays the moment when ML-DSA becomes required. It does
not make a bad signature verify. A clock set forward can require the second
signature early. Signers and verifiers need a clock in the same rough range.
This note does not add a network time check.

## Out of scope

This note does not implement Pro licensing, choose a price, or connect a
build to a signer. It does not claim the outside licensing code already
matches this format. It does not add RSA or ECDSA for compatibility. It does
not put a private key in CI. It does not change free-tier redaction, the
vault, or the proxy's TLS.
