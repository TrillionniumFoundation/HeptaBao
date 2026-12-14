"""Parsed-byte contracts for the selected original integrity helpers.

All digests, HMAC padding, key reduction, hexadecimal encoding and source-domain
framing execute HIA. This module only names entry points and test buffers.

durable_digest32(domain, payload, output) emits the original SHA-256 over
u64-LE domain length, domain, u64-LE payload length, payload. The combined domain
and payload profile is 524288 bytes. recovery_reference(binding32, generation,
sequence, output) emits the original 32 lowercase hex bytes of digest[0..16].
snapshot_sums(metadata, state_digest32, output) emits exactly 152 bytes, with
two spaces before each fixed filename and a newline after each of the two rows.
hmac_sha256_tag(material,input,output) emits the actual transit sha2-256 tag.
hmac_sha256_verify(material,input,tag) returns the original boolean as 0/1.

Metadata, HMAC material, HMAC input and supplied tag are individually bounded to
524288 bytes. A tag of any admitted length other than 32 compares false. Buffers
are raw bytes, including NUL and non-UTF-8, with no implicit domain suffix.
Success returns the written length (32 or 152), or the verification boolean.
New profile errors: 256 input bound, 257 fixed-width typed argument, 258 output
too small, 259 private SHA failure. Admission precedes all publication, normal
errors preserve every caller output byte, and successful output tails survive.
Invalid fixed-width arguments precede other admission errors for recovery/sums;
input bounds precede output capacity otherwise.

Every private allocated buffer is zeroed on normal exits before release. This
does not establish compiler/machine constant-time behavior, provider security,
zeroization on traps/process termination, caller-buffer erasure, authenticated
durability, complete transit API migration or Rust Drop equivalence. Other
algorithms, server JSON/base64/version handling, key storage, randomness, AEAD,
backup/container parsing and actual server dispatch remain outside this surface.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (ROOT/"hia/src/server_integrity_sha256.hepta", ROOT/"hia/src/server_integrity.hepta")
EXPORTS = tuple("server_integrity_"+name for name in (
    "durable_digest32", "recovery_reference", "snapshot_sums", "hmac_sha256_tag", "hmac_sha256_verify"))
ENTRIES = dict(zip(("digest", "recovery", "sums", "tag", "verify"), EXPORTS))
MAX_INPUT = 524288
BOUND = 256
WIRE = 257
OUTPUT_SMALL = 258
INTERNAL = 259


def sentinel(length):
    return bytes([0xA5]) * length


def native_case(case, *, tail=17):
    operation, *arguments = case
    if operation != "verify":
        arguments.append(sentinel((152 if operation == "sums" else 32) + tail))
    return ENTRIES[operation], arguments
