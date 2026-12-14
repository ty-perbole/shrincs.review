#!/usr/bin/env python3
"""Clean-room reproduction for FND-020417 (TASK-026482).

Models starius/flockroot @ 246f2559e7447f2471f5b0cddfb625232b7ce00d:
  - src/proof.rs compact_metadata::serialize (L309-346) & deserialize (L348-441)
  - src/proof.rs batch_compression_count (L155-159)
  - src/shrincs.rs StatefulSignature::parse (L144-167)
  - src/trace.rs build_stateful_trace_from_metadata (L384-406)

Shows that compact_metadata::{serialize, deserialize} accept leaf_depth == 0
(with leaf_index == 0 and index_bytes == 0), while StatefulSignature::parse,
build_stateful_trace_from_metadata, and batch_compression_count all reject it.
"""
HASH_SIZE = 16
WOTS_C_CHAIN_COUNT = 128
FXMSS_HEIGHT = 255
STATEFUL_SIGNATURE_FIXED_SIZE = HASH_SIZE + 8 + 2 + WOTS_C_CHAIN_COUNT * HASH_SIZE  # 2074
STATEFUL_SIGNATURE_SIZE_MIN = STATEFUL_SIGNATURE_FIXED_SIZE + HASH_SIZE  # 2090
COMPACT_VERSION = 1


def div_ceil(a: int, b: int) -> int:
    return (a + b - 1) // b


def compact_serialize_stateful(leaf_depth: int, leaf_index: int, grind_digest: bytes) -> bytes:
    assert 0 <= leaf_depth <= 255 and len(grind_digest) == 16
    if leaf_depth > FXMSS_HEIGHT:  # src/proof.rs L324 (dead code on u8; omits leaf_depth == 0)
        raise ValueError("stateful leaf depth exceeds limit")
    index_bytes = div_ceil(leaf_depth, 8)  # 0 when leaf_depth == 0
    if leaf_depth < 64 and leaf_index >= (1 << leaf_depth):  # L330: 0 >= 1 is False
        raise ValueError("stateful leaf index exceeds depth")
    encoded = bytearray([COMPACT_VERSION, 1, 0, 0])  # version=1, count=1, tag=0 (stateful)
    encoded.append(leaf_depth)
    encoded.extend(leaf_index.to_bytes(8, "big")[8 - index_bytes:])  # [8:] == b""
    encoded.extend(grind_digest)
    return bytes(encoded)


def compact_deserialize_single(encoded: bytes):
    assert encoded[0] == COMPACT_VERSION
    count = int.from_bytes(encoded[1:3], "little")
    assert count == 1
    tag_bytes = div_ceil(count, 8)
    stateless = (encoded[3] & 1) == 1
    assert not stateless
    cursor = 3 + tag_bytes
    leaf_depth = encoded[cursor]
    cursor += 1
    if leaf_depth > FXMSS_HEIGHT:  # src/proof.rs L403 (omits leaf_depth == 0)
        raise ValueError("stateful leaf depth exceeds limit")
    index_bytes = div_ceil(leaf_depth, 8)  # 0 when leaf_depth == 0
    if leaf_depth % 8 != 0 and index_bytes != 0 and (encoded[cursor] >> (leaf_depth % 8)) != 0:
        raise ValueError("stateful leaf index exceeds depth")
    leaf_index_bytes = bytearray(8)
    leaf_index_bytes[8 - index_bytes:] = encoded[cursor : cursor + index_bytes]
    cursor += index_bytes
    leaf_index = int.from_bytes(leaf_index_bytes, "big")
    grind_digest = encoded[cursor : cursor + 16]
    cursor += 16
    assert cursor == len(encoded)
    return {"leaf_depth": leaf_depth, "leaf_index": leaf_index, "grind_digest": grind_digest.hex()}


def stateful_signature_parse(sig_len: int):
    # src/shrincs.rs L146-154
    if sig_len < STATEFUL_SIGNATURE_SIZE_MIN or (sig_len - STATEFUL_SIGNATURE_FIXED_SIZE) % HASH_SIZE != 0:
        return f"Err(SignatureLength({sig_len}))"
    return f"Ok(leaf_depth={(sig_len - STATEFUL_SIGNATURE_FIXED_SIZE) // HASH_SIZE})"


def batch_compression_count_check(leaf_depth: int):
    # src/proof.rs L156-159
    if not (leaf_depth > 0 and leaf_depth <= FXMSS_HEIGHT):
        return "Err(stateful leaf depth exceeds limit)"
    return "Ok"


def main() -> None:
    grind = bytes.fromhex("00112233445566778899aabbccddeeff")
    wire = compact_serialize_stateful(0, 0, grind)
    decoded = compact_deserialize_single(wire)
    synth_len = STATEFUL_SIGNATURE_FIXED_SIZE + 0 * HASH_SIZE  # src/trace.rs L384-388

    print(f"compact_metadata::serialize(leaf_depth=0, leaf_index=0) -> OK ({len(wire)}B): {wire.hex()}")
    print(f"compact_metadata::deserialize(wire)                     -> OK: {decoded}")
    print(f"StatefulSignature::parse(len={synth_len})                      -> {stateful_signature_parse(synth_len)}")
    print(f"build_stateful_trace_from_metadata(leaf_depth=0)        -> {stateful_signature_parse(synth_len)}")
    print(f"batch_compression_count(leaf_depth=0)                   -> {batch_compression_count_check(0)}")

    assert decoded["leaf_depth"] == 0 and decoded["leaf_index"] == 0
    assert stateful_signature_parse(synth_len).startswith("Err(")
    assert batch_compression_count_check(0).startswith("Err(")
    print("REPRODUCED: compact_metadata accepts leaf_depth == 0 while parser, trace builder, and verifier reject it.")


if __name__ == "__main__":
    main()
