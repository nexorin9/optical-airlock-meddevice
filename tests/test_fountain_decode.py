"""LTDecoder peel-cascade and loss-tolerance tests."""

from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.fountain.decoder import LTDecoder
from airlock.fountain.encoder import LTEncoder


def _decode(payload: bytes, *, loss: float, seed: int = 7) -> tuple[LTDecoder, bytes]:
    block_len = 1465
    session_id = 0x4A21
    encoder = LTEncoder(payload, block_len, session_id)
    decoder = LTDecoder(encoder.k, block_len, session_id, len(payload))
    rng = random.Random(seed)

    # An LT stream is endless. Simulate channel erasures rather than deleting a
    # fixed finite prefix, and stop as soon as the peel cascade completes.
    for seq in range(encoder.k * 20):
        if rng.random() < loss:
            continue
        decoder.add_frame(seq, encoder.encode(seq))
        if decoder.is_complete:
            break

    restored = decoder.assemble()
    assert restored is not None, (
        f"decoder incomplete after {decoder.frames_new} unique frames: "
        f"{decoder.solved_count}/{encoder.k} blocks"
    )
    return decoder, restored


def test_random_thirty_percent_frame_loss_recovers_200kb_payload() -> None:
    payload = bytes((index * 31 + 17) & 0xFF for index in range(200 * 1024))
    decoder, restored = _decode(payload, loss=0.30)
    assert restored == payload
    assert decoder.is_complete


def test_seen_sequence_rejects_duplicate_without_progress_pollution() -> None:
    payload = b"device-export\n" * 500
    encoder = LTEncoder(payload, 256, 33)
    decoder = LTDecoder(encoder.k, 256, 33, len(payload))
    block = encoder.encode(0)

    assert decoder.add_frame(0, block) is True
    first_solved = decoder.solved_count
    assert decoder.add_frame(0, bytes(reversed(block))) is False
    assert decoder.frames_new == 1
    assert decoder.frames_dup == 1
    assert decoder.solved_count == first_solved


def test_arrival_progress_is_distinct_from_peel_progress() -> None:
    payload = bytes((index * 11) & 0xFF for index in range(1465 * 64))
    encoder = LTEncoder(payload, 1465, 0xBEEF)
    decoder = LTDecoder(encoder.k, 1465, 0xBEEF, len(payload))

    divergence_observed = False
    for seq in range(encoder.k * 8):
        decoder.add_frame(seq, encoder.encode(seq))
        if decoder.frames_new != decoder.solved_count:
            divergence_observed = True
        if decoder.is_complete:
            break

    assert divergence_observed
    assert decoder.frames_new >= decoder.solved_count
    assert decoder.assemble() == payload


def test_peel_order_and_result_are_deterministic() -> None:
    payload = bytes((index * 7 + 3) & 0xFF for index in range(48 * 257))
    encoder = LTEncoder(payload, 257, 0xCAFE)
    sequence = list(range(encoder.k * 8))

    decoders = [LTDecoder(encoder.k, 257, 0xCAFE, len(payload)) for _ in range(2)]
    traces: list[list[int]] = [[], []]
    for decoder_index, decoder in enumerate(decoders):
        for seq in sequence:
            decoder.add_frame(seq, encoder.encode(seq))
            traces[decoder_index].append(decoder.solved_count)
            if decoder.is_complete:
                break

    assert traces[0] == traces[1]
    assert decoders[0].assemble() == payload
    assert decoders[1].assemble() == payload


def test_short_final_block_is_trimmed_to_total_length() -> None:
    payload = bytes(range(251)) * 17 + b"tail"
    decoder, restored = _decode(payload, loss=0.20, seed=19)
    assert restored == payload
    assert len(restored) == decoder.total_len
