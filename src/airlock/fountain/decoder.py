"""LT fountain decoder compatible with the optical sender implementation."""

from __future__ import annotations

from dataclasses import dataclass

from airlock.fountain.soliton import frame_indices, soliton_cdf


@dataclass(eq=False)
class _PendingFrame:
    indices: set[int]
    words: list[int]


def _bytes_to_words(block: bytes, words: int, block_len: int) -> list[int]:
    padded = block[:block_len] + b"\x00" * (words * 4 - min(len(block), block_len))
    return [
        int.from_bytes(padded[offset : offset + 4], "little")
        for offset in range(0, words * 4, 4)
    ]


def _xor_into(dst: list[int], src: list[int]) -> None:
    for index in range(len(dst)):
        dst[index] = (dst[index] ^ src[index]) & 0xFFFFFFFF


class LTDecoder:
    """Peel LT frames into their original source blocks.

    ``frames_new`` tracks accepted unique frame arrivals. It intentionally does
    not mirror ``solved_count``: peeling is back-loaded, while arrivals provide
    the stable progress signal used by the receiver UI.
    """

    def __init__(self, k: int, block_len: int, session_id: int, total_len: int):
        if k <= 0 or block_len <= 0 or total_len < 0:
            raise ValueError("invalid decoder dimensions")
        self.k = k
        self.block_len = block_len
        self.session_id = session_id
        self.total_len = total_len
        self.words = (block_len + 3) // 4
        self.cdf = soliton_cdf(k)
        self.solved: list[list[int] | None] = [None] * k
        self.by_block: dict[int, set[_PendingFrame]] = {}
        self.seen: set[int] = set()
        self.solved_count = 0
        self.frames_new = 0
        self.frames_dup = 0

    @property
    def is_complete(self) -> bool:
        return self.solved_count >= self.k

    def add_frame(self, seq: int, block: bytes) -> bool:
        """Add one frame; return ``False`` only when ``seq`` is a duplicate."""
        if seq in self.seen:
            self.frames_dup += 1
            return False
        self.seen.add(seq)
        self.frames_new += 1
        if self.is_complete:
            return True

        indices = set(frame_indices(self.k, self.cdf, self.session_id, seq))
        words = _bytes_to_words(block, self.words, self.block_len)
        for source_index in tuple(indices):
            solved = self.solved[source_index]
            if solved is not None:
                _xor_into(words, solved)
                indices.remove(source_index)

        if not indices:
            return True
        if len(indices) == 1:
            self._resolve(next(iter(indices)), words)
            return True

        pending = _PendingFrame(indices, words)
        for source_index in indices:
            self.by_block.setdefault(source_index, set()).add(pending)
        return True

    def _resolve(self, first_index: int, first_words: list[int]) -> None:
        queue = [(first_index, first_words)]
        while queue:
            source_index, words = queue.pop()
            if self.solved[source_index] is not None:
                continue
            self.solved[source_index] = words
            self.solved_count += 1

            waiting = self.by_block.pop(source_index, None)
            if waiting is None:
                continue
            for pending in tuple(waiting):
                _xor_into(pending.words, words)
                pending.indices.discard(source_index)
                if len(pending.indices) == 1:
                    remaining = next(iter(pending.indices))
                    other_waiting = self.by_block.get(remaining)
                    if other_waiting is not None:
                        other_waiting.discard(pending)
                    if self.solved[remaining] is None:
                        queue.append((remaining, pending.words))

    def assemble(self) -> bytes | None:
        if not self.is_complete:
            return None
        output = bytearray(self.total_len)
        for source_index, words in enumerate(self.solved):
            assert words is not None
            start = source_index * self.block_len
            length = min(self.block_len, self.total_len - start)
            if length <= 0:
                continue
            block = b"".join(word.to_bytes(4, "little") for word in words)
            output[start : start + length] = block[:length]
        return bytes(output)

    # Source-compatible aliases used by integration layers.
    addFrame = add_frame

    @property
    def solvedCount(self) -> int:
        return self.solved_count

    @property
    def framesNew(self) -> int:
        return self.frames_new

    @property
    def framesDup(self) -> int:
        return self.frames_dup
