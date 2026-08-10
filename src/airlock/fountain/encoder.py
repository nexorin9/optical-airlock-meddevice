"""LTEncoder —— LT（luby transform）喷泉码编码器。

源码：github_ref/decimen-optical-transfer/shared/fountain.ts （lines 113-144）

数据布局：
    - 把 payload 切成 ceil(len/blockLen) 个 block（每块 blockLen 字节，最后一块可能短）
    - 块按 4 字节小端 word 放进 Uint32Array（words 数 = ceil(blockLen/4)）
    - encode(seq) 取 frameIndices(k, cdf, sessionId, seq) 对应块的 XOR（按 word）

跨实现 golden：
    tests/test_fountain_encode.py：
        - 跨实现 frameIndices 一致（已绑在 soliton 测试）
        - encode 输出 XOR 等式成立（同 d 个块 XOR 与 TS 等价）
        - 同 sessionId/seq 多次调用结果一致
"""

from __future__ import annotations

from airlock.fountain.soliton import frame_indices, soliton_cdf


class LTEncoder:
    """LT 喷泉码编码器。

    用法：
        enc = LTEncoder(payload_bytes, block_len=1465, session_id=0xBEEF)
        for seq in range(enc.k * 3):
            frame_block = enc.encode(seq)   # bytes, len == block_len
    """

    def __init__(self, payload: bytes, block_len: int, session_id: int):
        if block_len <= 0:
            raise ValueError("block_len must be > 0")
        # k = max(1, ceil(payload.length / blockLen))  与 TS 一字一句
        self.k = max(1, (len(payload) + block_len - 1) // block_len)
        self.words = (block_len + 3) // 4
        self.block_len = block_len
        self.session_id = session_id

        # 块按 4 字节 word 对齐放入 list[list[int]]（每个 word 0..2^32-1）
        self._blocks: list[list[int]] = []
        for b in range(self.k):
            start = b * block_len
            end = min((b + 1) * block_len, len(payload))
            chunk = payload[start:end]
            # 右侧按零填充至 block_len 字节，再按小端 word 切
            padded = chunk + b"\x00" * (self.words * 4 - len(chunk))
            words: list[int] = []
            for w in range(self.words):
                base = w * 4
                word = (
                    padded[base]
                    | (padded[base + 1] << 8)
                    | (padded[base + 2] << 16)
                    | (padded[base + 3] << 24)
                )
                words.append(word & 0xFFFFFFFF)
            self._blocks.append(words)

        self.cdf = soliton_cdf(self.k)

    def encode(self, seq: int) -> bytes:
        """生成 frame `seq` 的 XOR 负载（block_len 字节）。

        与 TS LTEncoder.encode 严格等价：
            idx = frameIndices(k, cdf, sessionId, seq)
            out = zeroed Uint32Array(words)
            for b in idx: out[w] ^= blocks[b][w]  for w in 0..words
            return Uint8Array(out.buffer, 0, blockLen)
        """
        idx = frame_indices(self.k, self.cdf, self.session_id, seq)
        out = [0] * self.words
        for b in idx:
            blk = self._blocks[b]
            for w in range(self.words):
                out[w] = (out[w] ^ blk[w]) & 0xFFFFFFFF

        # words → 4 字节小端 → 截前 block_len 字节
        out_bytes = bytearray(self.words * 4)
        for w, word in enumerate(out):
            out_bytes[w * 4 + 0] = word & 0xFF
            out_bytes[w * 4 + 1] = (word >> 8) & 0xFF
            out_bytes[w * 4 + 2] = (word >> 16) & 0xFF
            out_bytes[w * 4 + 3] = (word >> 24) & 0xFF
        return bytes(out_bytes[: self.block_len])

    # 便于测试断言的属性
    @property
    def blocks(self) -> list[list[int]]:
        """暴露块 word 数组（只读视图，外部不要修改）。"""
        return self._blocks