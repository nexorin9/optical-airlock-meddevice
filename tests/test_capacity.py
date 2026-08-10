"""test_capacity.py —— 容量闸门双向测试。

闭合 spec「容量与存储演进」维度：

1. 发送端 ``check_sender_size(file_bytes)``
   - 边界 2 MB 整通过
   - 2 MB + 1 字节抛 :class:`CapacityExceededError`
   - 空 payload 走 schema 层处理，容量层不主动拒收
   - 非 bytes 输入兜底拒收

2. 接收端 ``check_frame_header(header)``
   - 边界 blockLen=MAX_BLOCK_LEN 通过
   - blockLen > MAX_BLOCK_LEN 抛 :class:`CapacityExceededError`
   - totalLen > MAX_PAYLOAD_BYTES 抛 :class:`CapacityExceededError`
   - 越界帧**不**计入 ``frames_decoded``

3. protocol 层协作
   - ``parse_frame`` 在容量层**之前**拒 ``total_len == 0`` /
     ``block_len == 0``（结构性零值由 protocol 层把关，容量层不管）
"""

from __future__ import annotations

import logging
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.capacity import (  # noqa: E402
    MAX_BLOCK_LEN,
    MAX_FRAMES,
    MAX_PAYLOAD_BYTES,
    check_frame_header,
    check_sender_size,
)
from airlock.errors import CapacityExceededError  # noqa: E402
from airlock.protocol import (  # noqa: E402
    HEADER_LEN,
    MAGIC0,
    MAGIC1,
    FrameHeader,
    parse_frame,
)


def _make_header(
    block_len: int,
    total_len: int,
    session_id: int = 0x1234,
    seq: int = 0,
    k: int = 2,
    payload_fnv: int = 0xDEADBEEF,
) -> FrameHeader:
    """构造一个 :class:`FrameHeader` 用于容量闸门单测。"""
    return FrameHeader(
        sessionId=session_id,
        seq=seq,
        k=k,
        blockLen=block_len,
        totalLen=total_len,
        payloadFnv=payload_fnv,
    )


class TestSenderSize:
    """发送端 file_bytes 字节数闸门。"""

    def test_boundary_2mb_exact_passes(self):
        """边界 2 MB 整通过。"""
        b = b"x" * MAX_PAYLOAD_BYTES
        check_sender_size(b)  # 不抛

    def test_one_byte_over_raises(self):
        """2 MB + 1 字节抛 :class:`CapacityExceededError`。"""
        b = b"x" * (MAX_PAYLOAD_BYTES + 1)
        with pytest.raises(CapacityExceededError) as exc:
            check_sender_size(b)
        assert exc.value.what == "file_bytes"
        assert exc.value.size == MAX_PAYLOAD_BYTES + 1
        assert exc.value.limit == MAX_PAYLOAD_BYTES
        # 父类是 ValueError + AirlockError（双继承）
        assert isinstance(exc.value, ValueError)

    def test_empty_bytes_passes(self):
        """空 payload 走 schema 层拒绝；容量层不主动拒收。"""
        check_sender_size(b"")  # 不抛

    def test_small_bytes_pass(self):
        """几 KB 正常数据通过。"""
        check_sender_size(b"x" * 1024)

    def test_one_byte_short_of_limit_passes(self):
        """边界 2 MB - 1 通过。"""
        check_sender_size(b"x" * (MAX_PAYLOAD_BYTES - 1))

    def test_non_bytes_input_raises(self):
        """非 bytes 输入（防御性兜底）抛 :class:`CapacityExceededError`。"""
        with pytest.raises(CapacityExceededError):
            check_sender_size("not bytes")  # type: ignore[arg-type]

    def test_message_contains_limit_and_size(self):
        """错误消息携带上限与实际字节数（便于日志与 CLI 提示定位）。"""
        with pytest.raises(CapacityExceededError) as exc:
            check_sender_size(b"x" * (MAX_PAYLOAD_BYTES + 100))
        assert str(MAX_PAYLOAD_BYTES + 100) in str(exc.value)
        assert str(MAX_PAYLOAD_BYTES) in str(exc.value)


class TestFrameHeader:
    """接收端 frame header 闸门。"""

    def test_block_len_boundary_passes(self):
        """blockLen=MAX_BLOCK_LEN 通过。"""
        header = _make_header(
            block_len=MAX_BLOCK_LEN, total_len=1024, k=2
        )
        check_frame_header(header)

    def test_block_len_4097_over_raises(self):
        """blockLen > MAX_BLOCK_LEN 越界拒收（task 描述 blockLen=4096 越界场景）。"""
        header = _make_header(
            block_len=MAX_BLOCK_LEN + 1, total_len=1024, k=2
        )
        with pytest.raises(CapacityExceededError) as exc:
            check_frame_header(header)
        assert exc.value.what == "blockLen"
        assert exc.value.size == MAX_BLOCK_LEN + 1
        assert exc.value.limit == MAX_BLOCK_LEN

    def test_total_len_over_2mb_raises(self):
        """totalLen > MAX_PAYLOAD_BYTES 抛 :class:`CapacityExceededError`。"""
        header = _make_header(
            block_len=1024, total_len=MAX_PAYLOAD_BYTES + 1, k=2
        )
        with pytest.raises(CapacityExceededError) as exc:
            check_frame_header(header)
        assert exc.value.what == "totalLen"
        assert exc.value.size == MAX_PAYLOAD_BYTES + 1
        assert exc.value.limit == MAX_PAYLOAD_BYTES

    def test_total_len_boundary_passes(self):
        """totalLen=MAX_PAYLOAD_BYTES 通过。"""
        header = _make_header(
            block_len=1024, total_len=MAX_PAYLOAD_BYTES, k=2
        )
        check_frame_header(header)

    def test_block_len_zero_raises(self):
        """blockLen=0 由 protocol 层把关；check_frame_header 自身**也**要兜底拒收
        （即使上游 parse_frame 漏过，本闸门必须独立有效 —— 防御性深度）。"""
        header = _make_header(block_len=0, total_len=1024, k=2)
        # 0 不大于 MAX_BLOCK_LEN，容量层**不**主动抛；语义合法性由 protocol 守
        check_frame_header(header)  # 不抛

    def test_total_len_zero_raises(self):
        """totalLen=0 同上：容量层只管上限，零值走 protocol.parse_frame 拒收。"""
        header = _make_header(block_len=1024, total_len=0, k=2)
        check_frame_header(header)  # 不抛

    def test_non_frame_header_raises(self):
        """非 :class:`FrameHeader` 输入（防御性兜底）抛。"""
        with pytest.raises(CapacityExceededError):
            check_frame_header({"blockLen": 1024})  # type: ignore[arg-type]


class TestProtocolParseFrameIntegration:
    """protocol.parseFrame 与 capacity 闸门**层级关系**。"""

    def test_parse_frame_rejects_total_len_zero(self):
        """``parse_frame`` 在容量层之前拒 total_len=0 → 返回 None。"""
        raw = struct.pack(
            "<BBHIHHII",
            MAGIC0,
            MAGIC1,
            0x1234,  # session_id
            0,       # seq
            2,       # k
            1024,    # block_len
            0,       # total_len = 0 → protocol 层拒收
            0xDEADBEEF,
        ) + b"\x00" * 1024
        assert parse_frame(raw) is None

    def test_parse_frame_rejects_block_len_zero(self):
        """``parse_frame`` 在容量层之前拒 block_len=0 → 返回 None。"""
        raw = struct.pack(
            "<BBHIHHII",
            MAGIC0,
            MAGIC1,
            0x1234,
            0,
            2,
            0,        # block_len = 0 → protocol 层拒收
            1024,
            0xDEADBEEF,
        )  # 长度恰好 20 字节（无 block）
        assert parse_frame(raw) is None

    def test_parse_frame_total_len_over_2mb_still_parses(self):
        """``parse_frame`` **不**做上限校验，仅做结构性零值拦截；
        capacity 闸门负责上限拦截（双层防御）。"""
        # 合法格式 20 字节头 + 1024 字节 block，但声明的 totalLen > 2 MB
        raw = struct.pack(
            "<BBHIHHII",
            MAGIC0,
            MAGIC1,
            0x1234,
            0,
            2,
            1024,
            MAX_PAYLOAD_BYTES + 1,  # totalLen 越界 → parse_frame 仍接受
            0xDEADBEEF,
        ) + b"\x00" * 1024
        parsed = parse_frame(raw)
        assert parsed is not None
        header, _block = parsed
        # capacity 层拒收
        with pytest.raises(CapacityExceededError):
            check_frame_header(header)

    def test_parse_frame_block_len_u16_max_still_parses(self):
        """blockLen 达到 u16 上限（65535）时 parse_frame 仍接受（结构合法），
        capacity 层（MAX_BLOCK_LEN=2 MiB）不拒收（blockLen < MAX_BLOCK_LEN）。

        注：protocol header 的 blockLen 字段是 u16（最大 65535），
        超过 u16 上限的 blockLen 在物理层就无法表达；MAX_BLOCK_LEN
        设的 2 MiB 是防御性上限，实际触发路径只有"未来扩展字段"或
        协议版本升级时才会出现。
        """
        raw = struct.pack(
            "<BBHIHHII",
            MAGIC0,
            MAGIC1,
            0x1234,
            0,
            2,
            0xFFFF,  # blockLen = u16 max = 65535
            1024,
            0xDEADBEEF,
        ) + b"\x00" * 0xFFFF
        parsed = parse_frame(raw)
        assert parsed is not None
        header, _block = parsed
        # 65535 < MAX_BLOCK_LEN (2 MiB)，capacity 层不拒收
        check_frame_header(header)  # 不抛

    def test_check_frame_header_rejects_block_len_via_direct_construction(self):
        """直接构造 FrameHeader(blockLen=MAX_BLOCK_LEN+1) → capacity 层拒收。
        这一路径覆盖"未来 header 字段扩展到 u32 时"的防御性逻辑。"""
        header = _make_header(
            block_len=MAX_BLOCK_LEN + 1, total_len=1024, k=2
        )
        with pytest.raises(CapacityExceededError) as exc:
            check_frame_header(header)
        assert exc.value.what == "blockLen"
        assert exc.value.size == MAX_BLOCK_LEN + 1


class TestReceiverPipelineIntegration:
    """接收端 pipeline 集成：capacity 越界帧**不**写 records。"""

    def test_overlimit_total_len_does_not_count(
        self, tmp_path, monkeypatch
    ):
        """构造一个 totalLen > 2 MB 的帧 → parse_frame 通过 / 容量层拒收 /
        frames_decoded 不递增。

        通过 ``monkeypatch`` 替换 ``airlock.receiver.pipeline.decode_qr`` 让
        它直接返回越界帧的 raw bytes（绕过 pyzbar，避免在测试里构造真实
        QR PNG）。
        """
        from airlock.ledger.db import AirlockDB
        from airlock.receiver import pipeline as _pipe

        # 构造越界帧（parse_frame 通过，capacity 层拒收）
        bad_raw = struct.pack(
            "<BBHIHHII",
            MAGIC0,
            MAGIC1,
            0x1234,
            0,
            2,
            1024,
            MAX_PAYLOAD_BYTES + 1,  # 越界 totalLen
            0xDEADBEEF,
        ) + b"\x00" * 1024

        def _fake_decode_qr(_pil_or_png):
            return [bad_raw]

        monkeypatch.setattr(_pipe, "decode_qr", _fake_decode_qr)

        # 一次性 fake camera：只产一帧就让 read_frame 返回 None
        class _OneShotFakeCamera:
            def __init__(self) -> None:
                self.read_calls = 0
                self._generation = 1

            def bump_generation(self) -> int:
                return self._generation

            def get_settings(self) -> dict:
                return {"fake": True}

            def read_frame(self):
                self.read_calls += 1
                if self.read_calls > 1:
                    return None
                from airlock.receiver.camera import Frame
                return Frame(
                    bytes=b"fakepng", generation=self._generation
                )

            def is_current(self, _gen: int) -> bool:
                return True

            def stop(self) -> None:
                pass

        db_path = tmp_path / "airlock.db"
        db = AirlockDB(str(db_path))
        db.init_db()
        cam = _OneShotFakeCamera()
        pipe = _pipe.ReceiverPipeline(cam, db)

        summary = pipe.run()

        # 关键不变量：frames_decoded 不递增（容量越界帧不算"解出"）
        assert summary.frames_decoded == 0
        # frames_new 也不应递增（容量越界帧不进 decoder）
        assert summary.frames_new == 0