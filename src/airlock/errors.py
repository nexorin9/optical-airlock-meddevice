"""光码回流台统一异常层次。

所有上层模块（schema / fountain / protocol / ledger / audit / confirm / sender / receiver / capacity）
必须 ``from airlock.errors import ...``，禁止散落各模块自定义异常类。

本层次既覆盖**确定性失败**（解析、字节数、字段缺失、状态机非法转换、容量越界），
也覆盖**光闸传输会话内可观测异常**（payload hash 不匹配 / session 重置 / 审计链断裂）。
按子系统归类的子类型保持向后兼容：解析类继承 ``ValueError``，生命周期/状态类继承 ``RuntimeError``，
便于 Python 通用 ``except ValueError`` / ``except RuntimeError`` 调用方继续生效。
"""

from __future__ import annotations

from typing import Optional


class AirlockError(Exception):
    """光码回流台所有异常的根类。

    触发场景：业务层需捕获**任意**本工具异常时应 ``except AirlockError``，而非 ``except Exception``。
    与 ``ValueError`` / ``RuntimeError`` **不**构成继承关系，避免与 Python 内置异常体系混淆。
    """


# ─────────────────────────────────────────────────────────────────────────────
# Schema 解析类（继承 ValueError；解析失败语义）
# ─────────────────────────────────────────────────────────────────────────────


class SchemaFieldError(ValueError, AirlockError):
    """设备 schema 字段缺失 / 类型错 / 非法 device_class。

    触发场景：
        * metadata header 缺 device_id / device_class / export_ts / operator_id / record_count 之一；
        * samples / entries / results 非数组或元素缺必填字段；
        * device_class 不在 monitor / infusion / lab_analyzer / ventilator 白名单内；
        * 时间戳不单调递增、批次号为空、参考范围缺失等结构性错误。

    注意：**不**代表设备数据本身不可信——只代表本工具解析层无法识别，须由操作员按规格
    退回发送端修正导出格式，不允许 silently drop。
    """


class SchemaMetadataError(SchemaFieldError):
    """metadata header 解析失败（与 records 体解析失败区分）。

    触发场景：仅在 ``validate_metadata_header`` 抛错路径触发；records 体解析失败仍走 ``SchemaFieldError``。
    """


# ─────────────────────────────────────────────────────────────────────────────
# 光闸传输层（确定性失败）
# ─────────────────────────────────────────────────────────────────────────────


class HashMismatchError(ValueError, AirlockError):
    """payload FNV-1a hash 与帧头声明值不一致。

    触发场景：
        * 接收端 peel 完成后，对 payload 计算 fnv1a 与 ``FrameHeader.payloadFnv`` 字段不匹配；
        * 发送端在 encode 前已校验，理论上不会发生；若发生说明传输过程位翻转或中间环节被改写。

    参数：
        payload_fnv: 实际计算出的 fnv1a 哈希值（int）。
        expected: 帧头声明的 fnv1a 哈希值（int）。
    """

    def __init__(self, payload_fnv: int, expected: int) -> None:
        self.payload_fnv = payload_fnv
        self.expected = expected
        super().__init__(
            f"payload fnv1a mismatch: computed=0x{payload_fnv:08x} "
            f"expected=0x{expected:08x}"
        )


class SessionRestartError(RuntimeError, AirlockError):
    """接收端检测到新 sessionId，自动重置 decoder。

    触发场景：摄像头流解析过程中出现与当前 session 不同的 ``sessionId`` 字段；本工具**不**
    把旧 session 的部分解码结果当作新 session 输入，须在 UI / 日志中 WARN 提示操作员可能存在
    "上一会话未完成 / 多端串扰"。

    参数：
        old_sid: 重置前的 session_id（int）。
        new_sid: 检测到的新 session_id（int）。
    """

    def __init__(self, old_sid: int, new_sid: int) -> None:
        self.old_sid = old_sid
        self.new_sid = new_sid
        super().__init__(
            f"session restart detected: old=0x{old_sid:04x} new=0x{new_sid:04x}"
        )


class ChainBrokenError(RuntimeError, AirlockError):
    """审计链断裂：append-only 行被篡改 / 删除，signature 校验失败。

    触发场景：
        * 任何 audit 行 UPDATE / DELETE 后，``verify_signature`` 返回 False；
        * ``export_session`` 遍历 audit 行校验时发现 signature 不一致；
        * 跨 session 串行写入后，某 session 的 audit 行被独立修改。

    参数：
        audit_id: 触发断裂的 audit 行 id（int 或 None 表示 export 阶段聚合校验失败）。
    """

    def __init__(self, audit_id: Optional[int]) -> None:
        self.audit_id = audit_id
        if audit_id is None:
            super().__init__("audit chain broken: aggregate verification failed")
        else:
            super().__init__(f"audit chain broken at audit_id={audit_id}")


class IllegalTransition(RuntimeError, AirlockError):
    """记录状态机非法转换。

    触发场景：
        * ``DRAFT → CONFIRMED`` 缺少对应 audit.confirm 行；
        * ``CONFIRMED → ROLLED_BACK`` 缺少对应 audit.rollback 行；
        * 任意 record_state 跳级转换（如 ``DRAFT → ROLLED_BACK`` 由 audit.reject 已合法，但
          出现 ``DRAFT → CONFIRMED → CONFIRMED`` 重复确认等异常路径）；
        * 任意来源不明的 target state 传入。
    """


class CapacityExceededError(ValueError, AirlockError):
    """容量 / 字节数限制越界。

    触发场景：
        * 发送端 ``file_bytes`` > ``MAX_PAYLOAD_BYTES``（默认 2 MB）；
        * 接收端 ``FrameHeader.blockLen`` > ``MAX_BLOCK_LEN`` 或 ``totalLen`` > ``MAX_PAYLOAD_BYTES``；
        * 总帧数估算 > ``MAX_FRAMES``。

    越界一律拒收 + logging.warning，不写 records，不静默截断。

    参数：
        what: 越界字段名（``"file_bytes"`` / ``"blockLen"`` / ``"totalLen"`` /
            ``"frames"``），便于日志与 CLI 提示定位。
        size: 实际字节数（或帧数）。
        limit: 上限字节数（或帧数）。
    """

    def __init__(self, what: str, size: int, limit: int) -> None:
        self.what = what
        self.size = size
        self.limit = limit
        super().__init__(
            f"capacity exceeded: {what}={size} > limit={limit}"
        )


__all__ = [
    "AirlockError",
    "SchemaFieldError",
    "SchemaMetadataError",
    "HashMismatchError",
    "SessionRestartError",
    "ChainBrokenError",
    "IllegalTransition",
    "CapacityExceededError",
]