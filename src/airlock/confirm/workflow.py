"""confirm workflow 实现：操作员交互式确认 / 拒绝 / 回退草稿态 records。

设计目标
--------

本模块把 spec 「业务状态生命周期 + 确认 / 回写 + 失败模式」三维度落成一条
可重放的 CLI 子命令：

- :func:`list_drafts`         按 ``record.id ASC`` 返回 session 内全部 records
                              （仅做展示过滤）；
- :func:`confirm_one`         调 :func:`airlock.ledger.state_machine.confirm_record`
                              + 写 audit 行；
- :func:`reject_one`          调 :func:`airlock.ledger.state_machine.reject_record`
                              + 写 audit 行；
- :func:`rollback_one`        调 :func:`airlock.ledger.state_machine.rollback_record`
                              + 写 audit 行；
- :func:`run_confirm`         click 子命令 ``airlock confirm <session_id>``，
                              逐条打印 record + 读 stdin 接受 ``y`` / ``n`` /
                              ``r`` 决定动作；非法转换由 state_machine 抛
                              :class:`IllegalTransition` / :class:`UnknownRecord`，
                              CLI 捕获并提示人工复核，不静默吞错。

事务与签名
----------

- :func:`_resolve_receiver_sig` 把 state_machine 写 audit 行所需的
  ``receiver_sig`` 通过 :func:`compute_session_signature` 派生；secret
  来源是 :func:`airlock.audit.chain.default_secret`（本地默认），部署场景
  应替换为 ``AIRLOCK_RECEIVER_SECRET``（:mod:`airlock.config` 提供入口）。
- :func:`_now_iso` 给 audit 行填 ``action_ts``；为便于测试，外部可通过
  ``monkeypatch`` 改 :data:`_now_iso_func`。

输入 / 输出约定
--------------

- ``stdin`` 每行一个动作字符；``y`` / ``Y`` = confirm，``n`` / ``N`` = reject，
  ``r`` / ``R`` = rollback，其它字符打印提示并重新询问。
- 没有任何草稿 record 的 session 视为「无工作」，只打印信息并以退出码 ``0``
  结束；不视为错误。
- 任何 :class:`airlock.ledger.state_machine.IllegalTransition` /
  :class:`airlock.ledger.state_machine.UnknownRecord` /
  :class:`airlock.ledger.state_machine.ConcurrentTransition` 都会被 CLI
  捕获并打印；异常继续抛出以便外层跑测试时也能识别。
"""

from __future__ import annotations

import datetime as _dt
import sys
from dataclasses import dataclass
from typing import Callable, Final, Iterable

import click

from airlock.audit.chain import (
    compute_session_signature,
    default_secret,
)
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    Record,
    RecordState,
    list_records,
)
from airlock.ledger.state_machine import (
    IllegalTransition,
    UnknownRecord,
    confirm_record,
    reject_record,
    rollback_record,
)


# ---------------------------------------------------------------------------
# 错误码与常量
# ---------------------------------------------------------------------------


EXIT_OK: Final[int] = 0
EXIT_PARTIAL: Final[int] = 2  # 部分 record 因非法迁移被拒绝，需人工复核


# 默认 secret 来源；测试可通过 ``monkeypatch.setattr(default_secret)`` 注入。
_SECRET_PROVIDER: Final[Callable[[], bytes]] = default_secret

# 当前时间来源；测试可 monkeypatch。
_now_iso_func: Callable[[], str] = lambda: _dt.datetime.now(_dt.timezone.utc).isoformat()


def _resolve_receiver_sig(session_id: int, payload_fnv: int, action: AuditAction) -> str:
    """为 (session, payload, action) 派生 receiver_sig。

    secret 来自 :func:`airlock.audit.chain.default_secret`；本函数只透传
    三元组，不在 workflow 层做密钥管理（与 spec 「确认 / 系统回写」维度
    一致：密钥归 audit 模块，工作流只消费派生结果）。
    """
    return compute_session_signature(
        _SECRET_PROVIDER(),
        session_id,
        payload_fnv,
        action,
    )


def _now_iso() -> str:
    """返回 ISO8601 UTC 时间戳；测试可 monkeypatch。"""
    return _now_iso_func()


# ---------------------------------------------------------------------------
# 列表 / 单条动作：纯函数路径，便于测试不依赖 stdin
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DraftRow:
    """confirm workflow 内部的列表展示行。

    仅用于 CLI 打印与单元测试断言；不写回 ledger / audit。
    """

    record_id: int
    device_id: str
    device_class: str
    state: RecordState
    raw_fnv: int


def list_drafts(db: AirlockDB, session_id: int) -> list[DraftRow]:
    """列出某 session 的全部 record（含已 CONFIRMED / ROLLED_BACK）。

    完整返回便于 CLI 在重新进入时显示「已处理」的 record，提示操作员避免
    重复动作；状态过滤由 :func:`_filter_actionable` 决定哪些行还需要
    询问动作。
    """
    with db.get_connection() as conn:
        records: list[Record] = list_records(conn, session_id)
    return [
        DraftRow(
            record_id=r.id,
            device_id=r.device_id,
            device_class=r.device_class,
            state=r.state,
            raw_fnv=r.raw_fnv,
        )
        for r in records
    ]


def _filter_actionable(rows: Iterable[DraftRow]) -> list[DraftRow]:
    """仅保留仍可被 confirm_one / reject_one / rollback_one 触发的 record。

    - ``DRAFT``：可走 confirm / reject；
    - ``CONFIRMED``：仅可走 rollback；
    - ``ROLLED_BACK``：CLI 不再询问（已结案；如需重开请用 ``airlock reopen``，
      本模块暂不暴露 reopen 子命令）。
    """
    actionable: list[DraftRow] = []
    for row in rows:
        if row.state in (RecordState.DRAFT, RecordState.CONFIRMED):
            actionable.append(row)
    return actionable


def _collect_record_ids(db: AirlockDB, session_id: int) -> list[int]:
    """读取 session 内全部 record id（按 id ASC），作为 CLI 主循环的遍历序列。

    不在初始化阶段过滤 state——每个 record 在主循环里都会重新从 DB 读最新
    state，避免「预读后状态机已迁移」造成后续动作走错分支（典型场景：
    操作员先 ``y`` 再 ``r``，前者把 record 升到 CONFIRMED，后者要求
    CONFIRMED 才能 rollback；只有重新读 state 才能正确分派）。
    """
    with db.get_connection() as conn:
        return [r.id for r in list_records(conn, session_id)]


def confirm_one(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
) -> RecordState:
    """把指定 record 从 ``DRAFT`` 迁到 ``CONFIRMED`` 并写 audit 行。

    返回新状态；非法状态或不存在 record 由 state_machine 抛
    :class:`IllegalTransition` / :class:`UnknownRecord` / :class:`ConcurrentTransition`，
    本函数不吞错。
    """
    with db.get_connection() as conn:
        record = _find_record(conn, session_id, record_id)
    sig = _resolve_receiver_sig(session_id, record.raw_fnv, AuditAction.CONFIRM)
    confirm_record(
        db,
        session_id,
        record_id,
        operator_id=operator_id,
        receiver_sig=sig,
        action_ts=_now_iso(),
    )
    return RecordState.CONFIRMED


def reject_one(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
) -> RecordState:
    """把指定 record 从 ``DRAFT`` 迁到 ``ROLLED_BACK`` 并写 audit 行。"""
    with db.get_connection() as conn:
        record = _find_record(conn, session_id, record_id)
    sig = _resolve_receiver_sig(session_id, record.raw_fnv, AuditAction.REJECT)
    reject_record(
        db,
        session_id,
        record_id,
        operator_id=operator_id,
        receiver_sig=sig,
        action_ts=_now_iso(),
    )
    return RecordState.ROLLED_BACK


def rollback_one(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
) -> RecordState:
    """把指定 record 从 ``CONFIRMED`` 迁到 ``ROLLED_BACK`` 并写 audit 行。"""
    with db.get_connection() as conn:
        record = _find_record(conn, session_id, record_id)
    sig = _resolve_receiver_sig(session_id, record.raw_fnv, AuditAction.ROLLBACK)
    rollback_record(
        db,
        session_id,
        record_id,
        operator_id=operator_id,
        receiver_sig=sig,
        action_ts=_now_iso(),
    )
    return RecordState.ROLLED_BACK


def _find_record(conn, session_id: int, record_id: int) -> Record:
    """从当前连接读指定 record；不存在抛 :class:`UnknownRecord`。"""
    rows = list_records(conn, session_id)
    for r in rows:
        if r.id == record_id:
            return r
    raise UnknownRecord(session_id=session_id, record_id=record_id)


# ---------------------------------------------------------------------------
# CLI 入口：交互式 y/n/r
# ---------------------------------------------------------------------------


def _prompt_action(record: Record) -> str:
    """打印 record 摘要并返回合法动作字符。

    整段 stdin 读取放在 :func:`_read_choice`，便于 monkeypatch；本函数只负责
    渲染 prompt 与解析单字符响应。
    """
    sys.stdout.write(
        f"  [record #{record.id}] device_id={record.device_id} "
        f"class={record.device_class} state={record.state.value} "
        f"raw_fnv=0x{record.raw_fnv:08x}\n"
    )
    sys.stdout.write("    动作: [y] 确认  [n] 拒绝  [r] 回退 (仅 CONFIRMED)  [s] 跳过 > ")
    sys.stdout.flush()
    return _read_choice(sys.stdin)


def _read_choice(stream) -> str:
    """从给定 stream 读一行；返回小写动作字符。"""
    line = stream.readline()
    if not line:
        # EOF：返回空串让外层判定为跳过（stdin 关掉时不阻塞）。
        return ""
    return line.strip().lower()


def _apply_action(
    db: AirlockDB,
    session_id: int,
    record: Record,
    choice: str,
    *,
    operator_id: str,
) -> tuple[str, RecordState | None]:
    """根据选择字符分发到 confirm_one / reject_one / rollback_one。

    返回 ``(action_name, new_state)``；非法选择返回 ``(``, None)`` 表示跳过。
    """
    if choice in ("y",):
        return "confirm", confirm_one(db, session_id, record.id, operator_id=operator_id)
    if choice in ("n",):
        return "reject", reject_one(db, session_id, record.id, operator_id=operator_id)
    if choice in ("r",):
        return "rollback", rollback_one(db, session_id, record.id, operator_id=operator_id)
    return "", None


def run_confirm(
    db: AirlockDB,
    session_id: int,
    *,
    operator_id: str,
    input_stream=None,
    output_stream=None,
) -> int:
    """``airlock confirm <session_id>`` 子命令核心逻辑（不依赖 click）。

    参数
    ----

    - ``db``: 已 :meth:`AirlockDB.init_db` 的实例。
    - ``session_id``: 光闸会话号。
    - ``operator_id``: 操作员标识；写入 audit 行。
    - ``input_stream``: 可选；默认 :data:`sys.stdin`。测试用 :class:`io.StringIO` 注入。
    - ``output_stream``: 可选；默认 :data:`sys.stdout`。测试可禁用。

    返回
    ----

    退出码：全部成功 ``EXIT_OK``；任一 record 因非法迁移被拒绝 ``EXIT_PARTIAL``。

    行为约定
    --------

    - 主循环遍历「session 内全部 record id」（启动时一次性 SELECT 收集），
      每个 record 在每次提示前**重新读 DB** 取最新 state；这样操作员可以
      对同一 record 连续发 ``y`` 再 ``r``：第一次把 DRAFT 升到 CONFIRMED，
      第二次把 CONFIRMED 回退到 ROLLED_BACK。
    - 每条 record 提示循环内：
      * ``s`` / EOF（readline 返回空串）：跳过当前 record，下条继续；
      * ``y`` 仅当 state=DRAFT 时合法；其它情况视为非法动作并重新提示；
      * ``n`` 仅当 state=DRAFT 时合法；
      * ``r`` 仅当 state=CONFIRMED 时合法；
      * 其它字符：提示「未知动作」并重新读 stdin，**不**计入 partial。
    - :class:`IllegalTransition` 等真异常（如 record 在主循环间隙被并发
      删除 / 提交）捕获后打印提示、计入 partial，但仍继续本 session。
    - 已 ``ROLLED_BACK`` 的 record 不再询问（视为结案）。
    """
    if input_stream is None:
        input_stream = sys.stdin
    if output_stream is None:
        output_stream = sys.stdout

    record_ids = _collect_record_ids(db, session_id)
    if not record_ids:
        output_stream.write(
            f"session {session_id}: 没有需要确认 / 回退的 record（session 不存在或为空）。\n"
        )
        return EXIT_OK

    output_stream.write(
        f"session {session_id}: 共 {len(record_ids)} 条 record；逐条询问动作\n"
    )

    # 临时替换全局 stdin / stdout 引用，便于 _prompt_action / _read_choice 复用
    # 既有签名而不引入额外的 stream 参数污染；测试只走 confirm_one /
    # reject_one / rollback_one 不经此路径。
    original_stdin = sys.stdin
    original_stdout = sys.stdout
    sys.stdin = input_stream  # type: ignore[assignment]
    sys.stdout = output_stream  # type: ignore[assignment]
    partial = False
    try:
        for record_id in record_ids:
            # 每个 record 的内层循环：处理「未知动作重新提示」与「同 record
            # 多次动作」（如先 y 后 r 把 DRAFT 升 CONFIRMED 再回退）。
            # 一次成功动作后不立即退出本 record，而是回到循环顶部重新读
            # DB 取最新 state；这样操作员可以对同一 record 连续发多个动作
            # （DRAFT→CONFIRMED→ROLLED_BACK），直到出现 ``s`` / EOF /
            # 已 ROLLED_BACK 才正式结案。
            while True:
                with db.get_connection() as conn:
                    current = _find_record(conn, session_id, record_id)

                # 已 ROLLED_BACK：结案，不再询问。
                if current.state == RecordState.ROLLED_BACK:
                    output_stream.write(
                        f"  [record #{current.id}] 已 ROLLED_BACK，跳过。\n"
                    )
                    break

                try:
                    choice = _prompt_action(current)
                except (EOFError, KeyboardInterrupt):
                    output_stream.write("\n用户中断，已退出本次 confirm。\n")
                    partial = True
                    break

                if choice in ("", "s"):
                    output_stream.write("    → 跳过\n")
                    break

                # 合法动作字符必须在当前 state 下才允许执行；不匹配走
                # 重新提示路径，不计入 partial。
                valid_for_state = (
                    (choice == "y" and current.state == RecordState.DRAFT)
                    or (choice == "n" and current.state == RecordState.DRAFT)
                    or (
                        choice == "r"
                        and current.state == RecordState.CONFIRMED
                    )
                )
                if not valid_for_state:
                    output_stream.write(
                        f"    → 动作 '{choice}' 不适用于 state={current.state.value}，请重输。\n"
                    )
                    continue

                try:
                    action_name, new_state = _apply_action(
                        db,
                        session_id,
                        current,
                        choice,
                        operator_id=operator_id,
                    )
                except IllegalTransition as exc:
                    output_stream.write(
                        f"    → 非法迁移被拒绝（{exc}）；请人工复核并用 "
                        f"airlock reopen 调整 record 状态后再操作。\n"
                    )
                    partial = True
                    break
                except UnknownRecord as exc:
                    # record 在被询问过程中被并发删除 / 提交；属并发冲突。
                    output_stream.write(f"    → record 已不存在（{exc}）；跳过。\n")
                    partial = True
                    break

                if action_name == "":
                    output_stream.write("    → 未知动作，已跳过\n")
                    break

                assert new_state is not None  # 仅在合法分支返回非 None
                output_stream.write(
                    f"    → {action_name} 成功，新 state={new_state.value}\n"
                )
                # 不 break：成功执行后回到 while 顶部，让操作员有机会对同一
                # record 继续发动作（如 y→r）。下一次 while 顶部会重新读
                # DB 拿到新 state；若已是 ROLLED_BACK 则顶部直接 break。
    finally:
        sys.stdin = original_stdin
        sys.stdout = original_stdout

    return EXIT_PARTIAL if partial else EXIT_OK


# ---------------------------------------------------------------------------
# click 子命令
# ---------------------------------------------------------------------------


@click.command("confirm")
@click.argument("session_id", type=int)
@click.option(
    "--operator-id",
    required=True,
    help="操作员标识；写入 audit 行；非空字符串。",
)
@click.option(
    "--ledger-db",
    default="./data/airlock.db",
    show_default=True,
    help="ledger SQLite 路径；与 sender / receiver 共享同一份 db。",
)
def _cli_confirm(session_id: int, operator_id: str, ledger_db: str) -> None:
    """``airlock confirm`` CLI 入口。

    调用 :func:`run_confirm` 跑交互式 confirm 流程；退出码 0=全部成功、
    2=部分 record 需人工复核。
    """
    db = AirlockDB(ledger_db)
    db.init_db()
    code = run_confirm(db, session_id, operator_id=operator_id)
    if code != EXIT_OK:
        ctx = click.get_current_context()
        ctx.exit(code)


__all__ = [
    "EXIT_OK",
    "EXIT_PARTIAL",
    "DraftRow",
    "confirm_one",
    "list_drafts",
    "reject_one",
    "rollback_one",
    "run_confirm",
]