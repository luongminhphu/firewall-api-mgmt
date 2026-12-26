"""Chuỗi băm SHA-256 chống sửa/xóa log, dùng chung cho mọi bảng nhật ký (group_changes, sau này VPN).

Bảng tham gia chuỗi cần cột `id` (tăng dần), `prev_hash`, `row_hash` và phương thức `hash_payload()`
trả chuỗi ổn định của nội dung dòng (bao gồm prev_hash). Mỗi bảng là một chuỗi độc lập.
"""
from __future__ import annotations

import hashlib
import threading
from collections import namedtuple
from typing import Iterable

from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

_locks: dict[str, threading.Lock] = {}
_guard = threading.Lock()


def _lock(model) -> threading.Lock:
    with _guard:
        return _locks.setdefault(model.__tablename__, threading.Lock())


def digest(row) -> str:
    return hashlib.sha256(row.hash_payload().encode()).hexdigest()


def last_hash(db: Session, model) -> str:
    return db.scalar(select(model.row_hash).order_by(desc(model.id)).limit(1)) or ""


def append(db: Session, model, rows: Iterable) -> None:
    """Nối các dòng (chưa lưu) vào cuối chuỗi của `model` rồi COMMIT ngay trong khóa.

    Commit trong khóa là bắt buộc: có luồng nền (quét cache, công việc chặn song song) ghi cùng lúc;
    nếu nhả khóa trước khi commit, hai phiên có thể đọc cùng prev_hash → đứt chuỗi.
    PostgreSQL: thêm pg_advisory_xact_lock (khóa giữa các pod) — chờ không giới hạn để không mất bản ghi.
    Quy ước cho người gọi: flush thay đổi khác trước, gọi append sau, không gọi firewall/Graph giữa hai bước.
    """
    with _lock(model):
        try:
            if db.get_bind().dialect.name == "postgresql":
                # cùng transaction nên tự nhả khi commit / rollback (không tốn thêm kết nối)
                db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": "chain:" + model.__tablename__})
            prev = last_hash(db, model)
            for row in rows:
                row.prev_hash = prev
                row.row_hash = digest(row)
                prev = row.row_hash
                db.add(row)
            db.commit()
        except BaseException:
            db.rollback()  # nhả khóa xact ngay, không để luồng khác treo tới khi session đóng
            raise


def verify(db: Session, model) -> dict:
    prev = ""
    count = 0
    # Đọc Row thay vì dựng đối tượng ORM (nhanh hơn nhiều); công thức băm vẫn là hash_payload của chính model
    stmt = select(*model.__table__.columns).order_by(model.id).execution_options(yield_per=2000)
    with db.execute(stmt) as rows:
        # namedtuple: hash_payload đọc hàng chục thuộc tính mỗi dòng, trên Row chậm gấp rưỡi
        make = namedtuple("ChainRow", rows.keys())._make
        for row in map(make, rows):
            count += 1
            if row.prev_hash != prev:
                return {"ok": False, "checked": count, "broken_at": row.id,
                        "message": f"Chuỗi băm đứt tại bản ghi #{row.id}: có bản ghi trước đó bị xóa hoặc chèn"}
            if hashlib.sha256(model.hash_payload(row).encode()).hexdigest() != row.row_hash:
                return {"ok": False, "checked": count, "broken_at": row.id,
                        "message": f"Bản ghi #{row.id} đã bị sửa sau khi ghi"}
            prev = row.row_hash
    return {"ok": True, "checked": count, "broken_at": None,
            "message": f"Toàn vẹn: {count} bản ghi, chuỗi băm khớp"}
