"""Client BioStar 2 (đồng bộ). Mọi request đi qua `_send` → `policy.check`.

Không retry, không follow redirect, không gửi lại khi 401. Thông báo lỗi không chứa mật khẩu, session id, URL.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

import httpx

from . import policy

TIMEOUT = httpx.Timeout(10.0, connect=5.0)
CONFIRM_TIMEOUT = httpx.Timeout(4.0)
LOGOUT_TIMEOUT = httpx.Timeout(3.0)
NAMES_TIMEOUT = httpx.Timeout(5.0)  # hai nguồn tên: login 10 + status 10 + 5 + 5 + logout 3 < 55 s
# Xấu nhất một lệnh: login 10 + status 10 + lệnh 10 + 3×(0.7 + 4) đọc lại + logout 3 = 47.1 s < 55 s (App Proxy / ingress)
SESSION_HEADER = "bs-session-id"
CONFIRM_READS = 3
CONFIRM_INTERVAL = 0.7
# request chắc chắn chưa rời máy; mọi lỗi httpx khác coi như có thể đã tới BioStar
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.UnsupportedProtocol)
_BLOCKING = ((32, "Thiết bị của cửa đang mất kết nối"), (256, "Cửa đang khoá khẩn cấp"),
             (512, "Cửa đang mở khẩn cấp"), (1024, "Cửa đang bị người vận hành khoá"))


class BioStarError(Exception):
    """`sent=True`: lệnh có thể đã tới BioStar; `sent=False`: chưa thực hiện. `replied`: BioStar trả lời từ chối."""

    def __init__(self, message: str, *, sent: bool, replied: bool = False):
        super().__init__(message[:200])
        self.sent = sent
        self.replied = replied


def _bool(v) -> bool | None:
    return {"true": True, "1": True, "false": False, "0": False}.get(str(v).lower())


def _int(v) -> int | None:
    if isinstance(v, bool):
        return None
    try:
        return int(str(v))
    except ValueError:
        return None


def _name_id(v) -> int | None:
    """ID để ghép tên: chỉ int thật hoặc chuỗi chữ số (không nhận 11.0, " 11", "+11")."""
    if type(v) is int:
        return v
    return int(v) if isinstance(v, str) and re.fullmatch(r"[0-9]{1,18}", v) else None


@dataclass
class DoorStatus:
    unlocked: bool | None
    opened: bool | None
    flags: int | None  # None: BioStar không trả hoặc trả sai → không gửi lệnh
    alarm: int

    @property
    def disconnected(self) -> bool:
        return bool((self.flags or 0) & 32)

    @property
    def blocked(self) -> str:
        if self.flags is None:
            return "Không đọc được cờ trạng thái của cửa"
        return "; ".join(reason for bit, reason in _BLOCKING if self.flags & bit)

    @property
    def forced_open(self) -> bool:
        return bool((self.flags or 0) & 4 or self.alarm & 2)

    @property
    def held_open(self) -> bool:
        return bool((self.flags or 0) & 8 or self.alarm & 1)


class BioStarClient:
    def __init__(self, base_url: str, username: str, password: str, *, verify: bool = True,
                 allowed_ids=frozenset(), timeout: httpx.Timeout = TIMEOUT):
        self._username, self._password = username, password
        self._allowed = frozenset(allowed_ids)
        self._session = ""
        self._status_names: list[tuple] = []  # (id, name) thô từ lần đọc trạng thái gần nhất
        self._http = httpx.Client(base_url=base_url.rstrip("/"), verify=verify, timeout=timeout,
                                  follow_redirects=False, trust_env=False)

    def __enter__(self) -> "BioStarClient":
        return self

    def __exit__(self, *exc) -> None:
        try:
            if self._session:
                self._send("logout", None, LOGOUT_TIMEOUT)
        except BioStarError:
            pass
        finally:
            self._http.close()

    def _clean(self, text) -> str:
        """Message từ BioStar: bỏ bí mật, URL, ký tự điều khiển rồi cắt ngắn."""
        out = str(text or "")
        for secret in (self._password, self._session):
            if secret:
                out = out.replace(secret, "***")
        out = re.sub(r"\w+://\S+", "[url]", out)
        return "".join(ch for ch in out if ch.isprintable())[:120]

    def _send(self, op: str, body, timeout: httpx.Timeout | None = None) -> tuple[httpx.Response, dict]:
        policy.check(op, body, self._allowed)
        method, path = policy.OPS[op]
        headers = {SESSION_HEADER: self._session} if self._session else {}
        try:
            resp = self._http.request(method, path, json=body, headers=headers,
                                      timeout=timeout or httpx.USE_CLIENT_DEFAULT)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            sent = not isinstance(exc, (*_NOT_SENT, httpx.InvalidURL))
            what = "Mất kết nối / quá thời gian chờ BioStar" if sent else "Không kết nối được BioStar"
            raise BioStarError(f"{what} ({type(exc).__name__})", sent=sent) from None
        try:
            data = resp.json()
        except ValueError:
            data = None
        info = data.get("Response") if isinstance(data, dict) else None
        info = info if isinstance(info, dict) else {}
        message = self._clean(info.get("message"))
        if resp.status_code != 200:
            raise BioStarError(f"BioStar trả HTTP {resp.status_code}" + (f": {message}" if message else ""),
                               sent=not 300 <= resp.status_code < 500, replied=300 <= resp.status_code < 500)
        if op == "logout":
            return resp, {}
        if not isinstance(data, dict):
            raise BioStarError("Phản hồi BioStar không phải JSON", sent=True)
        code = info.get("code")
        if code is None and op in policy.COMMANDS:  # login chỉ cần header session, status chỉ cần DoorStatusCollection
            raise BioStarError("Phản hồi BioStar không có mã kết quả", sent=True)
        col = data.get("DoorCollection") if op in policy.COMMANDS else None  # GET doors: rows[] là dữ liệu cửa
        rows = col.get("rows") if isinstance(col, dict) else None
        codes = [code] + [r.get("code") for r in rows or [] if isinstance(r, dict)]
        bad = [c for c in codes if c is not None and str(c) != "0"]
        if bad:
            raise BioStarError(f"BioStar từ chối (mã {self._clean(bad[0])})" + (f": {message}" if message else ""),
                               sent=False, replied=True)
        return resp, data

    def login(self) -> None:
        self._session = ""
        try:
            resp, _ = self._send("login", {"User": {"login_id": self._username, "password": self._password}})
        except BioStarError as exc:
            raise BioStarError(f"Đăng nhập BioStar thất bại. {exc}", sent=False) from None
        self._session = resp.headers.get(SESSION_HEADER, "")
        if not self._session:
            raise BioStarError("Đăng nhập BioStar thất bại: không có phiên", sent=False)

    def statuses(self, timeout: httpx.Timeout | None = None) -> dict[int, DoorStatus]:
        if not self._session:
            self.login()
        _, data = self._send("status", {"monitoring_permission": True}, timeout)
        col = data.get("DoorStatusCollection")
        rows = col.get("rows") if isinstance(col, dict) else None
        if not isinstance(rows, list):
            raise BioStarError("Phản hồi BioStar thiếu trạng thái cửa", sent=True)
        self._status_names = [(d.get("id"), d.get("name")) for r in rows if isinstance(r, dict)
                              for d in [r.get("door_id")] if isinstance(d, dict)]
        out = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            door = row.get("door_id")
            door_id = _int(door.get("id") if isinstance(door, dict) else door)
            if door_id is None:
                continue
            out[door_id] = DoorStatus(unlocked=_bool(row.get("unlocked")), opened=_bool(row.get("opened")),
                                      flags=_int(row.get("status")), alarm=_int(row.get("alarm")) or 0)
        return out

    def _name_rows(self, op: str, body) -> list[tuple]:
        _, data = self._send(op, body, NAMES_TIMEOUT)
        col = data.get("DoorCollection")
        rows = col.get("rows") if isinstance(col, dict) else None
        return [(r.get("id"), r.get("name")) for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def door_names(self, ids) -> tuple[dict[int, str], str]:
        """Tên cửa (chỉ để hiển thị) cho `ids`, ghép duy nhất theo ID, kèm lý do của các nguồn không cho tên.

        Nguồn: trạng thái đã đọc → GET doors → tìm cửa v2; dừng khi đủ. Hai tên khác nhau cho một ID → bỏ hẳn.
        """
        if not self._session:
            self.login()
        ids, names, clashed, reasons = set(ids), {}, set(), []
        for op, body in ((None, None), ("doors", None), ("door_search", policy.DOOR_SEARCH_BODY)):
            missing = ids - names.keys() - clashed
            if not missing:
                break
            where = " ".join(policy.OPS[op]) if op else "trạng thái cửa"
            try:
                pairs = self._name_rows(op, body) if op else self._status_names
                found: dict[int, set[str]] = {}
                for raw_id, raw_name in pairs:
                    door_id = _name_id(raw_id)
                    name = self._clean(raw_name).strip() if isinstance(raw_name, str) else ""
                    if door_id in ids and name:
                        found.setdefault(door_id, set()).add(name)
            except Exception as exc:  # noqa: BLE001 — nguồn này hỏng thì hỏi nguồn sau
                why = str(exc) if isinstance(exc, BioStarError) else type(exc).__name__
                reasons.append(f"{where}: {why}"[:130])
                continue
            for door_id, seen in found.items():
                if door_id in names:
                    seen.add(names[door_id])
                if door_id in clashed or len(seen) > 1:
                    clashed.add(door_id)
                    names.pop(door_id, None)
                else:
                    names[door_id] = seen.pop()
            if op and not missing & found.keys():
                reasons.append(f"{where}: phản hồi không có tên cửa"[:130])
        if clashed:
            reasons.insert(0, f"tên cửa không khớp nhau (ID {', '.join(map(str, sorted(clashed)))})"[:130])
        return names, "; ".join(reasons)

    def _reads(self, door_id: int):
        """Đọc lại trạng thái có chờ, tối đa CONFIRM_READS lần; None = lần đọc đó không được."""
        for _ in range(CONFIRM_READS):
            time.sleep(CONFIRM_INTERVAL)
            try:
                st = self.statuses(CONFIRM_TIMEOUT).get(door_id)
            except BioStarError:
                st = None
            yield None if st is None or st.unlocked is None else st

    def _rejected(self, action: str, door_id: int, error: str) -> tuple[str, str]:
        """BioStar trả lỗi nhưng thiết bị có thể vẫn làm (vd báo timeout trễ): chỉ `error` khi mọi lần đọc đều
        thấy chốt không đổi theo lệnh."""
        blind = False
        for st in self._reads(door_id):
            if st is None:
                blind = True
            elif st.unlocked is (action == "unlock"):
                state = "mở" if action == "unlock" else "khoá"
                return "unknown", f"{error}. Nhưng chốt đang {state}, cần kiểm tra"[:200]
        if blind:
            return "unknown", f"{error}. Không đọc lại được trạng thái, cần kiểm tra cửa"[:200]
        return "error", error

    def execute(self, action: str, door_id: int) -> tuple[str, str]:
        """Trả (confirmed | sent | error | unknown, message). Chỉ PolicyViolation được ném ra."""
        if action not in policy.COMMANDS:
            raise policy.PolicyViolation(f"Thao tác cửa không được phép: {action}")
        body = policy.command_body(door_id)
        policy.check(action, body, self._allowed)  # từ chối trước khi chạm mạng
        try:
            before = self.statuses().get(door_id)
        except BioStarError as exc:
            return "error", f"Không đọc được trạng thái cửa, chưa gửi lệnh. {exc}"[:200]
        if before is None:
            return "error", "BioStar không trả trạng thái của cửa này, chưa gửi lệnh"
        if before.blocked:
            return "error", f"{before.blocked}, chưa gửi lệnh"
        try:
            self._send(action, body)
        except BioStarError as exc:
            if exc.replied:
                return self._rejected(action, door_id, str(exc))
            return ("unknown" if exc.sent else "error"), str(exc)
        leaf_open = False
        for after in self._reads(door_id):
            if after is None:
                continue
            if action == "release":
                ok = after.unlocked is False
                if ok and after.opened is True:
                    leaf_open = True
                    continue
                leaf_open = False
            else:
                ok = after.unlocked is True
            if ok:
                return "confirmed", "Đã xác nhận trạng thái cửa"
        if leaf_open:
            return "sent", "Đã khoá chốt nhưng cánh cửa còn mở, cần người tại chỗ khép cửa"
        if action == "release":
            return "unknown", "Đã gửi lệnh khoá nhưng chưa xác nhận được cửa đã khoá"
        return "sent", "BioStar đã nhận lệnh, chưa xác nhận được trạng thái cửa"
