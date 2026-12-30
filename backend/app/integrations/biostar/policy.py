"""Điểm chặn duy nhất cho lệnh gửi tới BioStar 2: chỉ 7 thao tác (`doors`, `door_search` chỉ đọc tên cửa), lệnh cửa chỉ với đúng một cửa đã khai báo."""
from __future__ import annotations

from typing import Final

OPS: Final[dict[str, tuple[str, str]]] = {
    "login": ("POST", "/api/login"),
    "logout": ("POST", "/api/logout"),
    "status": ("POST", "/api/doors/status"),
    "doors": ("GET", "/api/doors"),
    "door_search": ("POST", "/api/v2/doors/search"),
    "unlock": ("POST", "/api/doors/unlock"),
    "release": ("POST", "/api/doors/release"),
}
COMMANDS: Final[frozenset[str]] = frozenset({"unlock", "release"})
DOOR_SEARCH_BODY: Final[dict[str, int]] = {"limit": 500, "door_group_id": 1}


class PolicyViolation(Exception):
    """Lệnh ngoài allowlist (lỗi lập trình hoặc cửa chưa khai báo)."""


def command_body(door_id: int) -> dict:
    # Cú pháp unlock / release chưa có tài liệu công khai, phải đối chiếu máy chủ BioStar thật trước khi chạy thật.
    return {"DoorCollection": {"total": 1, "rows": [{"id": door_id}]}}


def check(op: str, body, allowed_ids) -> None:
    if op not in OPS:
        raise PolicyViolation(f"Thao tác BioStar không được phép: {op}")
    if op == "doors" and body is not None:
        raise PolicyViolation("Đọc danh sách cửa không được kèm body")
    # type() chứ không isinstance: 500.0 == 500 và True == 1 trong Python
    if op == "door_search" and (body != DOOR_SEARCH_BODY or any(type(v) is not int for v in body.values())):
        raise PolicyViolation("Tìm cửa chỉ được dùng body cố định")
    if op not in COMMANDS:
        return
    try:
        col = body["DoorCollection"]
        door_id, total = col["rows"][0]["id"], col["total"]
    except (KeyError, IndexError, TypeError):
        raise PolicyViolation("Lệnh cửa sai cấu trúc") from None
    # type() chứ không isinstance: True == 1 trong Python
    if type(door_id) is not int or type(total) is not int or body != command_body(door_id):
        raise PolicyViolation("Lệnh cửa sai cấu trúc")
    if door_id not in allowed_ids:
        raise PolicyViolation(f"Cửa {door_id} chưa được khai báo")
