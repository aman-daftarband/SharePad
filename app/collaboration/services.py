from collections import defaultdict
import threading

_room_members: dict[str, set[str]] = defaultdict(set)
_lock = threading.Lock()


def add_member(pad_id: str, sid: str) -> int:
    with _lock:
        _room_members[pad_id].add(sid)
        return len(_room_members[pad_id])


def remove_member(pad_id: str, sid: str) -> int:
    with _lock:
        _room_members[pad_id].discard(sid)
        if not _room_members[pad_id]:
            _room_members.pop(pad_id, None)
            return 0
        return len(_room_members[pad_id])


def remove_member_all(sid: str) -> list[tuple[str, int]]:
    updated = []
    with _lock:
        for pad_id in list(_room_members.keys()):
            if sid in _room_members[pad_id]:
                _room_members[pad_id].discard(sid)
                count = len(_room_members[pad_id])
                if count == 0:
                    _room_members.pop(pad_id, None)
                updated.append((pad_id, count))
    return updated
