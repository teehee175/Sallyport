"""Rotation-aware file tailing with persisted offsets."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional


class Tailer:
    def __init__(self, path: Path, state: Dict[str, dict], key: str):
        self.path = path
        self.state = state
        self.key = key
        self.fh = None
        self.inode: Optional[int] = None

    def _open(self) -> bool:
        try:
            fh = open(self.path, "rb")
        except (FileNotFoundError, PermissionError):
            return False
        st = os.fstat(fh.fileno())
        saved = self.state.get(self.key) or {}
        if saved.get("inode") == st.st_ino and saved.get("offset", 0) <= st.st_size:
            fh.seek(saved["offset"])
        self.fh, self.inode = fh, st.st_ino
        return True

    def read_lines(self, max_lines: int = 5000) -> List[bytes]:
        if self.fh is None and not self._open():
            return []
        lines: List[bytes] = []
        fh = self.fh
        while len(lines) < max_lines:
            line = fh.readline()
            if not line:
                break
            if not line.endswith(b"\n"):
                fh.seek(-len(line), os.SEEK_CUR)  # partial write; retry later
                break
            lines.append(line)
        if not lines:
            self._check_rotation()
            self.commit()
        return lines

    def commit(self) -> None:
        """Persist the current position (call once the lines read so far are stored)."""
        if self.fh is not None:
            self.state[self.key] = {"inode": self.inode, "offset": self.fh.tell()}

    def rewind(self) -> None:
        """Go back to the last committed position so unstored lines are read again."""
        saved = self.state.get(self.key) or {}
        if self.fh is not None and saved.get("inode") == self.inode:
            self.fh.seek(saved.get("offset", 0))

    def _check_rotation(self) -> None:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if st.st_ino != self.inode:
            # Old file fully drained (we only get here at EOF): switch to the new one.
            self.fh.close()
            self.fh = None
            self.state.pop(self.key, None)
            self._open()
            if self.fh:
                self.fh.seek(0)
        elif st.st_size < self.fh.tell():
            self.fh.seek(0)  # truncated (copytruncate)


def load_state(path: Path) -> Dict[str, dict]:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return {}


def save_state(path: Path, state: Dict[str, dict]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, path)
