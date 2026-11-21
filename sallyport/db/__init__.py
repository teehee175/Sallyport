"""Engine/session factories for the config and log databases."""
from __future__ import annotations

import contextlib
import threading
from typing import Dict, Iterator, Optional

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from ..env import Env

_lock = threading.Lock()
_engines: Dict[str, Engine] = {}
_makers: Dict[str, sessionmaker] = {}


def _url(kind: str, env: Env) -> str:
    if kind == "config":
        url = env.db_url
    elif kind == "log":
        url = env.log_db_url
    elif kind == "owner":
        url = env.owner_db_url or ""
    elif kind == "owner_log":
        url = env.owner_log_db_url or ""
    else:
        raise ValueError(kind)
    if not url:
        raise RuntimeError(f"No database URL configured for '{kind}' (check /etc/sallyport/*.env)")
    return url


def engine(kind: str = "config", env: Optional[Env] = None) -> Engine:
    with _lock:
        if kind not in _engines:
            env = env or Env.load()
            _engines[kind] = create_engine(
                _url(kind, env),
                pool_pre_ping=True,
                pool_size=5,
                max_overflow=5,
                pool_recycle=1800,
                future=True,
            )
            _makers[kind] = sessionmaker(bind=_engines[kind], expire_on_commit=False, future=True)
        return _engines[kind]


def dispose_all() -> None:
    with _lock:
        for e in _engines.values():
            e.dispose()
        _engines.clear()
        _makers.clear()


def session(kind: str = "config") -> Session:
    engine(kind)
    return _makers[kind]()


@contextlib.contextmanager
def scope(kind: str = "config") -> Iterator[Session]:
    """Transactional scope: commit on success, rollback on error."""
    s = session(kind)
    try:
        yield s
        s.commit()
    except BaseException:
        s.rollback()
        raise
    finally:
        s.close()
