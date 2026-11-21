"""Point every Sallyport path at a throwaway directory before the package is imported."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(tempfile.mkdtemp(prefix="sp-test-"))
for env, sub in {
    "SALLYPORT_ETC_DIR": "etc",
    "SALLYPORT_STATE_DIR": "state",
    "SALLYPORT_RUN_DIR": "run",
    "SALLYPORT_NGINX_DIR": "nginx",
    "SALLYPORT_NGINX_LOG_DIR": "log",
}.items():
    (ROOT / sub).mkdir(parents=True, exist_ok=True)
    os.environ[env] = str(ROOT / sub)
os.environ["SALLYPORT_NGINX_ERROR_LOG"] = str(ROOT / "log" / "error.log")
os.environ["SALLYPORT_NGINX_PID"] = str(ROOT / "run" / "nginx.pid")
(ROOT / "nginx" / "conf.d").mkdir(exist_ok=True)
(ROOT / "nginx" / "stream.d").mkdir(exist_ok=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
