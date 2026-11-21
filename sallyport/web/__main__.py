import logging
import os

import uvicorn

from ..env import Env
from .app import create_app


def main() -> None:
    logging.basicConfig(level=os.environ.get("SALLYPORT_LOG_LEVEL", "INFO"),
                        format="%(levelname)s %(name)s: %(message)s")
    env = Env.load()
    uvicorn.run(
        create_app(),
        host=env.web_bind,
        port=env.web_port,
        proxy_headers=False,
        server_header=False,
        date_header=False,
        access_log=False,
        log_level="info",
    )


main()
