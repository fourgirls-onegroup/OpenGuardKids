"""Console entry point: DNS proxy + Tray IPC + optional Management Server sync.

Configuration is read from ``OPENGUARD_*`` environment variables and, for Windows services, from
``service.env`` in the data directory (see README). Use ``dns_proxy.windows_service`` to install this
as a real Windows Service.
"""
from __future__ import annotations

import logging

from .runtime import OpenGuardRuntime, RuntimeStartError

logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        runtime = OpenGuardRuntime()
        runtime.start()
    except RuntimeStartError as exc:
        logger.error("OpenGuard service could not start: %s", exc)
        raise SystemExit(2) from exc
    logger.info("OpenGuard service running; press Ctrl+C to stop")
    runtime.run_forever()
    logger.info("OpenGuard service stopped")


if __name__ == "__main__":
    main()
