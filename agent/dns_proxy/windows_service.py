"""Windows Service wrapper (LocalSystem) around :class:`dns_proxy.runtime.OpenGuardRuntime`.

Requires ``pywin32`` (``pip install pywin32``) and must be installed from an elevated prompt::

    python -m dns_proxy.windows_service --startup auto install
    sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/30000
    python -m dns_proxy.windows_service start        # or: sc.exe start OpenGuardKidsAgent
    python -m dns_proxy.windows_service stop
    python -m dns_proxy.windows_service remove

Settings come from ``%ProgramData%\\OpenGuardKids\\DNSProxy\\service.env`` because a service does not
inherit the interactive user's environment. This module cannot be exercised on non-Windows hosts.
"""
from __future__ import annotations

import logging
import sys

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil
except ImportError:  # non-Windows development hosts and CI
    win32serviceutil = None

from .runtime import OpenGuardRuntime, RuntimeStartError

logger = logging.getLogger(__name__)

SERVICE_NAME = "OpenGuardKidsAgent"

if win32serviceutil is not None:

    class OpenGuardService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = "OpenGuard Kids Agent (DNS Proxy)"
        _svc_description_ = "Local DNS filtering, policy sync and Tray IPC for OpenGuard Kids."

        def __init__(self, args) -> None:
            super().__init__(args)
            self._stop_signal = win32event.CreateEvent(None, 0, 0, None)
            self.runtime: OpenGuardRuntime | None = None

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self._stop_signal)

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STARTED,
                                  (self._svc_name_, ""))
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
            try:
                self.runtime = OpenGuardRuntime()
                self.runtime.start()
            except RuntimeStartError as exc:
                servicemanager.LogErrorMsg(f"{self._svc_name_} failed to start: {exc}")
                self.ReportServiceStatus(win32service.SERVICE_STOPPED, win32ExitCode=2)
                return
            try:
                win32event.WaitForSingleObject(self._stop_signal, win32event.INFINITE)
            finally:
                self.runtime.stop()
                servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE, servicemanager.PYS_SERVICE_STOPPED,
                                      (self._svc_name_, ""))


def main() -> None:
    if win32serviceutil is None:
        raise SystemExit("pywin32 is not available: install it on Windows with 'pip install pywin32'")
    if len(sys.argv) == 1:       # started by the Service Control Manager
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OpenGuardService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OpenGuardService)


if __name__ == "__main__":
    main()
