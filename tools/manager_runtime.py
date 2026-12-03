"""Windows manager locking, rotating logs, status and graceful stopping."""

from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys
import time


PROJECT = Path(__file__).resolve().parents[1]
CHECKPOINTS = PROJECT / "data" / "checkpoints"
LOGS = PROJECT / "data" / "logs"


class ManagerAlreadyRunning(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class ManagerRuntime:
    def __init__(self, *, database, source_scope, fair_scheduling, mode):
        self.stop_path = CHECKPOINTS / "manager.stop"
        self.status_path = CHECKPOINTS / "manager_status.json"
        self.lock_path = CHECKPOINTS / "manager.lock"
        self.lock_file = None
        self.handler = None
        self.logger = None
        self.status_write_failed = False

        self.status = {
            "pid": os.getpid(),
            "started_at": utc_now(),
            "state": "starting",
            "database": database,
            "source_scope": source_scope,
            "fair_scheduling": fair_scheduling,
            "mode": mode,
        }

    def __enter__(self):
        import msvcrt

        CHECKPOINTS.mkdir(parents=True, exist_ok=True)
        self.lock_file = self.lock_path.open("a+b")

        if self.lock_path.stat().st_size == 0:
            self.lock_file.write(b"\0")
            self.lock_file.flush()

        self.lock_file.seek(0)

        try:
            msvcrt.locking(
                self.lock_file.fileno(), msvcrt.LK_NBLCK, 1
            )
        except OSError as error:
            self.lock_file.close()
            self.lock_file = None
            raise ManagerAlreadyRunning(
                "Another manager holds this project's runner lock."
            ) from error

        try:
            LOGS.mkdir(parents=True, exist_ok=True)
            self.logger = logging.getLogger("spine.manager.runner")
            self.logger.setLevel(logging.INFO)
            self.logger.propagate = False

            self.handler = RotatingFileHandler(
                LOGS / "manager.log",
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            self.handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(self.handler)
        except Exception:
            self.__exit__(None, None, None)
            raise

        return self

    def __exit__(self, exc_type, exc_value, traceback):
        import msvcrt

        try:
            if self.handler is not None:
                self.logger.removeHandler(self.handler)
                self.handler.close()
                self.handler = None
        finally:
            if self.lock_file is not None:
                try:
                    self.lock_file.seek(0)
                    msvcrt.locking(
                        self.lock_file.fileno(), msvcrt.LK_UNLCK, 1
                    )
                finally:
                    self.lock_file.close()
                    self.lock_file = None

    def _write_status(self):
        """Keep the previous complete snapshot if replacement fails."""
        temporary = self.status_path.with_suffix(".tmp")

        try:
            temporary.write_text(
                json.dumps(self.status, indent=2, ensure_ascii=True),
                encoding="utf-8",
            )

            for attempt in range(5):
                try:
                    os.replace(temporary, self.status_path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (2 ** attempt))

        except OSError as error:
            # Status is operational reporting, not database work state.
            # Leave the old JSON intact and retry on the next event.
            if not self.status_write_failed:
                self.logger.warning(
                    json.dumps(
                        {
                            "time": utc_now(),
                            "event": "manager_status_write_failed",
                            "error_type": type(error).__name__,
                            "errno": error.errno,
                            "winerror": getattr(error, "winerror", None),
                            "message": (
                                "Status snapshot could not be updated. "
                                "Database processing continues; the status "
                                "file may be stale."
                            ),
                        },
                        ensure_ascii=True,
                        sort_keys=True,
                    )
                )

            self.status_write_failed = True
            return False

        if self.status_write_failed:
            self.logger.info(
                json.dumps(
                    {
                        "time": utc_now(),
                        "event": "manager_status_write_recovered",
                    },
                    sort_keys=True,
                )
            )

        self.status_write_failed = False
        return True

    def emit(self, event, **details):
        document = {
            "time": utc_now(),
            "event": event,
            **details,
        }
        encoded = json.dumps(
            document, ensure_ascii=True, sort_keys=True
        )

        self.logger.info(encoded)

        if sys.stdout is not None:
            try:
                print(encoded, flush=True)
            except OSError:
                pass

        self.status["updated_at"] = document["time"]
        self.status["last_event"] = event

        if event == "manager_started":
            self.status["state"] = "running"
        elif event == "cycle_finished":
            self.status["last_cycle"] = document
            self.status["state"] = (
                "degraded"
                if details["queue"]["blocked"]
                or details["processed"]["retry_scheduled"]
                or details["processed"]["blocked"]
                else "running"
            )
        elif event == "work_result":
            self.status["last_work"] = document
        elif event == "manager_stopped":
            self.status["state"] = "stopped"
            self.status["stop_reason"] = details.get("reason")
        elif event == "manager_failed":
            self.status["state"] = "failed"
            self.status["last_failure"] = document

        self._write_status()

    def should_stop(self, stop_event):
        return stop_event.is_set() or self.stop_path.exists()

    def wait(self, seconds, stop_event):
        deadline = time.monotonic() + seconds

        while not self.should_stop(stop_event):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            stop_event.wait(min(remaining, 0.25))