"""Launch the manager without depending on a terminal environment."""

import argparse
import os
from pathlib import Path
import runpy
import sys
import traceback


PROJECT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-scope")
    parser.add_argument("--alert-allocation", action="store_true")
    args = parser.parse_args()

    os.chdir(PROJECT)
    sys.path.insert(0, str(PROJECT / "tools"))
    sys.path.insert(0, str(PROJECT / "src"))

    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise RuntimeError("APPDATA is unavailable for this account")

    passfile = Path(appdata) / "SPINE" / "credentials" / "pgpass.conf"

    sys.argv = [
        str(PROJECT / "tools" / "run_manager.py"),
        "--dbname", "spine",
        "--passfile", str(passfile),
        "--fair-scheduling",
        "--batch-size", "10",
        "--poll-seconds", "5",
    ]

    if args.alert_allocation:
        sys.argv.append("--alert-allocation")

    if args.source_scope is not None:
        sys.argv.extend(["--source-scope", args.source_scope])

    runpy.run_path(sys.argv[0], run_name="__main__")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        error_path = PROJECT / "data" / "logs" / "manager_launcher_error.log"
        error_path.parent.mkdir(parents=True, exist_ok=True)
        error_path.write_text(traceback.format_exc(), encoding="utf-8")
        raise