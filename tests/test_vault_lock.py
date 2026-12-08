"""Cross-process tests for the exclusive vault session lock."""

import subprocess
import sys

from filelock import FileLock


def test_second_process_cannot_acquire_held_vault_lock(tmp_path):
    lock_path = tmp_path / ".vault.lock"
    child_code = (
        "import sys\n"
        "from filelock import FileLock, Timeout\n"
        "lock = FileLock(sys.argv[1], timeout=0)\n"
        "try:\n"
        "    lock.acquire()\n"
        "except Timeout:\n"
        "    raise SystemExit(2)\n"
        "lock.release()\n"
    )

    with FileLock(str(lock_path), timeout=0):
        blocked = subprocess.run(
            [sys.executable, "-c", child_code, str(lock_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert blocked.returncode == 2, blocked.stderr

    available = subprocess.run(
        [sys.executable, "-c", child_code, str(lock_path)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert available.returncode == 0, available.stderr


def test_vault_lock_is_released_by_operating_system_after_process_exit(tmp_path):
    lock_path = tmp_path / ".vault.lock"
    child_code = (
        "import os, sys\n"
        "from filelock import FileLock\n"
        "FileLock(sys.argv[1], timeout=0).acquire()\n"
        "os._exit(0)\n"
    )

    child = subprocess.run(
        [sys.executable, "-c", child_code, str(lock_path)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert child.returncode == 0, child.stderr

    # A stale lock file may remain, but the OS lock must not remain held.
    with FileLock(str(lock_path), timeout=0):
        pass
