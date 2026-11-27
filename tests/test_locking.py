"""One recorder per trail and one witness run per state file, on POSIX and Windows."""

import threading

import pytest

from flagtrail import locking
from flagtrail.config import Config
from flagtrail.runtime import lock_data_dir
from flagtrail.witness import exclusive


def test_a_second_recorder_is_refused(tmp_path):
    cfg = Config(data_dir=tmp_path, origin="t.local/x")
    first = lock_data_dir(cfg)
    with pytest.raises(RuntimeError, match="already using"):
        lock_data_dir(cfg)
    first.close()  # the lock goes with the file
    lock_data_dir(cfg).close()


def test_a_second_witness_run_waits_its_turn(tmp_path):
    state = tmp_path / "w"
    entered = threading.Event()

    def second() -> None:
        with exclusive(state):
            entered.set()

    with exclusive(state):
        t = threading.Thread(target=second)
        t.start()
        assert not entered.wait(0.5), "a second run got in while the first held the lock"
    assert entered.wait(10), "the second run never got the lock"
    t.join(10)


def test_try_lock_unlock(tmp_path):
    path = tmp_path / "l"
    with open(path, "a+", encoding="utf-8") as a, open(path, "a+", encoding="utf-8") as b:
        assert locking.try_lock(a)
        assert not locking.try_lock(b)
        locking.unlock(a)
        assert locking.try_lock(b)
        locking.unlock(b)
