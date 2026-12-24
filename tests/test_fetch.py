"""Retries: a busy server must not cost a day's update, a wrong address must fail at once."""

import subprocess
import unittest
import urllib.error
from unittest import mock

from patchlag import fetch


class TestRetry(unittest.TestCase):
    def run_with(self, *outcomes):
        fn = mock.Mock(side_effect=outcomes)
        with mock.patch.object(fetch.time, "sleep") as sleep:
            try:
                return fetch.retry(fn), fn.call_count, [c.args[0] for c in sleep.call_args_list]
            except Exception as e:  # noqa: BLE001
                return type(e).__name__, fn.call_count, None

    def test_retry(self):
        busy = subprocess.CalledProcessError(128, "git clone")
        self.assertEqual(self.run_with(busy, busy, "ok"), ("ok", 3, [20, 40]))
        self.assertEqual(self.run_with(ConnectionError(), "ok"), ("ok", 2, [2]))
        self.assertEqual(self.run_with(busy, busy, busy, busy, "ok"), ("CalledProcessError", 4, None))
        gone = urllib.error.HTTPError("u", 404, "gone", {}, None)
        self.assertEqual(self.run_with(gone, "ok"), ("HTTPError", 1, None))


if __name__ == "__main__":
    unittest.main()
