import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from baxter_t3 import resolve, root_thread, workspace


def thread(current, parent=None, relation=None, **extra):
    return dict(threadId=current, parentThreadId=parent, relationshipToParent=relation, **extra)


class T3LauncherTest(unittest.TestCase):
    def test_follow_only_delegations(self):
        long_id = "thread:delegated-task:command%3A" + "a" * 150
        threads = {
            long_id: thread(long_id, "child", "subagent"),
            "child": thread("child", "root", "subagent"),
            "root": thread("root"),
            "fork": thread("fork", "root", "fork"),
            "nested": thread("nested", "fork", "subagent"),
        }
        for current in (long_id, "child", "root"):
            self.assertEqual(root_thread(current, threads.__getitem__), "root")
        # A fork must not even need access to the other tree.
        del threads["root"]
        for current in ("fork", "nested"):
            self.assertEqual(root_thread(current, threads.__getitem__), "fork")

    def test_fail_closed(self):
        for data in (
            {},
            {"threadId": "a"},
            thread("wrong"),
            thread("a", "parent"),
            thread("a", None, "subagent"),
            thread("a", "b", "unknown"),
            thread("a", "b", "subagent", delegatedFrom={"threadId": "remote"}),
            thread("a", movedTo={"threadId": "remote"}),
            thread("a", archived=True),
            thread("a", settled=True),
            thread("a", "a", "subagent"),
            thread("a", "b", "subagent"),  # cycle through b
            thread("a", "missing", "subagent"),
        ):
            threads = {"a": data, "b": thread("b", "a", "subagent")}
            with self.subTest(data=data), self.assertRaises((KeyError, ValueError)):
                root_thread("a", threads.__getitem__)
        for invalid in ("", "a" * 129, "invalid%3Aroot", "--help", "trailing ", "a\nb"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                root_thread(invalid, thread)
        with self.assertRaises(ValueError):
            root_thread("a", lambda current: thread(current, current + "a", "subagent"))

    def test_cli_unavailable(self):
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("t3", 15)):
            with patch("subprocess.run", side_effect=failure), self.assertRaises(type(failure)):
                resolve(Path("/bin/t3"), Path("/home/test/.t3"), "a")

    def test_existing_layout_and_private_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "baxter"
            mount = base / hashlib.sha256(b"root").hexdigest()
            mount.mkdir(mode=0o700, parents=True)
            base.chmod(0o700)
            self.assertEqual(workspace(base, "root"), {
                "BX_DIR": str(mount / "state"), "BX_T3_ROOT_THREAD_ID": "root",
            })
            self.assertFalse((mount / "state").exists())
            self.assertNotEqual(workspace(base, "fork")["BX_DIR"], str(mount / "state"))
            mount.chmod(0o755)
            with self.assertRaises(PermissionError):
                workspace(base, "root")
            mount.rmdir()
            os.symlink(tmp, mount)
            with self.assertRaises(PermissionError):
                workspace(base, "root")
            base.chmod(0o755)
            with self.assertRaises(PermissionError):
                workspace(base, "new")
