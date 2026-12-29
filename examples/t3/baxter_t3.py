#!/usr/bin/python3 -I
"""Select one Baxter workspace per local T3 delegation tree, before sandboxing."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from collections.abc import Callable
from pathlib import Path


def root_thread(thread_id: str, read: Callable[[str], dict]) -> str:
    """Follow explicit subagent edges only. A fork starts its own tree."""
    seen = set()
    while True:
        # T3's delegated IDs can contain percent escapes and exceed the
        # enrollment limit. Only the root ID will be sent to Baxter.
        if (
            not isinstance(thread_id, str)
            or not thread_id
            or thread_id.startswith("-")
            or not thread_id.isprintable()
            or thread_id != thread_id.strip()
            or thread_id in seen
            or len(seen) >= 32
        ):
            raise ValueError("invalid or cyclic T3 delegation")
        seen.add(thread_id)
        thread = read(thread_id)
        if (
            not isinstance(thread, dict)
            or thread.get("threadId") != thread_id
            or thread.get("delegatedFrom") is not None
            or thread.get("movedTo") is not None
            or thread.get("archived")
            or thread.get("settled")
        ):
            raise ValueError("expected an active local T3 thread")
        # Require explicit metadata. A missing link must never cause a new
        # enrollment for a subagent or silently turn a fork into a delegation.
        relation = thread["relationshipToParent"]
        parent = thread["parentThreadId"]
        if relation is None and parent is None:
            break
        if not isinstance(parent, str) or not parent or parent in seen:
            raise ValueError("missing or cyclic T3 parent")
        if relation == "fork":
            break
        if relation != "subagent":
            raise ValueError("unknown T3 parent relationship")
        thread_id = parent
    if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", thread_id):
        raise ValueError("invalid Baxter enrollment ID")
    return thread_id


def resolve(t3: Path, base_dir: Path, thread_id: str) -> str:
    """Run the operator's T3 CLI outside the agent, without forwarding its output."""
    if not t3.is_absolute() or not base_dir.is_absolute():
        raise ValueError("use absolute paths for T3")
    deadline = time.monotonic() + 15

    def read(current: str) -> dict:
        result = subprocess.run(
            [t3, "thread", "show", "--base-dir", base_dir, "--messages", "0", "--json", current],
            cwd="/", env={"HOME": str(base_dir.parent), "PATH": os.defpath},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=deadline - time.monotonic(),
        )
        return json.loads(result.stdout)["thread"]

    return root_thread(thread_id, read)


def workspace(storage: Path, root: str) -> dict[str, str]:
    """Prepare a private mount point. bx creates and locks the state inside it."""
    if not storage.is_absolute():
        raise ValueError("use an absolute storage path")
    name = hashlib.sha256(root.encode("ascii")).hexdigest()
    for path in (storage, storage / name):
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise PermissionError("Baxter thread storage must be private")
    return {"BX_DIR": str(storage / name / "state"), "BX_T3_ROOT_THREAD_ID": root}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--t3", required=True, type=Path)
    parser.add_argument("--base-dir", required=True, type=Path)
    parser.add_argument("--storage", required=True, type=Path)
    args = parser.parse_args()
    try:
        root = resolve(args.t3, args.base_dir, os.environ["T3CODE_THREAD_ID"])
        print(json.dumps(workspace(args.storage, root)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        parser.exit(1, "Cannot select a local Baxter workspace from T3.\n")
