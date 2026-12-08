"""List and export regular files from the read-only share mount."""

import json
import os
from pathlib import PurePosixPath
import stat
import sys

DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def regular_paths(directory, *, max_entries=4096, max_name_bytes=2 * 1024 * 1024):
    remaining = max_entries
    name_bytes = max_name_bytes

    def walk(descriptor, prefix, depth):
        nonlocal remaining, name_bytes
        if depth > 64:
            raise ValueError("artifact listing exceeds directory depth limit")
        with os.scandir(descriptor) as entries:
            for entry in entries:
                remaining -= 1
                if remaining < 0:
                    raise ValueError("artifact listing exceeds tree entry limit")
                path = prefix + entry.name
                if entry.is_file(follow_symlinks=False):
                    name_bytes -= len(os.fsencode(path))
                    if name_bytes < 0:
                        raise ValueError("artifact listing exceeds path byte limit")
                    yield path
                elif entry.is_dir(follow_symlinks=False):
                    child = os.open(entry.name, DIRECTORY, dir_fd=descriptor)
                    try:
                        yield from walk(child, path + "/", depth + 1)
                    finally:
                        os.close(child)

    return walk(directory, "", 0)

def export(directory, path, remaining):
    parts = path.split("/")
    if PurePosixPath(path).is_absolute() or any(part in ("", ".", "..") for part in parts):
        raise ValueError("artifact path must be relative to the share")

    parent = os.dup(directory)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("artifact must be a regular file")
            if before.st_size > remaining:
                raise ValueError("artifact exceeds the export byte limit")
            remaining = before.st_size
            while remaining:
                chunk = source.read(min(remaining, 65536))
                if not chunk:
                    raise ValueError("artifact changed during export")
                sys.stdout.buffer.write(chunk)
                remaining -= len(chunk)
            after = os.fstat(source.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns
            ):
                raise ValueError("artifact changed during export")
    finally:
        os.close(parent)


def main():
    directory = os.open("/share", DIRECTORY)
    try:
        if sys.argv[1:] == ["--list-budget"]:
            print(json.dumps(sorted(regular_paths(directory))))
        elif len(sys.argv) == 4 and sys.argv[2] == "--verified":
            export(directory, sys.argv[1], int(sys.argv[3]))
        else:
            raise ValueError("expected --list-budget or PATH --verified MAX_BYTES")
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError) as error:
        sys.exit(f"artifact access failed: {error}")
