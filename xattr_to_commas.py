#!/usr/bin/env python3
import argparse
import os
import struct
import sys
import subprocess

XATTR_NAME = "user.RISC_OS.LoadExec"
DEFAULT_FILETYPE = 0xFFF


def get_xattr(path, name):
    if hasattr(os, "getxattr"):
        try:
            return os.getxattr(path, name)
        except OSError:
            return None

    try:
        result = subprocess.run(
            ["xattr", "-p", "-x", name, path],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except OSError:
        return None

    if result.returncode != 0:
        return None

    hex_string = "".join(result.stdout.split())
    if len(hex_string) % 2:
        print(f"warning: odd-length hex xattr on {path!r}: {hex_string!r}", file=sys.stderr)
        return None

    try:
        return bytes.fromhex(hex_string)
    except ValueError:
        print(f"warning: could not decode hex xattr on {path!r}: {hex_string!r}", file=sys.stderr)
        return None


def remove_xattr(path, name):
    if hasattr(os, "removexattr"):
        os.removexattr(path, name)
        return

    result = subprocess.run(
        ["xattr", "-d", name, path],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if result.returncode != 0:
        raise OSError(result.stderr.strip() or f"xattr -d failed with status {result.returncode}")


def read_loadexec_xattr(path):
    data = get_xattr(path, XATTR_NAME)
    if data is None:
        return None

    if len(data) < 8:
        print(f"warning: ignoring short xattr on {path!r}: {len(data)} bytes", file=sys.stderr)
        return None

    # Matches the C XattrInfo layout: native-endian uint32_t words.
    load, exec_ = struct.unpack("=II", data[:8])
    attribs = 0x03
    if len(data) >= 12:
        attribs = struct.unpack("=I", data[8:12])[0]

    return load, exec_, attribs


def comma_suffix_for(load, exec_):
    if (load & 0xFFF00000) == 0xFFF00000:
        filetype = (load >> 8) & 0xFFF

        # Legacy HostFS doesn't append ,fff for default Text.
        if filetype == DEFAULT_FILETYPE:
            return ""

        return f",{filetype:03x}"

    return f",{load:x}-{exec_:x}"


def target_path_for(path, load, exec_):
    directory, leaf = os.path.split(path)
    suffix = comma_suffix_for(load, exec_)

    if suffix:
        # If the file already has precisely the required legacy suffix,
        # don't append it again.
        if leaf.lower().endswith(suffix.lower()):
            new_leaf = leaf
        else:
            new_leaf = leaf + suffix
    else:
        new_leaf = leaf

    return os.path.join(directory, new_leaf)


def describe_action(path, new_path, should_remove_xattr):
    if path != new_path:
        print(f"rename: {path} -> {new_path}")
    elif should_remove_xattr:
        print(f"remove xattr: {path}")
    else:
        print(f"would affect: {path}")


def convert_one(path, apply, keep_xattr, overwrite):
    xattr = read_loadexec_xattr(path)
    if xattr is None:
        return 0

    load, exec_, attribs = xattr
    new_path = target_path_for(path, load, exec_)
    should_remove_xattr = not keep_xattr

    if path == new_path and not should_remove_xattr:
        return 0

    describe_action(path, new_path, should_remove_xattr)

    if not apply:
        return 1

    if path != new_path:
        if os.path.exists(new_path):
            if not overwrite:
                print(f"error: target exists, not renaming: {new_path}", file=sys.stderr)
                return 1
            os.unlink(new_path)

        os.rename(path, new_path)
        path = new_path

    if should_remove_xattr:
        try:
            remove_xattr(path, XATTR_NAME)
        except OSError as e:
            print(f"warning: could not remove xattr from {path!r}: {e}", file=sys.stderr)

    return 1


def walk_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        # Avoid macOS Finder noise.
        filenames = [name for name in filenames if name != ".DS_Store"]

        for name in filenames:
            yield os.path.join(dirpath, name)


def main():
    parser = argparse.ArgumentParser(
        description="Convert RISC OS LoadExec xattrs back to legacy HostFS comma suffixes."
    )
    parser.add_argument("directory", help="directory to scan recursively")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="actually rename files and remove xattrs; default is dry run",
    )
    parser.add_argument(
        "--keep-xattr",
        action="store_true",
        help="do not remove user.RISC_OS.LoadExec after converting",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="allow replacement if the target comma-suffixed filename already exists",
    )

    args = parser.parse_args()

    root = os.path.abspath(args.directory)
    if not os.path.isdir(root):
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 1

    count = 0
    for path in walk_files(root):
        count += convert_one(
            path,
            apply=args.apply,
            keep_xattr=args.keep_xattr,
            overwrite=args.overwrite,
        )

    if args.apply:
        print(f"changed {count} file(s)")
    else:
        print(f"would affect {count} file(s); rerun with --apply to change them")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
