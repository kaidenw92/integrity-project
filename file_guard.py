"""Integrity Guard: SHA-256 file baselines and offline known-hash matching.

Python 3.10+, standard library only. Run ``python file_guard.py --help``.
This is an educational integrity monitor, not a complete antivirus engine.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys


CHUNK_SIZE = 1024 * 1024  # Read at most 1 MiB of file contents at a time.
SCHEMA_VERSION = 1
SHA256_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


class GuardError(Exception):
    """An expected input or scan failure that the CLI can explain clearly."""


@dataclass
class Snapshot:
    """Successfully hashed files, plus everything we could not inspect."""

    files: dict[str, dict] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_link_or_reparse(metadata: os.stat_result) -> bool:
    """Include Windows junctions/reparse points as well as normal symlinks."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & reparse_flag)


def file_identity(metadata: os.stat_result) -> tuple:
    """Best-effort signal that a file changed or was replaced during hashing."""
    # Compare ctime only within the same API below: lstat and fstat can give
    # it different meanings on Windows, even for an unchanged file.
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_size,
        metadata.st_mtime_ns,
    )


def hash_file(path: Path, chunk_size: int = CHUNK_SIZE) -> dict:
    """Hash bytes in chunks; reject links, special files, and observed races.

    Metadata checks detect some concurrent edits. They do not make this an
    atomic filesystem snapshot or a defense against every filesystem race.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    before = path.lstat()
    if is_link_or_reparse(before) or not stat.S_ISREG(before.st_mode):
        raise GuardError("Expected a regular file, not a link or special file")

    digest = hashlib.sha256()
    bytes_read = 0
    # O_NOFOLLOW avoids following a swapped final symlink where supported.
    # O_NONBLOCK avoids blocking on a swapped FIFO on POSIX systems.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or is_link_or_reparse(opened)
                or file_identity(before) != file_identity(opened)):
            raise GuardError("File changed before it could be read")
        while True:
            block = stream.read(chunk_size)
            if not block:
                break
            digest.update(block)
            bytes_read += len(block)
        after = os.fstat(stream.fileno())

    final = path.lstat()
    if (file_identity(opened) != file_identity(after)
            or opened.st_ctime_ns != after.st_ctime_ns
            or file_identity(after) != file_identity(final)
            or before.st_ctime_ns != final.st_ctime_ns
            or is_link_or_reparse(final) or bytes_read != after.st_size):
        raise GuardError("File changed while being hashed; retry the scan")
    return {
        "sha256": digest.hexdigest(),
        "size": bytes_read,
        "mtime_ns": after.st_mtime_ns,
    }


def resolve_root(target: str | Path) -> Path:
    root = Path(target).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise GuardError(f"Target must be a directory: {root}")
    return root


def external_path(value: str | Path, root: Path, label: str) -> Path:
    """Keep control files out of the monitored tree to avoid self changes."""
    if value == "":
        raise GuardError(f"{label} path cannot be empty")
    path = Path(value).expanduser().resolve()
    if path == root or root in path.parents:
        raise GuardError(f"{label} must be outside the monitored directory: {root}")
    return path


def require_new_file(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise GuardError(f"Refusing to overwrite existing file: {path}")
    if not path.parent.is_dir():
        raise GuardError(f"Output parent directory does not exist: {path.parent}")


def collect_files(root: Path) -> Snapshot:
    """Walk regular files recursively without intentionally following links."""
    snapshot = Snapshot()
    pending = [root]
    while pending:
        directory = pending.pop()
        relative_dir = directory.relative_to(root).as_posix()
        try:
            metadata = directory.lstat()
            if is_link_or_reparse(metadata):
                snapshot.skipped.append({"path": relative_dir, "message": "Link/reparse directory"})
                continue
            if not stat.S_ISDIR(metadata.st_mode):
                raise GuardError("Directory disappeared or changed type during scan")
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except (OSError, GuardError) as exc:
            snapshot.errors.append({"path": relative_dir, "message": str(exc)})
            continue

        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            try:
                metadata = entry.stat(follow_symlinks=False)
                if is_link_or_reparse(metadata):
                    snapshot.skipped.append({"path": relative, "message": "Link/reparse point"})
                elif stat.S_ISDIR(metadata.st_mode):
                    pending.append(path)
                elif stat.S_ISREG(metadata.st_mode):
                    # Catch ordinary parent-link swaps before opening the file.
                    if not path.resolve(strict=True).is_relative_to(root):
                        raise GuardError("File resolved outside the monitored directory")
                    snapshot.files[relative] = hash_file(path)
                else:
                    snapshot.skipped.append({"path": relative, "message": "Special file"})
            except (OSError, GuardError) as exc:
                snapshot.errors.append({"path": relative, "message": str(exc)})

    snapshot.files = dict(sorted(snapshot.files.items()))
    snapshot.errors.sort(key=lambda item: item["path"])
    snapshot.skipped.sort(key=lambda item: item["path"])
    return snapshot


def reject_duplicate_keys(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise GuardError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def load_json(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8-sig") as stream:
            document = json.load(stream, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, UnicodeError) as exc:
        raise GuardError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise GuardError(f"JSON document must be an object: {path}")
    if type(document.get("schema_version")) is not int or document["schema_version"] != SCHEMA_VERSION:
        raise GuardError(f"Unsupported or missing schema_version in {path}")
    return document


def valid_digest(value: object) -> bool:
    return isinstance(value, str) and SHA256_PATTERN.fullmatch(value) is not None


def load_baseline(path: Path) -> dict:
    document = load_json(path)
    if document.get("algorithm") != "sha256":
        raise GuardError("Baseline algorithm must be sha256")
    root = document.get("root")
    if not isinstance(root, str) or not Path(root).is_absolute():
        raise GuardError("Baseline root must be an absolute directory path")
    if not isinstance(document.get("created_at"), str):
        raise GuardError("Baseline is missing its created_at timestamp")
    files = document.get("files")
    if not isinstance(files, dict):
        raise GuardError("Baseline files must be a mapping")
    for relative, record in files.items():
        parsed = PurePosixPath(relative)
        if (not relative or relative == "." or parsed.is_absolute()
                or ".." in parsed.parts or parsed.as_posix() != relative):
            raise GuardError(f"Invalid relative path in baseline: {relative!r}")
        if (not isinstance(record, dict) or not valid_digest(record.get("sha256"))
                or type(record.get("size")) is not int or record["size"] < 0
                or type(record.get("mtime_ns")) is not int):
            raise GuardError(f"Invalid fingerprint for {relative!r}")
        record["sha256"] = record["sha256"].lower()
    return document


def load_signatures(path: Path) -> dict[str, dict[str, str]]:
    document = load_json(path)
    entries = document.get("signatures")
    if not isinstance(entries, list):
        raise GuardError("Signature database must contain a signatures list")
    signatures = {}
    for entry in entries:
        if not isinstance(entry, dict) or not valid_digest(entry.get("sha256")):
            raise GuardError("Each signature needs a 64-character hexadecimal SHA-256 digest")
        if any(not isinstance(entry.get(key), str) or not entry[key].strip()
               for key in ("label", "source")):
            raise GuardError("Each signature needs a nonempty label and source")
        digest = entry["sha256"].lower()
        if digest in signatures:
            raise GuardError(f"Duplicate signature digest: {digest}")
        signatures[digest] = {"label": entry["label"], "source": entry["source"]}
    return signatures


def write_json_new(path: Path, document: dict) -> None:
    """Exclusive creation prevents accidental baseline/report replacement.

    Serialize before opening. Remove our new file if writing fails so a partial
    baseline is not left looking usable. This is not crash-durable storage.
    """
    payload = json.dumps(document, indent=2, ensure_ascii=True) + "\n"
    stream = path.open("x", encoding="utf-8")
    try:
        with stream:
            stream.write(payload)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def compare_files(original: dict, snapshot: Snapshot) -> dict[str, list[str]]:
    old_paths, new_paths = set(original), set(snapshot.files)
    unavailable = [item["path"] for item in snapshot.errors + snapshot.skipped]

    def cannot_verify(relative: str) -> bool:
        return any(prefix == "." or relative == prefix or relative.startswith(prefix + "/")
                   for prefix in unavailable)

    missing = old_paths - new_paths
    common = old_paths & new_paths
    return {
        "added": sorted(new_paths - old_paths),
        "modified": sorted(path for path in common
                           if original[path]["sha256"] != snapshot.files[path]["sha256"]),
        "deleted": sorted(path for path in missing if not cannot_verify(path)),
        "unchanged": sorted(path for path in common
                            if original[path]["sha256"] == snapshot.files[path]["sha256"]),
        "unverified": sorted(path for path in missing if cannot_verify(path)),
    }


def build_report(command: str, root: Path, baseline_path: Path | None,
                 original: dict, snapshot: Snapshot,
                 signatures: dict | None) -> dict:
    # check has no baseline: do not misleadingly classify every file as added.
    comparison = compare_files(original, snapshot) if command == "scan" else {
        key: [] for key in ("added", "modified", "deleted", "unchanged", "unverified")
    }
    matches = []
    if signatures is not None:
        for path, record in snapshot.files.items():
            signature = signatures.get(record["sha256"])
            if signature is not None:
                matches.append({"path": path, "sha256": record["sha256"], **signature})
    malware_check = "not_requested" if signatures is None else (
        "known_hash_matches" if matches else "no_known_hash_matches"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "command": command,
        "root": str(root),
        "baseline": str(baseline_path) if baseline_path else None,
        "scanned_at": utc_now(),
        "complete": not snapshot.errors and not comparison["unverified"],
        "files_scanned": len(snapshot.files),
        **comparison,
        "signature_count": len(signatures) if signatures is not None else None,
        "malware_check": malware_check,
        "matches": matches,
        "errors": snapshot.errors,
        "skipped": snapshot.skipped,
    }


def report_exit_code(report: dict) -> int:
    if not report["complete"]:
        return 2
    findings = any(report[key] for key in ("added", "modified", "deleted", "matches"))
    return 1 if findings else 0


def print_report(report: dict) -> None:
    print(f"Integrity Guard | {report['command']} | {report['root']}")
    print(f"Regular files hashed: {report['files_scanned']}")
    print("Scan status: " + ("COMPLETE (regular-file scope)" if report["complete"] else "INCOMPLETE"))
    if report["command"] == "scan":
        for category in ("added", "modified", "deleted", "unchanged", "unverified"):
            print(f"{category.upper()}: {len(report[category])}")
            if category != "unchanged":
                for path in report[category]:
                    print(f"  {path!r}")
    if report["signature_count"] is None:
        print("Known-hash check: NOT REQUESTED (use --signatures)")
    else:
        print(f"Signatures loaded: {report['signature_count']}")
        print(f"Known-hash matches: {len(report['matches'])}")
        for match in report["matches"]:
            print(f"  MATCH {match['path']!r}: {match['label']!r} | source: {match['source']!r}")
        print("No match does not prove safety. Only supplied exact hashes are checked.")
    for category in ("errors", "skipped"):
        for item in report[category]:
            print(f"{category.upper()}: {item['path']!r}: {item['message']!r}")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    init = subparsers.add_parser("init", help="Create a trusted baseline (never overwrite)")
    init.add_argument("target", help="Directory containing files to monitor")
    init.add_argument("--baseline", required=True, help="New JSON file outside target")
    scan = subparsers.add_parser("scan", help="Compare current files with a saved baseline")
    scan.add_argument("--baseline", required=True)
    scan.add_argument("--signatures", help="Optional offline SHA-256 signature JSON")
    scan.add_argument("--report", help="New JSON report outside target")
    check = subparsers.add_parser("check", help="Check known hashes without a baseline")
    check.add_argument("target")
    check.add_argument("--signatures", required=True)
    check.add_argument("--report", help="New JSON report outside target")
    hash_command = subparsers.add_parser("hash", help="Print one regular file's SHA-256")
    hash_command.add_argument("file")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = create_parser().parse_args(argv)
    try:
        if args.command == "hash":
            # Do not resolve the final component: hash_file must see symlinks.
            record = hash_file(Path(args.file).expanduser().absolute())
            print(record["sha256"])
            return 0

        if args.command == "init":
            root = resolve_root(args.target)
            baseline_path = external_path(args.baseline, root, "Baseline")
            require_new_file(baseline_path)
            snapshot = collect_files(root)
            for item in snapshot.skipped:
                print(f"SKIPPED: {item['path']!r}: {item['message']!r}")
            if snapshot.errors:
                details = "; ".join(f"{e['path']!r}: {e['message']}" for e in snapshot.errors)
                raise GuardError(f"Baseline not saved because files could not be inspected: {details}")
            baseline = {
                "schema_version": SCHEMA_VERSION, "algorithm": "sha256",
                "root": str(root), "created_at": utc_now(), "files": snapshot.files,
            }
            write_json_new(baseline_path, baseline)
            print(f"Saved baseline: {baseline_path}")
            print(f"Regular files recorded: {len(snapshot.files)}; skipped: {len(snapshot.skipped)}")
            print("Trust this baseline only if its source files and storage are trustworthy.")
            return 0

        baseline_path = None
        original = {}
        if args.command == "scan":
            baseline_path = Path(args.baseline).expanduser().resolve(strict=True)
            baseline = load_baseline(baseline_path)
            stored_root = Path(baseline["root"])
            # A saved canonical root must not silently redirect to another tree.
            if is_link_or_reparse(stored_root.lstat()):
                raise GuardError("Saved monitored root became a link/reparse point")
            root = resolve_root(stored_root)
            if root != stored_root:
                raise GuardError("Saved monitored root now resolves to a different directory")
            external_path(baseline_path, root, "Baseline")
            original = baseline["files"]
        else:
            root = resolve_root(args.target)
        signatures = None
        if args.signatures is not None:
            signature_path = external_path(args.signatures, root, "Signature database")
            signatures = load_signatures(signature_path)
        report_path = None
        if args.report is not None:
            report_path = external_path(args.report, root, "Report")
            require_new_file(report_path)

        snapshot = collect_files(root)
        report = build_report(args.command, root, baseline_path, original, snapshot, signatures)
        if report_path:
            write_json_new(report_path, report)
        print_report(report)
        if report_path:
            print(f"JSON report: {report_path}")
        return report_exit_code(report)
    except (OSError, GuardError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("ERROR: Scan interrupted; no complete result is available.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
