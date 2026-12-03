"""Find package ecosystem suffixes in an OSV ZIP without extracting entries."""

import json
import sys
from threading import Event, Thread
from zipfile import BadZipFile, ZipFile


class ProgressZipFile(ZipFile):
    """Report entries indexed while ZipFile reads a large central directory."""

    def __init__(self, path):
        finished = Event()

        def report_index():
            previous = 0
            while not finished.wait(20):
                # ZipFile appends to this list during initialization. Read only its length.
                count = len(getattr(self, "filelist", ()))
                if count > previous:
                    print(f"progress: index {count}", file=sys.stderr, flush=True)
                    previous = count

        reporter = Thread(target=report_index)
        reporter.start()
        try:
            super().__init__(path)
        finally:
            finished.set()
            reporter.join()


def package_ecosystems(record):
    """Validate the envelope and package fields needed for the scan."""
    if not isinstance(record, dict) or any(
        not isinstance(record.get(field), str) or not record[field]
        for field in ("id", "modified")
    ):
        raise ValueError("expected non-empty string id and modified fields")
    affected = record.get("affected", [])
    if not isinstance(affected, list):
        raise ValueError("affected must be an array")
    for index, entry in enumerate(affected):
        path = f"affected[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{path} must be an object")
        if "package" not in entry:
            continue
        package = entry["package"]
        if not isinstance(package, dict):
            raise ValueError(f"{path}.package must be an object")
        for field in ("ecosystem", "name"):
            if not isinstance(package.get(field), str) or not package[field]:
                raise ValueError(f"{path}.package.{field} must be a non-empty string")
        if "purl" in package and not isinstance(package["purl"], str):
            raise ValueError(f"{path}.package.purl must be a string")
        key = package["ecosystem"]
        base, separator, suffix = key.partition(":")
        if not base or (separator and not suffix):
            raise ValueError(f"{path}.package.ecosystem must have a base and a non-empty suffix when present")
        yield key


def scan(path, base):
    """Read each JSON entry in full so zipfile verifies its CRC."""
    prefix = f"{base}:"
    keys = set()
    record_count = 0
    with ProgressZipFile(path) as archive:
        entries = archive.infolist()
        total = len(entries)
        print(f"progress: scan 0/{total}", file=sys.stderr, flush=True)
        for index, entry in enumerate(entries):
            if index and index % 8192 == 0:
                print(f"progress: scan {index}/{total}", file=sys.stderr, flush=True)
            if entry.is_dir() or not entry.filename.endswith(".json"):
                continue
            record_count += 1
            try:
                with archive.open(entry) as payload:
                    for key in package_ecosystems(json.load(payload)):
                        if key.startswith(prefix):
                            keys.add(key)
            except (BadZipFile, OSError, RuntimeError, ValueError) as error:
                raise ValueError(f"{entry.filename!r}: {error}") from error
    if not record_count:
        raise ValueError("export contains no JSON records")
    return sorted(keys)


if __name__ == "__main__":
    try:
        print(json.dumps(scan(sys.argv[1], sys.argv[2])))
    except (BadZipFile, OSError, RuntimeError, ValueError) as error:
        sys.exit(str(error))
