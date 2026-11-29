"""Tie every release file to the build job that produced it.

record PATH...                         run by a build job: write the SHA-256 of
                                       each of its own files to GITHUB_OUTPUT.
collect DOWNLOADS OUTPUT VERSION       run by publish: accept each artifact only
                                       if it holds exactly the files its source
                                       is expected to build, with the hashes
                                       that source job reported, then move them
                                       into OUTPUT.

Any build job can upload or replace artifacts in the run, so the artifact
store alone does not say which job built a file. Job outputs do: publish reads
the browser job's output and, for the native matrix, an output that only the
leg with that target fills.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import sys


NATIVE_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
)


def expected_sources(version):
    return {
        "x86_64-unknown-linux-gnu": {
            f"lockbox-{version}-x86_64-unknown-linux-gnu.tar.gz",
            f"lockbox_{version}_amd64.deb",
        },
        "aarch64-apple-darwin": {f"lockbox-{version}-aarch64-apple-darwin.zip"},
        "x86_64-apple-darwin": {f"lockbox-{version}-x86_64-apple-darwin.zip"},
        "x86_64-pc-windows-msvc": {f"lockbox-{version}-x86_64-pc-windows-msvc.zip"},
        "browser": {f"lockbox-chrome-{version}.zip", f"lockbox-firefox-{version}.zip"},
    }


def artifact_name(source):
    return f"release-{source}"


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(paths):
    if not paths:
        raise SystemExit("No release assets to record.")
    hashes = {}
    for path in map(Path, paths):
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"Release asset is not a file: {path}")
        if path.name in hashes:
            raise SystemExit(f"Duplicate release asset name: {path.name}")
        hashes[path.name] = file_sha256(path)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"sha256={json.dumps(hashes, sort_keys=True, separators=(',', ':'))}\n")
    for name, value in sorted(hashes.items()):
        print(f"{value}  {name}")


def reported_hashes(source, raw):
    try:
        hashes = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        hashes = None
    if not isinstance(hashes, dict) or not all(
        isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in hashes.values()
    ):
        raise SystemExit(f"Job for {source} did not report valid SHA-256 digests.")
    return hashes


def job_reports():
    native = json.loads(os.environ["NATIVE_DIGESTS"])
    if set(native) != set(NATIVE_TARGETS):
        raise SystemExit(f"Unexpected native outputs: {sorted(native)}")
    reports = {target: native[target] for target in NATIVE_TARGETS}
    reports["browser"] = os.environ["BROWSER_DIGESTS"]
    return reports


def collect(downloads, output, version):
    downloads = Path(downloads)
    reports = job_reports()
    accepted = []
    for source, expected in expected_sources(version).items():
        directory = downloads / artifact_name(source)
        actual = {path.name for path in directory.iterdir()} if directory.is_dir() else set()
        if actual != expected:
            raise SystemExit(
                f"Artifact {artifact_name(source)} must hold exactly {sorted(expected)}; found {sorted(actual)}."
            )
        hashes = reported_hashes(source, reports[source])
        if set(hashes) != expected:
            raise SystemExit(f"Job for {source} reported {sorted(hashes)}; expected {sorted(expected)}.")
        for name in sorted(expected):
            path = directory / name
            if not path.is_file() or path.is_symlink():
                raise SystemExit(f"Release asset is not a file: {path}")
            if file_sha256(path) != hashes[name]:
                raise SystemExit(f"{name} does not match the SHA-256 reported by the {source} job.")
            accepted.append(path)
    output = Path(output)
    output.mkdir(parents=True)
    for path in accepted:
        path.rename(output / path.name)
    print(f"Matched all {len(accepted)} release assets to the jobs that built them.")


def main():
    command, *arguments = sys.argv[1:]
    if command == "record":
        record(arguments)
    elif command == "collect" and len(arguments) == 3:
        collect(*arguments)
    else:
        raise SystemExit("Usage: release-digests.py record PATH... | collect DOWNLOADS OUTPUT VERSION")


if __name__ == "__main__":
    main()
