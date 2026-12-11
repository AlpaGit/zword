#!/usr/bin/env python3
"""Verify the versioned-store contract between two native release archives.

The package version is part of every identity a store keeps: each sweep
profile name, each graph's analyzer name and so each artifact ID. A release
therefore never resumes or reads a sweep or a graph another release made, by
design. A store an earlier release wrote must still serve the newer one: it
finds the imported binary without importing it again, answers the earlier
sweep and graph with an explicit unsupported state naming the release that
made them, leaves every earlier file byte for byte as it was, and prepares and
finishes a sweep of its own beside the earlier one, which then passes the
detached and removed-input checks.
"""

import argparse
import hashlib
from importlib import import_module
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


archive_check = import_module("verify-release-archive")

# Every native sweep tool that names a sweep, with the arguments it needs
# besides the binary and sweep IDs.
SWEEP_TOOLS = (
    ("sweep_progress", {}),
    ("run_sweep_slice", {"max_candidates": 1}),
    ("read_sweep_page", {"offset": 0, "limit": 8}),
    ("read_sweep_integrity", {"offset": 0, "limit": 8}),
    ("read_sweep_ranges", {"offset": 0, "limit": 8}),
    ("read_sweep_inline_data", {"offset": 0, "limit": 8}),
    ("build_reference_index", {}),
)


def release(version):
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+].*)?", version)
    archive_check.require(match is not None, f"unexpected package version {version!r}")
    return tuple(int(part) for part in match.groups())


def open_package(args, label, work, env):
    """The CLI, MCP server and package version of one side. An archive is
    checked against its digest and source revision; an executables directory
    (local runs only) is taken as it is."""
    folder = getattr(args, f"{label}_executables")
    if folder is not None:
        cli, mcp = archive_check.executables(
            [path for path in folder.iterdir() if path.is_file()],
            ".exe" if sys.platform == "win32" else "",
        )
        cli_line, (version, _) = archive_check.version(cli, "zword", args.target, env)
        _, (mcp_version, _) = archive_check.version(mcp, "zword-mcp", args.target, env)
        archive_check.require(version == mcp_version, f"{label} executables differ in version")
        return cli, mcp, version
    path = getattr(args, f"{label}_archive")
    checksum = getattr(args, f"{label}_sha256")
    revision = getattr(args, f"{label}_revision")
    archive_check.require(archive_check.digest(path) == checksum, f"wrong archive digest: {path.name}")
    destination = work / label
    destination.mkdir()
    files = archive_check.unpack(path, destination)
    archive_check.require(
        archive_check.digest(path) == checksum, f"archive changed during unpacking: {path.name}"
    )
    cli, mcp = archive_check.executables(files, ".exe" if sys.platform == "win32" else "")
    _, cli_build = archive_check.version(cli, "zword", args.target, env)
    _, mcp_build = archive_check.version(mcp, "zword-mcp", args.target, env)
    archive_check.require(
        cli_build == mcp_build and cli_build[1] in (revision, revision[:12]),
        f"unexpected source revision: {path.name}",
    )
    return cli, mcp, cli_build[0]


def store_files(store):
    """The digest of every regular file below the store, by relative path."""
    return {
        path.relative_to(store).as_posix(): archive_check.digest(path)
        for path in sorted(store.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def tool_reply(client, name, **arguments):
    reply = client.request("tools/call", {"name": name, "arguments": arguments})
    content = reply.get("structuredContent")
    if content is None:
        content = json.loads(reply["content"][0]["text"])
    return reply.get("isError") is True, content


def require_unsupported(client, name, made_by, **arguments):
    failed, content = tool_reply(client, name, **arguments)
    archive_check.require(
        failed and content.get("status") == "unsupported" and content.get("made_by") == made_by
        and made_by in content.get("message", ""),
        f"{name} did not answer the {made_by} artifact with an explicit unsupported state: {content}",
    )
    return content


def require_cli_unsupported(cli, env, made_by, *args):
    result = subprocess.run([cli, *args], capture_output=True, text=True, encoding="utf-8",
                            env=env, cwd=cli.parent, timeout=archive_check.TIMEOUT)
    reply = json.loads(result.stdout)
    archive_check.require(
        result.returncode == 1 and reply.get("status") == "unsupported"
        and reply.get("made_by") == made_by,
        f"CLI {args[0]} did not answer the {made_by} artifact as unsupported: {reply}",
    )


def earlier_decompilation(client, cli, env, store, binary_id, row, made_by):
    """How the newer release answers the earlier row's decompilation pin:
    explicitly unsupported, or the stored page with the earlier release as
    its analyzer version."""
    arguments = {"binary_id": binary_id, "address": row["address"], "offset": 0, "limit": 4}
    failed, content = tool_reply(client, "read_decompilation",
                                 artifact_id=row["decompilation_artifact_id"], tokens=True, **arguments)
    if failed:
        archive_check.require(content.get("status") == "unsupported"
                              and content.get("made_by") == made_by,
                              f"the {made_by} decompilation pin failed: {content}")
        return "unsupported"
    archive_check.require(content.get("artifact_id") == row["decompilation_artifact_id"]
                          and content.get("analyzer_version") == made_by and content.get("lines"),
                          f"the {made_by} decompilation pin served another page: {content}")
    page = archive_check.checked_cli(cli, env, "read-decompilation", binary_id, row["address"],
                                     row["decompilation_artifact_id"], "--store", store, "--limit", "4")
    archive_check.require(page.get("analyzer_version") == made_by
                          and page.get("artifact_id") == row["decompilation_artifact_id"],
                          f"the CLI served another page for the {made_by} decompilation pin")
    return "served_as_stored"


def confirm_upgrade(args, work):
    env = archive_check.environment(work)
    old_cli, old_mcp, old_version = open_package(args, "old", work, env)
    new_cli, new_mcp, new_version = open_package(args, "new", work, env)
    archive_check.require(
        release(old_version) < release(new_version),
        f"the upgrade check needs an earlier release on the old side ({old_version} -> {new_version})",
    )
    samples = work / "samples"
    store = work / "store"
    samples.mkdir()
    archive_check.private_store_root(store)
    fixture = Path(__file__).resolve().parents[1] / archive_check.FIXTURE
    sample = samples / "sample.dylib"
    shutil.copyfile(fixture, sample)
    binary_id = archive_check.FIXTURE_SHA256

    # The earlier release imports the fixture, prepares a sweep, commits one
    # row and reads its pages.
    with archive_check.server(old_mcp, samples, store, env, work / "old.stderr") as client:
        archive_check.require(
            client.call("import_artifact", path=sample.name)["binary_id"] == binary_id,
            "previous build imported an unexpected fixture",
        )
        sweep_id = client.call("prepare_sweep", binary_id=binary_id)["sweep_id"]
        progress = client.call(
            "run_sweep_slice", binary_id=binary_id, sweep_id=sweep_id, max_candidates=1
        )
        before = archive_check.sweep_rows(client, binary_id, sweep_id)
        committed = [row for row in before if row is not None]
        archive_check.require(
            len(committed) == 1 and progress["processed_this_call"] == 1,
            "previous build did not commit one fixture result",
        )
        row = committed[0]
        old_mcp_page = archive_check.read_mcp(client, binary_id, row)
    old_cli_page = archive_check.read_cli(old_cli, env, store, binary_id, row)
    earlier_files = store_files(store)

    with archive_check.server(new_mcp, samples, store, env, work / "new.stderr") as client:
        # (a) The imported binary is found by its ID; nothing is imported again.
        listed = client.call("list_store", binary_id=binary_id)
        archive_check.require(binary_id in json.dumps(listed), "new MCP does not list the imported binary")
        # (b) Every sweep tool answers the earlier sweep as unsupported.
        for name, extra in SWEEP_TOOLS:
            require_unsupported(client, name, old_version, binary_id=binary_id, sweep_id=sweep_id,
                                **extra)
        # (c) The earlier graph pin is unsupported; the earlier decompilation
        # pin is unsupported or served as stored under its own version.
        require_unsupported(client, "read_function", old_version, binary_id=binary_id,
                            address=row["address"], artifact_id=row["graph_artifact_id"],
                            offset=0, limit=4)
        decompilation = earlier_decompilation(client, new_cli, env, store, binary_id, row, old_version)
        # (e) A sweep of this release, beside the earlier one, finishes.
        new_sweep_id = client.call("prepare_sweep", binary_id=binary_id)["sweep_id"]
        archive_check.require(new_sweep_id != sweep_id, "new MCP reused the earlier sweep ID")
        for _ in range(8):
            progress = client.call("run_sweep_slice", binary_id=binary_id, sweep_id=new_sweep_id,
                                   max_candidates=8)
            if progress["pending"] == 0:
                break
        archive_check.require(progress["pending"] == 0 and progress["failed"] == 0,
                              "new MCP did not finish its own sweep")
        new_rows = archive_check.sweep_rows(client, binary_id, new_sweep_id)
        archive_check.require(new_rows and all(result is not None for result in new_rows),
                              "new MCP left rows of its own sweep unpublished")
        new_rows = [dict(result, address=hex(int(str(result["address"]), 0))) for result in new_rows]
        new_mcp_pages = [archive_check.read_mcp(client, binary_id, result) for result in new_rows]
    for name in ("sweep-progress", "sweep-page"):
        require_cli_unsupported(new_cli, env, old_version, name, binary_id, sweep_id, "--store", store)
    require_cli_unsupported(new_cli, env, old_version, "read", binary_id, row["address"],
                            "--artifact-id", row["graph_artifact_id"], "--store", store, "--limit", "4")
    new_cli_pages = [archive_check.read_cli(new_cli, env, store, binary_id, result) for result in new_rows]
    # (d) Every earlier file is as the earlier release left it.
    later_files = store_files(store)
    changed = sorted(path for path, digest in earlier_files.items() if later_files.get(path) != digest)
    archive_check.require(not changed, f"new build changed or removed earlier store files: {changed}")

    # (f) The new sweep's pins without the input, after a restart.
    sample.unlink()
    removed = archive_check.check_detached(
        new_cli, new_mcp, samples, store, env, work / "detached.stderr", binary_id,
        new_rows, new_mcp_pages, new_cli_pages,
    )
    prior_pages = json.dumps(old_cli_page, sort_keys=True, separators=(",", ":")).encode("utf-8")
    archive_check.require(archive_check.equivalent_cli_mcp_pages([old_mcp_page], [old_cli_page]),
                          "the earlier release's CLI and MCP pages differ")
    return {
        "target": args.target,
        "old_revision": args.old_revision,
        "old_archive_sha256": args.old_sha256,
        "old_version": old_version,
        "new_revision": args.new_revision,
        "new_archive_sha256": args.new_sha256,
        "new_version": new_version,
        "fixture_sha256": binary_id,
        "sweep_id": sweep_id,
        "preserved_rows": len(committed),
        "unchanged_store_files": len(earlier_files),
        "unsupported_sweep_tools": [name for name, _ in SWEEP_TOOLS],
        "earlier_graph_pin": "unsupported",
        "earlier_decompilation_pin": decompilation,
        "new_sweep_id": new_sweep_id,
        "new_sweep_rows": len(new_rows),
        "snapshot_count_removed": removed,
        "previous_graph_and_pseudocode_sha256": hashlib.sha256(prior_pages).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=archive_check.TARGETS)
    for label in ("old", "new"):
        parser.add_argument(f"--{label}-archive", type=Path)
        parser.add_argument(f"--{label}-sha256")
        parser.add_argument(f"--{label}-revision")
        parser.add_argument(
            f"--{label}-executables", type=Path,
            help="Local runs only: a directory holding zword and zword-mcp, used instead of an "
                 "archive; its digest and source revision are not checked",
        )
    args = parser.parse_args()
    for label in ("old", "new"):
        archived = [getattr(args, f"{label}_{field}") for field in ("archive", "sha256", "revision")]
        local = getattr(args, f"{label}_executables")
        archive_check.require(
            (local is None and all(value is not None for value in archived))
            or (local is not None and all(value is None for value in archived)),
            f"give the {label} package as --{label}-archive, --{label}-sha256 and "
            f"--{label}-revision, or as --{label}-executables",
        )
        if local is None:
            archive_check.require(re.fullmatch(r"[0-9a-f]{40}", getattr(args, f"{label}_revision")),
                                  "invalid source revision")
            archive_check.require(re.fullmatch(r"[0-9a-f]{64}", getattr(args, f"{label}_sha256")),
                                  "invalid archive digest")
    host = archive_check.ARCHITECTURES.get(platform.machine().lower())
    archive_check.require(
        (sys.platform, host) == archive_check.TARGETS[args.target],
        f"expected native {args.target} host, found {sys.platform}/{platform.machine()}",
    )
    if args.old_executables is None and args.new_executables is None:
        archive_check.require(
            args.old_revision != args.new_revision and args.old_sha256 != args.new_sha256,
            "old and new packages must be different",
        )
    with tempfile.TemporaryDirectory(prefix="zw-upgrade-", dir=archive_check.scratch_parent()) as folder:
        print(json.dumps(confirm_upgrade(args, Path(folder)), indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"release store upgrade failed: {error}")
