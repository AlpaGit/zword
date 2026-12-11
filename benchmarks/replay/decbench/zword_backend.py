"""DecBench backend for Zword (out-of-tree plugin).

Importing this module registers the decompiler id ``zword`` with DecBench's
registry, following the plugin contract in DecBench's ``docs/decompilers.md``
(Part I). The backend drives the Zword CLI: one ``zword decompile`` process per
target address against a per-binary store, so the index is built once and reused.

What the backend does and does not do:

* It is handed the stripped copy the run driver makes, plus the DWARF ``low_pc``
  target addresses (``function_names``), like every other backend. It never sees
  symbols or debug info; ``--no-debug-info`` is passed as a second guard.
* Each target is decompiled through Zword's own function index (the normal
  ``decompile <binary> <address>`` route). Zword resolves an address to the
  function that contains it, so the reply's ``function.address`` is checked
  against the target. When Zword's index puts the target inside a different
  function (or has no function there), the target is retried with
  ``--assume-entry``, which tells Zword the address is a function start; the
  eval kit gives external submitters the same information. The route taken is
  recorded per function in ``metadata["zword_route"]``.
* The pseudocode is stored exactly as Zword prints it (all pages joined). No
  rewriting, no per-function fixes. DecBench applies its own sanitizer and
  compilability fixup to every backend's text at evaluation time.
* No ``VariableInfo`` or line maps are reported, so type_match scores Zword
  through DecBench's documented code-only fallback (the same path used for
  external submissions and the LLM backends).

Environment:
    ZWORD_BIN             path to the zword executable (default: ``zword`` on PATH)
    ZWORD_WORK_DIR        parent directory for per-binary stores (default: tmp)
    ZWORD_FN_TIMEOUT      per-function wall-clock budget, seconds (default 600,
                          DecBench's shared per-function budget)
    ZWORD_BINARY_TIMEOUT  per-binary wall-clock budget, seconds (default 3600,
                          DecBench's shared per-binary budget)
    ZWORD_VERSION         version string to report (default: ``zword --version``)
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from decbench.decompilers.base import Decompiler
from decbench.decompilers.raw import common
from decbench.decompilers.registry import register_decompiler
from decbench.models.decompilation import (
    DecompilationResult,
    DecompilerMetadata,
    FunctionDecompilation,
)

_l = logging.getLogger(__name__)

_MAX_PAGE_BYTES = 1048576  # zword's largest accepted page
_MAX_PAGES = 256


def _zword_bin() -> str | None:
    configured = os.environ.get("ZWORD_BIN")
    if configured:
        return configured if os.access(configured, os.X_OK) else None
    return shutil.which("zword")


def _definition_name(code: str, addr: int) -> str:
    """The identifier of the top-level function definition Zword printed.

    Zword prints local struct definitions before the function, so the first
    ``{`` is not necessarily the function. DecBench's own splitter finds the
    definitions; prefer Zword's address-derived name when several appear.
    """
    from decbench.decompilers.dockerized import split_c_functions

    names = list(split_c_functions(code))
    if not names:
        m = re.search(r"\b(sub_[0-9a-fA-F]+)\s*\(", code)
        return m.group(1) if m else f"sub_{addr:x}"
    preferred = f"sub_{addr:x}"
    if preferred in names:
        return preferred
    for name in names:
        if name.startswith("sub_"):
            return name
    return names[-1]


@register_decompiler("zword")
class ZwordDecompiler(Decompiler):
    """Zword through its CLI, one decompile per target address."""

    name = "zword"
    display_name = "Zword"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._version: str | None = None

    def is_available(self) -> bool:
        return _zword_bin() is not None

    def get_version(self) -> str | None:
        if self._version is None:
            configured = os.environ.get("ZWORD_VERSION")
            if configured:
                self._version = configured
            else:
                exe = _zword_bin()
                out = ""
                if exe:
                    try:
                        out = subprocess.run(
                            [exe, "--version"], capture_output=True, text=True, timeout=30
                        ).stdout.strip()
                    except Exception:  # noqa: BLE001
                        out = ""
                m = re.search(r"(\d+\.\d+\.\d+\S*)", out)
                self._version = m.group(1) if m else (out or "unknown")
        return self._version

    # ------------------------------------------------------------------ CLI
    def _run(self, argv: list[str], timeout: float) -> dict[str, Any]:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = proc.stdout.strip()
        if not out:
            raise RuntimeError(f"zword exit {proc.returncode}: {proc.stderr.strip()[:300]}")
        try:
            return json.loads(out)
        except ValueError as e:
            raise RuntimeError(f"zword printed non-JSON (exit {proc.returncode}): {out[:300]}") from e

    def _decompile_pages(
        self, exe: str, target: str, addr: int, store: Path, deadline: float, assume_entry: bool
    ) -> tuple[str | None, dict[str, Any]]:
        """All pages of one decompile; returns (pseudocode, first reply)."""
        fn_timeout = float(os.environ.get("ZWORD_FN_TIMEOUT") or 600)
        parts: list[str] = []
        first: dict[str, Any] = {}
        offset = 0
        for _ in range(_MAX_PAGES):
            left = min(fn_timeout, deadline - time.time())
            if left <= 1:
                raise subprocess.TimeoutExpired("zword decompile", left)
            argv = [
                exe, "decompile", target, f"0x{addr:x}",
                "--store", str(store),
                "--budget-ms", str(int(fn_timeout * 1000)),
                "--no-debug-info",
                "--detail", "full",
                "--max-bytes", str(_MAX_PAGE_BYTES),
                "--offset", str(offset),
            ]  # fmt: skip
            if assume_entry:
                argv.append("--assume-entry")
            reply = self._run(argv, timeout=left)
            if not first:
                first = reply
            text = reply.get("pseudocode")
            if not isinstance(text, str):
                return None, first
            parts.append(text if text.endswith("\n") or not text else text + "\n")
            nxt = reply.get("next_offset")
            if reply.get("complete_text") or nxt is None:
                return "".join(parts), first
            offset = int(nxt)
        return None, first

    @staticmethod
    def _entry_of(reply: dict[str, Any]) -> int | None:
        fn = reply.get("function") or {}
        value = fn.get("address")
        try:
            return int(value, 16) if isinstance(value, str) else None
        except ValueError:
            return None

    @staticmethod
    def _same_entry(a: int | None, b: int) -> bool:
        return a is not None and (a == b or (a & ~1) == (b & ~1))

    def decompile_binary(
        self,
        binary_path: Path,
        functions: list[tuple[str, int]] | None = None,
        output_dir: Path | None = None,
        function_names: set[int] | None = None,
        progress_path: Path | None = None,
    ) -> DecompilationResult:
        exe = _zword_bin()
        if exe is None:
            raise RuntimeError("zword is not available (set ZWORD_BIN)")
        binary_path = Path(binary_path)
        start = time.time()
        deadline = start + float(os.environ.get("ZWORD_BINARY_TIMEOUT") or 3600)

        targets: list[int] = sorted(common.addr_targets_of(function_names) or set())
        if not targets and functions:
            targets = sorted({int(a) for _n, a in functions})

        work_root = os.environ.get("ZWORD_WORK_DIR")
        if work_root:
            Path(work_root).mkdir(parents=True, exist_ok=True)
        store_parent = Path(tempfile.mkdtemp(prefix=f"zword-{binary_path.name}-", dir=work_root))
        store = store_parent / "store"

        funcs: dict[str, FunctionDecompilation] = {}
        failed: list[str] = []
        failures: dict[str, str] = {}
        routes: dict[str, int] = {}
        timed_out = False
        target = str(binary_path)

        def result() -> DecompilationResult:
            return DecompilationResult(
                binary_path=binary_path,
                binary_name=binary_path.stem,
                decompiler=DecompilerMetadata(
                    decompiler_name=self.id,
                    decompiler_version=self.get_version(),
                    total_time_seconds=time.time() - start,
                    timeout_occurred=timed_out,
                    failed_functions=list(failed),
                    extra={"routes": dict(routes), "failures": dict(failures)},
                ),
                functions=dict(funcs),
                output_dir=output_dir,
            )

        try:
            for addr in targets:
                label = f"sub_{addr:x}"
                if time.time() >= deadline:
                    timed_out = True
                    failed.append(label)
                    failures[label] = "binary_timeout"
                    continue
                route = "index"
                try:
                    code, reply = self._decompile_pages(exe, target, addr, store, deadline, False)
                    if target == str(binary_path) and isinstance(reply.get("binary_id"), str):
                        target = reply["binary_id"]
                    entry = self._entry_of(reply)
                    if code is None or not self._same_entry(entry, addr):
                        route = "assume_entry"
                        code2, reply2 = self._decompile_pages(
                            exe, target, addr, store, deadline, True
                        )
                        if code2 is not None:
                            code, reply = code2, reply2
                        else:
                            code = None
                            reply = reply2 or reply
                except subprocess.TimeoutExpired:
                    failed.append(label)
                    failures[label] = "function_timeout"
                    continue
                except Exception as e:  # noqa: BLE001
                    failed.append(label)
                    failures[label] = f"error: {str(e)[:200]}"
                    continue
                if not code or not code.strip():
                    failed.append(label)
                    failures[label] = f"no_pseudocode: status={reply.get('status')}"
                    continue
                name = _definition_name(code, addr)
                dec = reply.get("decompilation") or {}
                routes[route] = routes.get(route, 0) + 1
                funcs[name] = FunctionDecompilation(
                    name=name,
                    address=addr,
                    decompiled_code=code,
                    line_count=code.count("\n") + 1,
                    variables=[],
                    metadata={
                        **common.extract_metrics(code),
                        "zword_route": route,
                        "zword_status": reply.get("status"),
                        "zword_decompilation_status": dec.get("status"),
                        "zword_entry": (reply.get("function") or {}).get("address"),
                        "zword_address_match": reply.get("address_match"),
                    },
                )
                if progress_path:
                    common.dump_progress(progress_path, result())
        finally:
            shutil.rmtree(store_parent, ignore_errors=True)

        res = result()
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            res.to_c_file(output_dir / f"{self.name}_{binary_path.stem}.c")
            res.to_toml(output_dir / f"{self.name}_{binary_path.stem}.toml")
        return res
