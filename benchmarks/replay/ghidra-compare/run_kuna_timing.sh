#!/usr/bin/env bash
# The timed four-tool comparison: zword, Borer v0.3.0, Ghidra 12.2 and Kuna 1.1017, every
# measured process through the same sandbox and wrapper, pinned to the same CPU, one step
# after another. See README.md, "Kuna". Run it in a quiet window, inside WSL as root:
#
#   ZWORD_BIN=<dist>/zword ZWORD_MCP_BIN=<dist>/zword-mcp bash run_kuna_timing.sh
#
# Steps (GC_STEPS overrides the list): setup and kuna_setup (pinned hashes checked), then the
# first answer of each tool (peers_first, ghidra_first, kuna_first), then the whole-binary
# runs (peers_m1, kuna_m1, kuna_fast, ghidra_fast, ghidra_tuned), then summarize_kuna.py.
# Environment (defaults below): GC_OUT, GC_WORK, GC_CPU (measured processes), GC_DRIVER_CPU
# (the Python driver), GC_ROUNDS, GC_GATE (targets), BORER_BIN, GHIDRA_ROOT, KUNA_ROOT,
# GC_ONLY (binaries), GC_GHIDRA_TUNED_ONLY (binaries the tuned Ghidra configuration runs on),
# GC_RUN_ROOT (the ext4 copy of the harness the run uses).
set -u
src="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # benchmarks/replay
: "${ZWORD_BIN:?set ZWORD_BIN to the zword build under test (and ZWORD_MCP_BIN)}"
: "${ZWORD_MCP_BIN:?set ZWORD_MCP_BIN to the zword-mcp of the same build}"
export ZWORD_BIN ZWORD_MCP_BIN
export GC_OUT="${GC_OUT:-/root/zword-bench/results/kuna-compare-1}"
export GC_WORK="${GC_WORK:-/root/zword-bench/work/kuna-compare-1}"
export GC_CPU="${GC_CPU:-16}"
export GC_DRIVER_CPU="${GC_DRIVER_CPU:-18}"
export GC_ROUNDS="${GC_ROUNDS:-3}"
export GC_GATE="${GC_GATE:-$src/../results/borer-compare-batch11}"   # targets.json in this repository
export GC_GATE_LABEL="${GC_GATE_LABEL:-$(basename "$GC_GATE")}"
export GC_ZWORD_COMMIT="${GC_ZWORD_COMMIT:-$("$ZWORD_BIN" --version 2>/dev/null | head -1)}"
export BORER_BIN="${BORER_BIN:-/root/zword-bench/peers/borer-v0.3.0/borer}"
export GHIDRA_ROOT="${GHIDRA_ROOT:-/root/zword-bench/peers/ghidra-official}"
export KUNA_ROOT="${KUNA_ROOT:-/root/zword-bench/peers/kuna-v1.1017}"
export PYTHONDONTWRITEBYTECODE=1
tuned_only="${GC_GHIDRA_TUNED_ONLY:-pe-x64-notepad.exe,elf-x64-tar,macho-arm64-gofmt,elf-a64-gofmt,pe-x64-ntdll.dll,macho-arm64-BootabilityBrain}"
run_root="${GC_RUN_ROOT:-/root/zword-bench/kuna-compare-run}"

for f in "$ZWORD_BIN" "$ZWORD_MCP_BIN" "$BORER_BIN" "$GC_GATE/targets.json" "$KUNA_ROOT/tree/kuna-v1.1017-linux-x86_64/kuna" \
         "$GHIDRA_ROOT/ghidra_12.2_PUBLIC_20261016.zip"; do
  [ -e "$f" ] || { echo "missing: $f" >&2; exit 2; }
done

# The harness runs from an ext4 copy (timer.py, the Ghidra scripts and the replay code are
# read by every measured process; a 9p mount under /mnt would add to every one of them).
mkdir -p "$run_root" "$GC_OUT/logs" "$GC_WORK"
for d in ghidra-compare borer-compare native-replay competitor-cache; do
  rsync -a --delete --exclude __pycache__ "$src/$d/" "$run_root/$d/"
done
here="$run_root/ghidra-compare"
git -C "$src" rev-parse HEAD > "$GC_OUT/logs/harness-commit.txt" 2>/dev/null || true

steps=(${GC_STEPS:-setup kuna_setup peers_first ghidra_first kuna_first peers_m1 kuna_m1 kuna_fast ghidra_fast ghidra_tuned summarize})
log="$GC_OUT/logs/run.log"
status=0
for step in "${steps[@]}"; do
  head_line="=== $step $(date -u +%FT%TZ) load=$(cut -d' ' -f1-3 /proc/loadavg)"
  echo "$head_line" | tee -a "$log"
  { echo "$head_line"; top -bn1 -o %CPU | sed -n '8,15p'; } >> "$GC_OUT/logs/timed-load.log"
  case "$step" in
    summarize) taskset -c "$GC_DRIVER_CPU" python3 "$here/summarize_kuna.py" 2>&1 | tee -a "$log" ;;
    ghidra_tuned) GC_ONLY="${GC_ONLY:-$tuned_only}" taskset -c "$GC_DRIVER_CPU" python3 "$here/compare.py" ghidra_tuned 2>&1 | tee -a "$log" ;;
    *) taskset -c "$GC_DRIVER_CPU" python3 "$here/compare.py" "$step" 2>&1 | tee -a "$log" ;;
  esac
  rc=${PIPESTATUS[0]}
  if [ "$rc" -ne 0 ]; then
    echo "!!! $step exited with $rc" | tee -a "$log"; status=1
    case "$step" in setup|kuna_setup) exit 1 ;; esac
  fi
done
echo "=== done $(date -u +%FT%TZ) status=$status" | tee -a "$log"
exit $status
