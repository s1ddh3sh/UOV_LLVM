#!/usr/bin/env bash

set -euo pipefail

# Work from this script's directory so it can be invoked from anywhere
# (e.g. ./llvm/fault_types/fuseback_gen.sh from the repo root).
cd "$(dirname "$0")"

BASE_LL="../../llvmgen_and_taintProp/IR/ov_Ip.ll"
RESULTS_DIR="../../test_uov"
FUSEBACK="./fuse_back"

mkdir -p build && cd build

# Build fuse_back (and the other fault tools) if needed, so this script is
# self-contained like run_faults.sh.
if [ ! -f Makefile ]; then
    cmake .. -DCMAKE_BUILD_TYPE=Release
fi
make -j"$(nproc)" fuse_back

if [ ! -x "$FUSEBACK" ]; then
    echo "Error: $FUSEBACK not found or not executable."
    exit 1
fi

for func_dir in "$RESULTS_DIR"/*; do
    [ -d "$func_dir" ] || continue

    func_name=$(basename "$func_dir")
    echo "==============================="
    echo "Function: $func_name"
    echo "==============================="

    # Skip full_uov_gated/ (fuse_back's own output): re-running this script
    # would otherwise fuse those again into full_uov_gated/full_uov_gated/gated_gated_*.
    find "$func_dir" -type f -name "*.ll" -not -path "*/full_uov_gated/*" | while read -r llfile; do
        echo "Processing: $llfile"
        "$FUSEBACK" "$BASE_LL" "$llfile" "$func_name"
    done
done

echo "Done."