#!/bin/sh
# Everything CI runs, locally. CANCHO is the compiler (default: `cancho` on PATH), the revision `cancho.toml` names; needs python3 with
# `cryptography`.
set -eu
cd "$(dirname "$0")/.."
CANCHO=${CANCHO:-cancho}
export CANCHO

echo "== formatting";   "$CANCHO" fmt --check src tests/token_test.cho
echo "== cases";        python3 tools/gen_cases.py | cmp -s - tests/token_cases.cho || { echo "tests/token_cases.cho is not what tools/gen_cases.py writes"; exit 1; }
echo "== tests";        "$CANCHO" test tests/token_test.cho tests/token_cases.cho src/token.cho --std
echo "== mutants";      python3 tests/mutants.py
echo "all green"
