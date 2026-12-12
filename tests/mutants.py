#!/usr/bin/env python3
"""Every mutant of src/token.cho must make tests/token_test.cho fail (docs/design.md, decision 4).

    CANCHO=path/to/cancho python3 tests/mutants.py

Each mutant is one exact text edit; an edit whose text is not in the file is stale and fails the run as a survivor does.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANCHO = os.environ.get("CANCHO", "cancho")

MUTANTS = [
    # the chain of signatures
    ("only the first block's signature", "while i < n && good {", "while i < 1 && good {"),
    ("a block's signature leaves out next_key", "m = put(msg, m, tk[at..pe + 32]);", "m = put(msg, m, tk[at..pe]);"),
    ("the block domain differs", 'var m = put(msg, 0, "cancho-db/token-block/v1");', 'var m = put(msg, 0, "cancho-db/token-block/v2");'),
    ("the chain never moves to next_key", "            put(key, 0, tk[pe..pe + 32]);\n", ""),
    ("no signature checked", "if ed25519.verify(key, msg, tk[pe + 32..pe + 96]) != 1 {", "if false {"),
    # the last key, which a holder proves it has
    ("the first block's next_key taken for the last", "    while i < n - 1 {\n        at = payload_end(tk, at) + tail();", "    while i < 0 {\n        at = payload_end(tk, at) + tail();"),
    # ids
    ("the id leaves out the block count", "head[4] = byte_of(k % 256);", "head[4] = byte_of(1);"),
    ("the id leaves out the domain", '        crypto.sha256_update(sha, "cancho-db/token/v1");\n', ""),
    ("the id leaves out the zero byte", "        crypto.sha256_update(sha, head[0..1]);\n", ""),
    ("the id covers every block", "    let end = block_at(tk, k);", "    let end = len(tk);"),
    # decoding
    ("bytes after the last block allowed", "return at == len(tk);", "return at <= len(tk);"),
    ("no blocks allowed", "if n == 0 || n > len(tk) {", "if n > len(tk) {"),
    ("two equal effects allowed", "            if c <= 0 {", "            if c < 0 {"),
    ("effects in any order", "            if c <= 0 {", "            if false {"),
    ("target order ignored", "                c = compare_at(tk, s, tl, last_at, last_len);", "                c = 1;"),
    ("a prefix after what it is a prefix of", "    return alen - blen;", "    return blen - alen;"),
    ("a scope past the bytes allowed", "    p = p + be(tk, at + 32, 2);\n    if p + 4 > len(tk) {", "    p = p + be(tk, at + 32, 2);\n    if false {"),
    # the reading program's kinds
    ("a kind below lo allowed", "if kind < lo || kind > hi {", "if kind < lo - 1 || kind > hi {"),
    ("a kind above hi allowed", "if kind < lo || kind > hi {", "if kind < lo || kind > hi + 1 {"),
    ("kind lo refused", "if kind < lo || kind > hi {", "if kind <= lo || kind > hi {"),
    ("kind hi refused", "if kind < lo || kind > hi {", "if kind < lo || kind >= hi {"),
    ("kinds unchecked", "if kind < lo || kind > hi {", "if false {"),
    # expiry and the u64 compare
    ("only the first block's expiry", "if !(eh == 4294967295 && el == 4294967295) &&", "if i == 0 && !(eh == 4294967295 && el == 4294967295) &&"),
    ("expiry inclusive", "cmp64(th, tl, eh, el) > 0 {", "cmp64(th, tl, eh, el) >= 0 {"),
    ("the compare looks at the low half only", "    if ah != bh {", "    if false {"),
    ("the compare looks at the high half only",
     "    if al < bl {\n        return 0 - 1;\n    }\n    if al > bl {\n        return 1;\n    }\n    return 0;", "    return 0;"),
    # principal
    ("a zero principal is not a wildcard", "if !zero && !bytes.equal(tk[at..at + 32], principal) {", "if !bytes.equal(tk[at..at + 32], principal) {"),
    ("only the first block's principal", "if !zero && !bytes.equal(tk[at..at + 32], principal) {", "if i == 0 && !zero && !bytes.equal(tk[at..at + 32], principal) {"),
    ("principal never denied", "if !zero && !bytes.equal(tk[at..at + 32], principal) {", "if false {"),
    ("two principals are not a conflict", "                conflict = true;\n", ""),
    # scope and patterns
    ("only the first block's scope", "if !matches(tk[at + 34..at + 34 + bl], scope) {", "if i == 0 && !matches(tk[at + 34..at + 34 + bl], scope) {"),
    ("scope never denied", "if !matches(tk[at + 34..at + 34 + bl], scope) {", "if false {"),
    ("the wildcard is not a prefix", "return bytes.starts_with(value, pattern[0..n - 1]);", "return bytes.starts_with(value, pattern);"),
    ("the wildcard needs a longer value", "return bytes.starts_with(value, pattern[0..n - 1]);", "return bytes.starts_with(value, pattern[0..n - 1]) && len(value) > n;"),
    ("no wildcard", "if n > 0 && int_of(pattern[n - 1]) == '*' {", "if false {"),
    ("the empty pattern matches all", "return bytes.equal(pattern, value);", "return bytes.equal(pattern, value) || n == 0;"),
    # effects
    ("only the first block's effects", "while i < n && !hit {", "while i < 1 && !hit {"),
    ("only the first effect", "while j < en && !hit {", "while j < 1 && !hit {"),
    ("an effect's kind ignored", "if k == kind && matches(", "if matches("),
    ("an effect never denied", "if !block_permits(tk, ecount_at + 4, ne, kind, enc[q + 3..q + 3 + tl]) {", "if false {"),
    ("only a block's first effect permits", "    while i < ne && !found {", "    while i < 1 && !found {"),
    # making a block (docs/design.md, decision 6)
    ("a big-endian integer written backwards", "out[at + n - 1 - i] = byte_of(v >> 8 * i & 255);", "out[at + i] = byte_of(v >> 8 * i & 255);"),
    ("a payload's scope length left out", "    at = put_be(out, at, len(scope), 2);\n", ""),
    ("a payload's effect count off by one", "at = put_be(out, at, ne, 4);", "at = put_be(out, at, ne + 1, 4);"),
    ("a payload's expiry halves swapped", "    at = put_be(out, at, eh, 4);\n    at = put_be(out, at, el, 4);", "    at = put_be(out, at, el, 4);\n    at = put_be(out, at, eh, 4);"),
    ("a payload too long for out written anyway", "|| size > len(out) {", "|| size > len(out) + 1 {"),
    ("a next key of any length", "if len(next_key) != 32 || len(seed) != 32 {", "if len(seed) != 32 {"),
    ("a prefix not decoded", "        if !decode(tk, 0, 255) {\n            return 0 - 1;\n        }\n        n = blocks(tk);", "        n = blocks(tk);"),
    ("the count not raised", "var at = put_be(out, 0, n + 1, 4);", "var at = put_be(out, 0, n, 4);"),
    ("the earlier blocks left out", "        at = put(out, at, tk[4..len(tk)]);\n", ""),
    ("room not checked", "    if size > len(out) {\n        return 0 - 4;", "    if false {\n        return 0 - 4;"),
    ("any seed may append", "            if !bytes.equal(pk, tk[last..last + 32]) {", "            if false {"),
    ("the signature leaves out next_key", "            put(msg, m, next_key);\n", ""),
    ("the signature's domain differs", 'var m = put(msg, 0, "cancho-db/token-block/v1");\n            m = m + 1;\n            m = put(msg, m, payload);', 'var m = put(msg, 0, "cancho-db/token-block/v2");\n            m = m + 1;\n            m = put(msg, m, payload);'),
    ("the new token not decoded", "    if !decode(out[0..size], 0, 255) {\n        return 0 - 1;\n    }\n    if n > 0 {", "    if n > 0 {"),
    ("a wider block let through", "        if effect_denied(tk, out[0..size], counted + 4, be(out, counted, 4)) {", "        if false {"),
    ("only the new block's first effect compared", "        if effect_denied(tk, out[0..size], counted + 4, be(out, counted, 4)) {", "        if effect_denied(tk, out[0..size], counted + 4, 1) {"),
]


def run_tests(src_dir):
    r = subprocess.run([CANCHO, "test", str(ROOT / "tests/token_test.cho"), str(ROOT / "tests/token_cases.cho"),
                        str(src_dir / "token.cho"), "--std"], capture_output=True, text=True, timeout=600)
    return r.returncode == 0


def main():
    if not run_tests(ROOT / "src"):
        print("the tests fail on the unmutated source")
        return 1
    source = (ROOT / "src/token.cho").read_text()
    bad = 0
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR_MUTANTS")) as d:
        d = Path(d)
        for name, find, replace in MUTANTS:
            if source.count(find) < 1:
                print("stale    %s" % name)
                bad += 1
                continue
            (d / "token.cho").write_text(source.replace(find, replace, 1))
            if run_tests(d):
                print("SURVIVED %s" % name)
                bad += 1
            else:
                print("killed   %s" % name)
    print("%d mutants, %d not killed" % (len(MUTANTS), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
