# cancho-token: the design

## What it is for

A capability token, written once and used by more than one program: cancho-db checks the commits an agent makes under one,
and cancho-os lends a board's files and devices to an agent with one (`docs/lending.md` there). Both need the same things:
a chain of signed blocks, each narrower than the one before, and the rule that something is allowed only if every block
allows it. Neither needs the other. So the format lives here, and each program depends on this package, not on the other.

## What is here and what is not

Here: the bytes of a token (`spec.md` §1), patterns (§2), what a block can deny (§3), why appending a block never widens
(§4), the ranges of effect kinds each program uses (§5), and the code that reads and checks a token (`src/token.cho`).

Not here: what a kind means. A kind is a byte to this package. cancho-db says what its kinds 0 to 4 are (its
`docs/spec/commit.md` §2); cancho-os says what its kinds are. Not here either: where tokens are kept, revocation, and how a
holder proves it holds the last key. Those are each program's, and they differ (a database keeps a signed revocation
list; a board keeps its own record).

## Decisions

1. **The bytes are cancho-db's version 1, unchanged.** Tokens already signed, and commits that already record a token's
   id, stay valid. The two domain strings keep the name they were born with, `cancho-db/token-block/v1` and
   `cancho-db/token/v1`: they are bytes in a signature, not a statement of who owns the format.
2. **A program says which kinds it reads.** `decode(tk, lo, hi)` refuses a token with any kind outside `lo..hi`. A
   database's token never reads as a board's, and the reverse, because their ranges do not meet (§5). A program that
   learns a new kind widens its own range; the format does not change.
3. **The block's second field is a scope**, a pattern each program matches against where the effect happens: cancho-db
   matches it against the commit's branch. The bytes are those of cancho-db's `branch`.
4. **Its own tests.** The cases are written by `tools/gen_cases.py`, which signs with code that shares nothing with
   `src/` (Python's `cryptography`); each expected answer is written by hand there. Every mutant of `src/token.cho`
   (`tests/mutants.py`) must make a case fail.
5. **A program names a revision.** cancho-db and cancho-os build with `src/token.cho` of a revision they name, as they name
   the compiler's; CI checks out that revision.

## How it is checked

`sh scripts/check.sh` builds the tests with the compiler named in `cancho.toml`, checks that the generated cases are the
ones the generator writes, runs the tests, and runs every mutant. CI runs the same.
