# cancho-token

Capability tokens for cancho programs: a chain of Ed25519-signed blocks, where whoever holds the last block's key can
append a narrower block, offline, and something is allowed only if every block allows it.

cancho-db checks each commit an agent makes against the token it presented. cancho-os lends a board's files and devices to
an agent with one. Both read the format from here, so neither depends on the other.

- **The format**: [`docs/spec.md`](docs/spec.md). Blocks, patterns (`agent-7/*`), ids of every prefix (so revoking a
  token revokes what was attenuated from it), what a block can deny, and which effect kinds belong to which program.
- **The code**: [`src/token.cho`](src/token.cho), module `token`, using only `std`. A program decodes a token with
  its own range of kinds, `token.decode(tk, lo, hi)`, then asks `chain_ok`, `expired`, `principal_denied`,
  `scope_denied` and `effect_denied`. A holder makes a block with `payload` and `append`: the token one block longer,
  signed with its seed, refused if the seed is not the last block's key or the block is wider than one before it.
- **The tests**: tokens signed by Python's `cryptography`, which shares nothing with the code, each verdict written by
  hand ([`tools/gen_cases.py`](tools/gen_cases.py)). Each of the 57 mutants of `src/token.cho` makes a test fail.
- **Why it is its own package**: [`docs/design.md`](docs/design.md).

## Using it

Name a revision of this repository, as you name the compiler's, and build with its file:

```sh
cancho build --std your/files.cho path/to/cancho-token/src/token.cho
```

```cho
import token;

if !token.decode(tk, 0, 4) || !token.chain_ok(tk, root) { ... }
```

## Checking it

```sh
CANCHO=path/to/cancho sh scripts/check.sh
```

Formatting, the cases are those the generator writes, the tests, and every mutant. CI runs the same against the compiler
`cancho.toml` names.

## Licence

EUPL-1.2. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
