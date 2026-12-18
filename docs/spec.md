# Capability tokens, version 1

A reader needs this page, SHA-256 and Ed25519. Integers are big-endian and unsigned: `u16`, `u32`, `u64`. `bytes16` is a
`u16` length and that many bytes. `PublicKey` is 32 bytes, `Signature` 64.

## 1. What a token is

A token is a chain of **blocks**. The first is signed by the **root key**, the authority that issues tokens. Each block
names the key that must sign the next one, so whoever holds the private key of the last block can append a block,
offline, and nobody else can. A block can only **narrow**: something is allowed by a token only if it is allowed by
**every** block (§4).

```
Token = u32 count (at least 1), then that many Blocks
Block = payload next_key signature
payload   = principal scope effects expiry
principal = PublicKey                // 32 zero bytes: any principal
scope     = bytes16                  // a pattern (§2)
effects   = u32 count, then that many Effects, strictly ascending
Effect    = kind:u8 target:bytes16   // target is a pattern (§2)
expiry    = u64                      // ms since the Unix epoch; 2^64-1 means none
next_key  = PublicKey                // the key that signs the next block (unused after the last)
signature = Signature
```

Effects are ordered by `kind`, then by `target` as bytes (a prefix before what it is a prefix of); two equal effects, or
two out of order, are malformed.

`signature` of block *i* is Ed25519 by key *i* over

```
"cancho-db/token-block/v1" || 0x00 || payload || next_key
```

where key 0 is the root key and key *i* (*i* > 0) is `next_key` of block *i*-1. A block moved, dropped or inserted breaks
the chain: its signature no longer verifies under the key the chain expects there. (The domain strings carry the name of
the program the format was first written for. They are bytes under a signature and stay as they are.)

**Ids.** For a token of blocks *b0..bn-1*, the id of its **prefix of k blocks** is

```
SHA-256( "cancho-db/token/v1" || 0x00 || u32(k) || b0 || ... || bk-1 )
```

The id of the whole token is *k* = *n*. The ids of the shorter prefixes let a program revoke a token and every token
attenuated from it at once.

**Decoding** has one byte representation per value. Malformed: a count larger than the bytes left, a token with no blocks,
bytes left after the last block, effects not strictly ascending, and an effect whose kind is outside the range the reading
program gives (§5).

## 2. Patterns

A pattern is bytes. If its last byte is `*` (0x2A), it matches every value that starts with the pattern **without** that
last byte; so `*` alone matches everything, and `agent-7/*` matches `agent-7/` and `agent-7/x` but not `agent-70`. Any other
pattern matches only an equal value, and the empty pattern only the empty value. There is no other wildcard and no escape.

An effect in a block **permits** an effect (kind, value) when the kinds are equal and the block's target pattern matches the
value.

## 3. What a block can deny

A program asks of a token, for one action at one time:

1. **expired**: some block has an `expiry` that is not 2^64-1 and the time is later than it.
2. **principal denied**: some block's `principal` is not all zeros and differs from the one acting.
3. **scope denied**: some block's `scope` does not match where the action happens.
4. **effect denied**: for some block, some effect of the action is permitted by no effect of that block.

and whether the chain of signatures holds under the root key it trusts. Which of these it asks, in what order, and what it
calls a refusal, is the program's. Times are `u64` and compared as such.

## 4. Why appending a block never widens

Each check in §3 asks whether *some* block denies, and each block's answer depends on that block alone. So what a token
allows is the intersection of what its blocks allow, and appending a block can only shrink an intersection. The signatures
make sure the blocks are the ones the root's chain produced, in order.

## 5. Kinds

A kind is a byte; what it means is the reading program's. The ranges are shared out so that no token is read by one program
as authority meant for another:

| kinds | program | what it says the kinds mean |
|---|---|---|
| 0 to 15 | cancho-db | `docs/spec/commit.md` §2 there (it reads 0 to 4) |
| 16 to 63 | cancho-os | `docs/lending.md` there |
| 64 to 79 | cancho `vcs` | `docs/vcs-http.md` §7.5 there: 64 `read`, 65 `write`, 66 `delete`, 67 `move-branch`; the target is a pattern (a path, or a branch) |
| 80 to 255 | not given out | |

A program reads only its own range, `decode(tk, lo, hi)`, so a token holding another program's kind is malformed to it.
