#!/usr/bin/env python3
"""Writes tests/token_cases.cho: the cases src/token.cho is tested against (docs/design.md, decision 4).

The tokens are signed here with Python's `cryptography`, which shares nothing with src/. Every verdict below (decodes or
not, chain holds or not, what a block denies) is written by hand beside its case. The ids and the offset of the last key
are computed here, by a second reading of docs/spec.md §1.

    python3 tools/gen_cases.py > tests/token_cases.cho
"""
import hashlib
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def key(name):
    sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"cancho-token test key: " + name.encode()).digest())
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pk


def u16(n): return struct.pack(">H", n)
def u32(n): return struct.pack(">I", n)
def u64(n): return struct.pack(">Q", n)
def b16(b): return u16(len(b)) + b


ZERO = bytes(32)
NONE = 2 ** 64 - 1
ROOT = key("root")
A, B, C = key("a"), key("b"), key("c")
P, Q = key("p")[1], key("q")[1]


def payload(principal=ZERO, scope=b"*", effects=((0, b"*"),), expiry=NONE):
    return principal + b16(scope) + u32(len(effects)) + b"".join(bytes([k]) + b16(t) for k, t in effects) + u64(expiry)


def block(pl, next_pk, signer, sign_next=True):
    msg = b"cancho-db/token-block/v1\0" + pl + (next_pk if sign_next else b"")
    return pl + next_pk + signer.sign(msg)


def token(*payloads, keys=(A, B, C), root=ROOT, bad_signer=None, unsigned_next=None):
    """A token of these payloads: block i is signed by the root (i = 0) or keys[i-1], and names keys[i] as the next.
    `bad_signer` (i, key) signs block i with the wrong key; `unsigned_next` i signs block i over its payload alone."""
    out = []
    signer = root[0]
    for i, pl in enumerate(payloads):
        s = signer
        if bad_signer and bad_signer[0] == i:
            s = bad_signer[1][0]
        out.append(block(pl, keys[i][1], s, sign_next=(unsigned_next != i)))
        signer = keys[i][0]
    return out


def enc(blocks): return u32(len(blocks)) + b"".join(blocks)


def tid(blocks, k):
    return hashlib.sha256(b"cancho-db/token/v1\0" + u32(k) + b"".join(blocks[:k])).digest()


# ---- the tokens: (label, encoding, lo, hi, decodes, chain holds, blocks list or None)
TOKENS = []


def tok(label, blocks_or_bytes, decodes, chain, lo=0, hi=4):
    if isinstance(blocks_or_bytes, list):
        TOKENS.append((label, enc(blocks_or_bytes), lo, hi, decodes, chain, blocks_or_bytes))
    else:
        TOKENS.append((label, blocks_or_bytes, lo, hi, decodes, chain, None))
    return len(TOKENS) - 1


one = token(payload())
two = token(payload(), payload(scope=b"main", effects=((1, b"orders.*"),)))
tok("one block", one, True, True)
tok("two blocks", two, True, True)
tok("three blocks, the second signed by the wrong key",
    token(payload(), payload(), payload(), bad_signer=(1, C)), True, False)
tok("three blocks, the third signed by the wrong key",
    token(payload(), payload(), payload(), bad_signer=(2, A)), True, False)
tok("a block signed over its payload without next_key", token(payload(), unsigned_next=0), True, False)
tok("the first block signed by a key that is not the root", token(payload(), root=C), True, False)
tok("a byte after the last block", enc(one) + b"\0", False, False)
tok("no blocks", u32(0), False, False)
tok("a count of blocks larger than the bytes", u32(9) + one[0], False, False)
tok("cut inside the last signature", enc(one)[:-1], False, False)
tok("two equal effects", token(payload(effects=((0, b"a"), (0, b"a")))), False, False)
tok("effects out of kind order", token(payload(effects=((1, b"a"), (0, b"a")))), False, False)
tok("effects out of target order", token(payload(effects=((0, b"b"), (0, b"a")))), False, False)
tok("a prefix before what it is a prefix of", token(payload(effects=((0, b"a"), (0, b"ab")))), True, True)
tok("what a prefix is a prefix of before it", token(payload(effects=((0, b"ab"), (0, b"a")))), False, False)
tok("an effect count larger than the bytes",
    [ZERO + b16(b"*") + u32(1000) + bytes([0]) + b16(b"*") + u64(NONE) + bytes(96)], False, False)
tok("a scope longer than the bytes", u32(1) + ZERO + u16(5000) + b"*", False, False)
# the reading program's kinds (spec.md §5)
k5 = token(payload(effects=((5, b"*"),)))
tok("kind 5 read as 0 to 4", k5, False, False, 0, 4)
tok("kind 5 read as 0 to 5", k5, True, True, 0, 5)
tok("kind 0 read as 0 to 4", token(payload(effects=((0, b"*"),))), True, True, 0, 4)
tok("kind 4 read as 0 to 4", token(payload(effects=((4, b"*"),))), True, True, 0, 4)
tok("kind 15 read as 16 to 63", token(payload(effects=((15, b"*"),))), False, False, 16, 63)
tok("kind 16 read as 16 to 63", token(payload(effects=((16, b"*"),))), True, True, 16, 63)
tok("kind 63 read as 16 to 63", token(payload(effects=((63, b"*"),))), True, True, 16, 63)
tok("kind 64 read as 16 to 63", token(payload(effects=((64, b"*"),))), False, False, 16, 63)
tok("kind 0 beside 16 read as 16 to 63", token(payload(effects=((0, b"*"), (16, b"*")))), False, False, 16, 63)
tok("kind 255 read as 0 to 255", token(payload(effects=((255, b"*"),))), True, True, 0, 255)

# ---- the questions of spec.md §3, each against a token that decodes and whose chain holds.
E = 5 * 2 ** 32 + 10   # an expiry with both halves set
q_expiry = tok("the second block expires", token(payload(), payload(expiry=E)), True, True)
q_principal = tok("the second block names a principal", token(payload(), payload(principal=P)), True, True)
q_scope = tok("the second block's scope is main", token(payload(), payload(scope=b"main")), True, True)
q_wild = tok("a scope agent-7/*", token(payload(scope=b"agent-7/*")), True, True)
q_empty = tok("an empty scope", token(payload(scope=b"")), True, True)
q_effects = tok("effects narrowed to orders.*",
                token(payload(effects=((0, b"*"), (1, b"*"))), payload(effects=((1, b"orders.*"),))), True, True)
q_two_names = tok("two blocks name two principals", token(payload(principal=P), payload(principal=Q)), True, True)
q_same_name = tok("two blocks name one principal", token(payload(principal=P), payload(principal=P)), True, True)

# (token, time, principal, scope, effects, expired, principal denied, scope denied, effect denied)
QUERIES = []


def ask(t, time=0, principal=P, scope=b"main", effects=((0, b"x"),), verdict="0000"):
    QUERIES.append((t, time, principal, scope, effects, verdict))


ask(q_expiry, time=E, verdict="0000")                       # at the expiry: not yet
ask(q_expiry, time=E + 1, verdict="1000")                   # one ms after
ask(q_expiry, time=4 * 2 ** 32 + 20, verdict="0000")        # low half larger, high half smaller
ask(q_expiry, time=6 * 2 ** 32 + 1, verdict="1000")         # high half larger, low half smaller
ask(q_expiry, time=5 * 2 ** 32 + 11, verdict="1000")        # same high half, low half larger
ask(q_expiry, time=5 * 2 ** 32 + 9, verdict="0000")         # same high half, low half smaller
ask(0, time=NONE, verdict="0000")                           # no expiry: never
ask(q_principal, principal=P, verdict="0000")
ask(q_principal, principal=Q, verdict="0100")
ask(0, principal=Q, verdict="0000")                         # all zeros: any principal
ask(q_scope, scope=b"main", verdict="0000")
ask(q_scope, scope=b"dev", verdict="0010")
ask(q_scope, scope=b"mai", verdict="0010")
ask(q_wild, scope=b"agent-7/", verdict="0000")
ask(q_wild, scope=b"agent-7/x", verdict="0000")
ask(q_wild, scope=b"agent-70", verdict="0010")
ask(q_wild, scope=b"agent-7", verdict="0010")
ask(q_empty, scope=b"", verdict="0000")
ask(q_empty, scope=b"x", verdict="0010")
ask(q_effects, effects=((1, b"orders.total"),), verdict="0000")
ask(q_effects, effects=((1, b"orders."),), verdict="0000")
ask(q_effects, effects=((1, b"orders"),), verdict="0001")
ask(q_effects, effects=((0, b"orders.total"),), verdict="0001")   # kind 0 is not narrowed to orders.*: it is gone
ask(q_effects, effects=((1, b"users"),), verdict="0001")          # the first block allows it, the second does not
ask(q_effects, effects=((1, b"orders.a"), (1, b"users")), verdict="0001")
ask(q_effects, effects=(), verdict="0000")
ask(0, effects=((0, b"anything"), (0, b"else")), verdict="0000")

# principal_of: (token, answer, principal)
NAMES = [(0, 0, ZERO), (q_principal, 0, P), (q_two_names, 1, P), (q_same_name, 0, P)]


def effects_bytes(effects): return b"".join(bytes([k]) + b16(t) for k, t in effects)


# ---- making a block (docs/design.md, decision 6). The expected token is the one Python signs from the same inputs (Ed25519
# is deterministic); every refusal is written by hand: -1 not well formed, -2 not the last key's seed, -3 wider, -4 short.
SEEDS = {"root": ROOT, "a": A, "b": B, "c": C}


def seed(name): return hashlib.sha256(b"cancho-token test key: " + name.encode()).digest()


APPENDS = []  # (label, prefix bytes, payload, next key, signer, answer, expected token or b"")


def app(label, prefix, pl, nxt, signer, answer):
    want = b""
    if answer == 0:
        before = TOKENS[prefix][6] if prefix is not None else []
        want = enc(before + [block(pl, nxt, SEEDS[signer][0])])
    pre = TOKENS[prefix][1] if isinstance(prefix, int) else (prefix or b"")
    APPENDS.append((label, pre, pl, nxt, signer, answer, want))


LEND = ((16, b"WORK/*"), (17, b"WORK/OUT/*"))
app("a first block, by the root", None, payload(effects=LEND), A[1], "root", 0)
app("a block on one block, by its last key", 0, payload(effects=((0, b"orders.*"),)), B[1], "a", 0)
app("a block as wide as the one before", q_effects, payload(effects=((1, b"orders.*"),)), C[1], "b", 0)
app("a narrower target", q_effects, payload(effects=((1, b"orders.a"),)), C[1], "b", 0)
app("no effects at all", q_effects, payload(effects=()), C[1], "b", 0)
app("a principal, a scope and an expiry", 0, payload(principal=P, scope=b"main", expiry=5 * 2 ** 32 + 10), B[1], "a", 0)
app("a wider target", q_effects, payload(effects=((1, b"*"),)), C[1], "b", -3)
app("a kind the block before lacks", q_effects, payload(effects=((0, b"orders.a"),)), C[1], "b", -3)
app("one of two effects wider", q_effects, payload(effects=((1, b"orders.a"), (1, b"users"))), C[1], "b", -3)
app("orders is not under orders.*", q_effects, payload(effects=((1, b"orders"),)), C[1], "b", -3)
app("signed by a key of the chain that is not the last", q_effects, payload(effects=((1, b"orders.a"),)), C[1], "a", -2)
app("signed by the root on a token", 0, payload(), B[1], "root", -2)
app("effects out of order", None, payload(effects=((1, b"x"), (0, b"y"))), A[1], "root", -1)
app("the same effect twice", None, payload(effects=((0, b"x"), (0, b"x"))), A[1], "root", -1)
_pl = bytearray(payload())
_pl[32:34] = u16(200)
app("a scope longer than the payload", None, bytes(_pl), A[1], "root", -1)
app("a payload with a byte too many", None, payload() + b"\0", A[1], "root", -1)
app("a prefix that does not decode", TOKENS[0][1] + b"\0", payload(), B[1], "a", -1)
app("a prefix that counts more blocks than it has", u32(3) + TOKENS[0][1][4:], payload(), B[1], "a", -1)
app("a next key that is not 32 bytes", None, payload(), A[1][:31], "root", -1)

PAYLOADS = [  # (principal, scope, effects, expiry): the payload Python writes is the expected one
    (ZERO, b"*", ((0, b"*"),), NONE),
    (P, b"agent-7/*", LEND, 5 * 2 ** 32 + 10),
    (ZERO, b"", (), 0),
]


def cstr(b):
    return '"' + b.hex() + '"'


def emit():
    w = sys.stdout.write
    w("module token_cases;\n\n")
    w("// GENERATED by tools/gen_cases.py: do not edit. Each verdict was written by hand in the generator; the tokens carry\n")
    w("// real signatures made by code that shares nothing with src/.\n\n")

    def table(name, ty, rows):
        w("pub fn %s(i: int) -> [] %s {\n" % (name, ty))
        for i, v in enumerate(rows):
            w("    if i == %d {\n        return %s;\n    }\n" % (i, v))
        w("    return %s;\n}\n\n" % ('""' if "byte" in ty else "0"))

    def count(name, n):
        w("pub fn %s() -> [] int {\n    return %d;\n}\n\n" % (name, n))

    S = "&static [byte]"
    count("n_tokens", len(TOKENS))
    w("pub fn root_hex() -> [] %s {\n    return %s;\n}\n\n" % (S, cstr(ROOT[1])))
    table("token_label", S, ['"%s"' % t[0] for t in TOKENS])
    table("token_hex", S, [cstr(t[1]) for t in TOKENS])
    table("token_lo", "int", [str(t[2]) for t in TOKENS])
    table("token_hi", "int", [str(t[3]) for t in TOKENS])
    table("token_decodes", "int", ["1" if t[4] else "0" for t in TOKENS])
    table("token_chain", "int", ["1" if t[5] else "0" for t in TOKENS])
    table("token_blocks", "int", [str(len(t[6])) if t[6] and t[4] else "0" for t in TOKENS])
    table("token_id_hex", S, [cstr(tid(t[6], len(t[6]))) if t[6] and t[4] else '""' for t in TOKENS])
    table("token_id1_hex", S, [cstr(tid(t[6], 1)) if t[6] and t[4] else '""' for t in TOKENS])
    last = []
    for t in TOKENS:
        if t[6] and t[4]:
            off = len(t[1]) - 96
            last.append(cstr(t[1][off:off + 32]))
        else:
            last.append('""')
    table("token_last_key_hex", S, last)

    count("n_queries", len(QUERIES))
    table("query_token", "int", [str(q[0]) for q in QUERIES])
    table("query_time_hi", "int", [str(q[1] >> 32) for q in QUERIES])
    table("query_time_lo", "int", [str(q[1] & 0xFFFFFFFF) for q in QUERIES])
    table("query_principal_hex", S, [cstr(q[2]) for q in QUERIES])
    table("query_scope_hex", S, [cstr(q[3]) for q in QUERIES])
    table("query_effects_hex", S, [cstr(effects_bytes(q[4])) for q in QUERIES])
    table("query_effects_count", "int", [str(len(q[4])) for q in QUERIES])
    table("query_verdict", S, ['"%s"' % q[5] for q in QUERIES])

    count("n_names", len(NAMES))
    table("name_token", "int", [str(n[0]) for n in NAMES])
    table("name_answer", "int", [str(n[1]) for n in NAMES])
    table("name_hex", S, [cstr(n[2]) for n in NAMES])
    count("n_appends", len(APPENDS))
    table("append_label", S, ['"%s"' % a[0] for a in APPENDS])
    table("append_prefix_hex", S, [cstr(a[1]) for a in APPENDS])
    table("append_payload_hex", S, [cstr(a[2]) for a in APPENDS])
    table("append_next_hex", S, [cstr(a[3]) for a in APPENDS])
    table("append_seed_hex", S, [cstr(seed(a[4])) for a in APPENDS])
    table("append_answer", "int", [str(a[5]) for a in APPENDS])
    table("append_token_hex", S, [cstr(a[6]) for a in APPENDS])
    count("n_payloads", len(PAYLOADS))
    table("payload_principal_hex", S, [cstr(p[0]) for p in PAYLOADS])
    table("payload_scope_hex", S, [cstr(p[1]) for p in PAYLOADS])
    table("payload_effects_hex", S, [cstr(effects_bytes(p[2])) for p in PAYLOADS])
    table("payload_effects_count", "int", [str(len(p[2])) for p in PAYLOADS])
    table("payload_expiry_hi", "int", [str(p[3] >> 32) for p in PAYLOADS])
    table("payload_expiry_lo", "int", [str(p[3] & 0xFFFFFFFF) for p in PAYLOADS])
    table("payload_hex", S, [cstr(payload(*p)) for p in PAYLOADS])


emit()
