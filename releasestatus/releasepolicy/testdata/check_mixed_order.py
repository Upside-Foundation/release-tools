"""Offline test-vector oracle, using Python integers only; never production crypto.

Run in the isolated VM. Prints the fixed mixed-order vectors for comparison with
weak-keys.json. Edwards25519 uses -x*x+y*y=1+d*x*x*y*y over p=2**255-19.
The basepoint and order-eight seed are fixed independently of curve25519-voi.
"""

import json
from pathlib import Path

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
IDENTITY = (0, 1)


def decode(encoded):
    value = int.from_bytes(bytes.fromhex(encoded), "little")
    sign, y = value >> 255, value & (2**255 - 1)
    assert y < P
    x2 = (y*y - 1) * pow(D*y*y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x*x % P != x2:
        x = x * pow(2, (P - 1) // 4, P) % P
    assert x*x % P == x2
    if x & 1 != sign:
        x = P - x
    assert x < P
    return x, y


def encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little").hex()


def add(a, b):
    x1, y1 = a
    x2, y2 = b
    product = D*x1*x2*y1*y2 % P
    return ((x1*y2 + y1*x2) * pow(1 + product, -1, P) % P,
            (y1*y2 + x1*x2) * pow(1 - product, -1, P) % P)


def multiply(n, point):
    result = IDENTITY
    while n:
        if n & 1:
            result = add(result, point)
        point = add(point, point)
        n >>= 1
    return result


base = decode("58" + "66" * 31)
torsion = decode("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
assert multiply(L, base) == IDENTITY
assert multiply(8, torsion) == IDENTITY
assert multiply(4, torsion) != IDENTITY
vectors = []
for name, point in (("base", base), ("negative-base", ((-base[0]) % P, base[1]))):
    assert multiply(L, point) == IDENTITY and multiply(8, point) != IDENTITY
    for i in range(1, 8):
        mixed = add(point, multiply(i, torsion))
        encoded = encode(mixed)
        assert decode(encoded) == mixed
        assert multiply(8, mixed) != IDENTITY  # Not a small-order rejection.
        assert multiply(L, mixed) != IDENTITY  # Not prime-order.
        assert multiply(8*L, mixed) == IDENTITY
        vectors.append({"name": f"mixed-{name}-torsion-{i}", "key": encoded, "canonical": True})
assert len({v["key"] for v in vectors}) == 14
corpus = json.loads(Path(__file__).with_name("weak-keys.json").read_text())
assert [v for v in corpus if v["name"].startswith("mixed-")] == vectors
print(json.dumps(vectors, indent=2))
