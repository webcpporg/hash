# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Feed pinned Utreexo JSON cases to the native C++ test on standard input."""

from functools import lru_cache
import hashlib
import json
from pathlib import Path
from random import Random
import subprocess
import sys


PINS = {
    "test_cases": "942d291ef49dc2de78fadd8e5e64c2a7a20a4bef4e735e92c600e1285d8f155c",
    "update_data_tests": "c8c8aeff8e3711a57010d91dcf37d13361a6b52048f45382aedda6bd4955460a",
    "cached_proof_tests": "bad4a879a9a8a23ec105bea0753969e2bf5e831883b98571af6dd59f607aead4",
    "python": "6a8b4fabba033c496741c3e23022f8750be6d350a4961a3c10f731e40a2c3799",
}


def load(path: Path, name: str):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PINS[name]:
        raise SystemExit(f"unexpected SHA-256 for {path}")
    return json.loads(raw)


def fields(*values) -> str:
    return " ".join(str(part) for v in values for part in (
        [len(v), *v] if isinstance(v, list) else [v]
    ))


def simple(cases):
    for c in cases["insertion_tests"]:
        yield fields("insert", c["leaf_preimages"], c["expected_roots"])
    for c in cases["proof_tests"]:
        yield fields("verify", c["numleaves"], c["roots"], c["targets"],
                     c["target_preimages"], c["proofhashes"], int(c["expected"]))
    for c in cases["deletion_tests"]:
        yield fields("delete", c["leaf_preimages"], c["target_values"],
                     c["proofhashes"], c["expected_roots"])


def lines(directory: Path):
    yield from simple(load(directory / "test_cases.json", "test_cases"))
    for c in load(directory / "update_data_tests.json", "update_data_tests"):
        yield fields("update", c["leaves"], c["roots"], c["proof_targets"], c["del_hashes"],
                     c["proof_hashes"], c["additional_preimages"], c["new_del_pos"],
                     c["new_del_hashes"], c["new_add_pos"], c["new_add_hash"], c["to_destroy"])
    for c in load(directory / "cached_proof_tests.json", "cached_proof_tests"):
        u = c["update"]
        yield fields("cache", c["initial_leaves"], c["initial_roots"], u["proof"]["targets"],
                     u["del_hashes"], u["proof"]["hashes"], u["adds"], c["remembers"],
                     c["cached_proof"]["targets"], c["cached_hashes"], c["cached_proof"]["hashes"],
                     c["expected_roots"], c["expected_targets"], c["expected_cached_hashes"])


@lru_cache(maxsize=256)
def leaf(index):
    return hashlib.sha256(bytes([index])).digest()


def label(size, height, offset):
    depth = (size - 1).bit_length()
    return sum(1 << (depth - i) for i in range(height)) + offset


def forest(size, erase):
    """Fully reconstruct each peak without using the C++ carry algorithm."""
    nodes, labels = {}, {}

    # Every erased leaf leaves a hole. Bypass all unary parents.
    def branch(start, height):
        if not height:
            return None if start in erase else start
        left = branch(start, height - 1)
        right = branch(start + (1 << (height - 1)), height - 1)
        if left is None or right is None:
            return right if left is None else left
        return left, right

    def digest(tree, height, offset):
        if tree is None:
            result = bytes(32)
        elif isinstance(tree, int):
            result = leaf(tree)
            labels[tree] = label(size, height, offset)
        else:
            a = digest(tree[0], height - 1, 2 * offset)
            b = digest(tree[1], height - 1, 2 * offset + 1)
            result = hashlib.new("sha512_256", a + b).digest()
        nodes[height, offset] = result.hex()
        return result

    peaks, start = [], 0
    for height in reversed(range(size.bit_length())):
        if size & (1 << height):
            digest(branch(start, height), height, start >> height)
            peaks.append(nodes[height, start >> height])
            start += 1 << height
    return peaks, nodes, labels


def case(rng):
    """Compare a proof refresh to survivor positions in the rebuilt forest."""
    size = rng.randrange(1, 32)
    erase = rng.sample(range(size), rng.randrange(size + 1))
    retain = rng.sample(range(size), rng.randrange(size + 1))
    additions = list(range(size, size + rng.randrange(17)))
    remember = rng.sample(range(len(additions)), rng.randrange(len(additions) + 1))
    before, nodes, _ = forest(size, set())
    after, _, mapping = forest(size + len(additions), set(erase))
    members = set(retain) - set(erase)
    members.update(size + i for i in remember)
    ordered = sorted(members, key=mapping.get)

    def witness(targets):
        proof, row = [], set(targets)
        for height in range(size.bit_length()):
            for column in sorted(row):
                sibling = column ^ 1
                if sibling not in row and (height, sibling) in nodes:
                    proof.append(nodes[height, sibling])
            row = {i // 2 for i in row if (height + 1, i // 2) in nodes}
        return targets, [leaf(i).hex() for i in targets], proof

    return fields("cache", size, before, *witness(erase), additions, remember,
                  *witness(retain), after, [mapping[i] for i in ordered],
                  [leaf(i).hex() for i in ordered])


def main() -> None:
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: utreexo.py EXECUTABLE RUSTREEXO/test_values [PYTREEXO/tests]")
    cases = list(lines(Path(sys.argv[2])))
    if len(cases) != 47:
        raise SystemExit("unexpected Rust case count")
    if len(sys.argv) == 4:
        extra = list(simple(load(Path(sys.argv[3]) / "test_cases.json", "python")))
        if len(extra) != 29:
            raise SystemExit("unexpected Python case count")
        cases.extend(extra)
    upstream = len(cases)
    rng = Random(0xC0FFEE)
    cases.extend(case(rng) for _ in range(512))
    data = f"{len(cases)}\n" + "\n".join(cases) + "\n"
    subprocess.run([sys.argv[1]], input=data, text=True, check=True)
    print(f"Checked 47 Rust and {upstream - 47} Python cases (28 overlap if included)"
          " and 512 independent rebuilds")


if __name__ == "__main__":
    main()
