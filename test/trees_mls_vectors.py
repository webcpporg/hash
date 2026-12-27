# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Drive the compiled trees_mls test with public, checksum-pinned ratchet trees.

Run `python3 trees_mls_vectors.py executable data-directory [--fetch]`.
Only --fetch accesses the network. No vectors are installed in the source tree.
"""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

WG = ("mlswg/mls-implementations", "66e31c515528f7e69c4ad440fcedb733f4b0bf33", "test-vectors")
RS = ("awslabs/mls-rs", "20c529bfedb75f8b7b46313a1cd4ab2ad46cd438", "mls-rs/test_data")
PY = ("Aurvandill/mls_stuff", "cf57b37ca13fc71affb372fba3dd52d8010a3070", "test-vectors")

SOURCES = [
    (WG, "tree-math.json", "27f04891f56106593b74b674445f01b845e173953770c084deb2f8cf5592e2fc"),
    (WG, "tree-validation.json",
     "b66a432d93b520623f0640835ed43b9dfc95e116b8be081d81581d7c11e67a37"),
    (WG, "tree-operations.json",
     "9a25f8720714d1256ba2dad8d83a660ba0bae0d33ed15c682b9d74a5d67aad0a"),
    (RS, "tree_hash.json", "b762df54ef8a56f1ecd9f16a46de0face59048c5cecbf01cea73d2c540f554b5"),
    (RS, "tree_modifications_interop.json",
     "ccf006c3f7bd92ea8c062f6c71029411bdd486b0bea771706c7dd4a94c663478"),
    (PY, "tree-operations.json",
     "e35ad205d217dde8fef84e2ee9ff80bb84ce3212f75507eaf6bc806bd3b25164"),
]


def fixtures(root: Path, fetch: bool):
    for (repo, commit, directory), name, expected in SOURCES:
        path = root / repo.split("/")[-1] / directory / name
        if fetch and not path.exists():
            url = f"https://raw.githubusercontent.com/{repo}/{commit}/{directory}/{name}"
            data = subprocess.check_output(["curl", "-fsSL", "--max-time", "60", url])
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"Unexpected download for {url}")
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open("xb") as output:
                output.write(data)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Unexpected fixture content in {path}")
        cases = json.loads(data)
        # Only the third operation differs from the WG corpus.
        for case in (cases[2:3] if repo == PY[0] else cases):
            yield encode(case)


def encode(case: dict) -> str:
    if "n_leaves" in case:
        n, total, root = (case[k] for k in ("n_leaves", "n_nodes", "root"))
        fields = (case[k] for k in ("left", "right", "parent", "sibling"))
        links = [str(idx if idx is not None else -1) for row in zip(*fields) for idx in row]
        return f"math 0 {n} {total} {root} " + " ".join(links)

    suite = case.get("cipher_suite", 1)
    if "tree_hashes" in case:
        hashes, resolutions = case["tree_hashes"], case["resolutions"]
        fields = [f"validate {suite}", case["tree"], str(len(hashes))]
        for digest, resolution in zip(hashes, resolutions):
            fields.extend([digest, str(len(resolution)), *map(str, resolution)])
        return " ".join(fields)

    if "tree_data" in case:
        return f"validate {suite} {case['tree_data']} 0 {case['tree_hash']}"

    return " ".join([
        f"proposal {suite}", str(case["proposal_sender"]), case["tree_before"], case["proposal"],
        case.get("tree_hash_before", "-"), case["tree_after"], case.get("tree_hash_after", "-")
    ])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    cases = list(fixtures(args.directory, args.fetch))
    payload = "\n".join([str(len(cases)), *cases, "done", ""])
    output = subprocess.check_output(
        [str(args.executable.resolve()), "--vectors"], input=payload, text=True, timeout=120
    )
    lines = output.splitlines()
    counts = [line.split() for line in lines if line.startswith("validation ")]
    if len(cases) != 128 or lines[-1:] != ["processed 128"]:
        raise ValueError("Expected 113 WG, 14 mls-rs, and 1 Python case")
    nodes = sum(int(row[1]) for row in counts)
    blanks = sum(int(row[2]) for row in counts)
    if (len(counts), nodes, blanks) != (98, 3178, 219):
        raise ValueError(f"Incomplete MLS node coverage: {len(counts)}, {nodes}, {blanks}")
    print("WG: 10 trees (2036 positions), 98 trees (3178 hashes and resolutions,"
          " 219 blank SHA-256 leaves), 5 updates")
    print("mls-rs: 7 root hashes and 7 modifications. mls_stuff: 1 additional update.")


if __name__ == "__main__":
    main()
