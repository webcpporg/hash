# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Run the native MS-SMT corpus on a checked local tree of reference checkouts."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess


FILES = {
    "taproot-assets/mssmt/testdata/mssmt_tree_deletion.json":
        "5d10a999be1b28fa93439578ac1d3a50143d7097ca0c9ca0e910634cf287731e",
    "taproot-assets/mssmt/testdata/mssmt_tree_error_cases.json":
        "ae1ec3bda2a570019d1eac90c7b05e03e4043a7987c80a62a2926d6140ccd0ca",
    "taproot-assets/mssmt/testdata/mssmt_tree_proofs.json":
        "2590e686e2035e1ef29961711422a1a87385cf22d98d3d6fd1ca8d6d3f0732fb",
    "taproot-assets/mssmt/testdata/mssmt_tree_replacement.json":
        "29431af34f2833a9d82e7a0ac3383a88e238907a60804c9b73d4873cf22591c1",
    "bips/bip-tap-ms-smt/mssmt_tree_deletion.json":
        "32d7c6d9fa14eeb7bf7f08d4803e5eecd640530975acb87a9a2fa9e176ac2bad",
    "bips/bip-tap-ms-smt/mssmt_tree_replacement.json":
        "6b0b6c5eadddc12c800e1b707a21264e9348ebb96ac04abcb6da4c202a8850f0",
    "mssmtrb/spec/fixtures/ac5d459d070650fa031b61c8d1fa785352575a4234537b63953a21c4aba56bac.csv":
        "a826b8d0385912211493ced6fbb03b7a9953fba8ee99b5a4dff57fd6e92db6a2",
    "mssmtrb/spec/fixtures/compressed.hex":
        "087806998c84aa50bdd5f24fc06b677bb189a8ebd2b5c9a93f22711833724286",
}


def quantity(text: str) -> int:
    value = int(text)
    if not 0 <= value < 1 << 64:
        raise ValueError(text)
    return value


def operation(entry: dict, verb: str) -> str:
    node = entry["node"]
    return f"{verb} {entry['key']} {node['value'] or '-'} {quantity(node['sum'])}"


def record(capacity: int, steps: list[str]) -> str:
    return f"{capacity} {len(steps)}\n" + "\n".join(steps)


def cases(data: dict) -> list[str]:
    result = []
    for case in (data["valid_test_cases"] or []) + (data["error_test_cases"] or []):
        keys = set(case["inserted_leaves"])
        leaves = [e for e in data["all_tree_leaves"] if e["key"] in keys]
        if len(leaves) != len(keys):
            raise ValueError("missing input")
        actions = [operation(e, "put") for e in leaves]
        if "error" in case:
            if case["error"] != "integer overflow":
                raise ValueError(case["error"])
            actions[-1] = operation(leaves[-1], "overflow")
        else:
            actions.extend(f"delete {key} - 0" for key in case["deleted_leaves"] or [])
            actions.extend(operation(e, "put") for e in case["replaced_leaves"] or [])
            actions.append(f"root {case['root_hash']} {quantity(case['root_sum'])}")
            for group, kind in (("inclusion_proofs", "member"), ("exclusion_proofs", "absent")):
                for proof in case[group] or []:
                    actions.append(f"{kind} {proof['proof_key']} {proof['compressed_proof']}")
        result.append(record(len(leaves), actions))
    return result


def run(executable: Path, root: Path) -> None:
    records = []
    data = {}
    for path, expected_hash in FILES.items():
        content = (root / path).read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_hash:
            raise ValueError("checksum mismatch for " + path)
        if path.endswith(".json"):
            records.extend(cases(json.loads(content)))
        else:
            data[path.split(".")[-1]] = (Path(path).stem, content.decode())
    root_hash, text = data["csv"]
    leaves = list(csv.DictReader(io.StringIO(text)))
    actions = [f"put {e['key']} {e['value'] or '-'} {quantity(e['sum'])}" for e in leaves]
    actions.append(f"root {root_hash} {sum(quantity(e['sum']) for e in leaves)}")
    actions.append(f"member {leaves[0]['key']} {data['hex'][1]}")
    records.append(record(len(leaves), actions))
    payload = f"{len(records)}\n" + "\n".join(records) + "\n"
    subprocess.run([str(executable.resolve())], input=payload, text=True, check=True)
    print(f"MS-SMT checked {len(records)} cases including "
          f"{payload.count('member ')} inclusion and {payload.count('absent ')} exclusion proofs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument(
        "root", type=Path, help="directory containing taproot-assets, bips, mssmtrb"
    )
    args = parser.parse_args()
    run(args.executable, args.root)
