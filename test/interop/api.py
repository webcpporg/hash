# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Compare public declarations in a Clang JSON dump with native gcov instantiations."""

from argparse import ArgumentParser
from collections import defaultdict
import csv
import gzip
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
INCLUDE = ROOT / "include/webcpp/hash"
CALLS = {"FunctionDecl", "CXXMethodDecl", "FunctionTemplateDecl", "CXXConstructorDecl"}
TYPES = {"TypeAliasDecl", "TypeAliasTemplateDecl", "CXXRecordDecl", "EnumDecl"}


def declarations(nodes, parent="", public=True):
    for item in nodes:
        kind = item["kind"]
        if kind == "AccessSpecDecl":
            public = item["access"] == "public"
            continue
        if not public or item.get("isImplicit"):
            continue
        if kind == "ClassTemplateDecl":
            item = next(child for child in item["inner"]
                        if child["kind"] == "CXXRecordDecl" and child.get("completeDefinition"))
            kind = item["kind"]
        name = parent + item.get("name", "")
        if kind in CALLS:
            if kind == "CXXConstructorDecl":
                name = name.split("<")[0]
            category = "deleted" if item.get("explicitlyDeleted") else "call"
        elif kind in TYPES:
            category = "alias" if kind.startswith("TypeAlias") else "type"
        elif kind in {"ConceptDecl", "FieldDecl", "EnumConstantDecl", "VarDecl"}:
            category = {"ConceptDecl": "concept", "FieldDecl": "field", "VarDecl": "constant",
                        "EnumConstantDecl": "enumerator"}[kind]
        else:
            continue
        yield category, name, item["loc"].get("line", 0)
        if kind in {"CXXRecordDecl", "EnumDecl"}:
            yield from declarations(item.get("inner", []), name + "::",
                                    item.get("tagUsed") != "class")


def inventory(source):
    decoder = json.JSONDecoder()
    raw = source.read_text()
    index = 0
    while index < len(raw):
        item, index = decoder.raw_decode(raw, index)
        while index < len(raw) and raw[index].isspace():
            index += 1
        if item["kind"] != "NamespaceDecl" or item["name"] != "trees":
            continue
        name = "trees/" + Path(item["loc"]["file"]).name
        for kind, symbol, line in declarations(item["inner"]):
            yield name, kind, symbol, line


def executed(directory):
    """Match functions by qualified name and group instantiations by definition line."""
    covered = defaultdict(lambda: defaultdict(set))
    for artifact in directory.glob("*.gcov.json.gz"):
        with gzip.open(artifact) as stream:
            files = json.load(stream)["files"]
        for file in files:
            if "/webcpp/hash/trees/" not in file["file"]:
                continue
            name = "trees/" + Path(file["file"]).name
            for fun in file["functions"]:
                if not fun["execution_count"]:
                    continue
                signature = fun["demangled_name"].replace("operator<=>", "spaceship")
                while re.search(r"<[^<>]*>", signature):
                    signature = re.sub(r"<[^<>]*>", "", signature)
                match = re.search(r"(?:^| )webcpp::hash::trees::([\w:=]+)\(", signature)
                if not match or "::operator()" in signature:
                    continue
                key = (name, match[1].replace("spaceship", "operator<=>"))
                covered[key][fun["start_line"]].add(artifact.name.split("-")[0])
    return covered


def verify_records(records, api):
    """Keep the hand-written header matrix aligned with the public interface."""
    with records.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    headers = {"trees.hpp"} | {item[0] for item in api}
    if len(rows) != len(headers) or {row["header"] for row in rows} != headers:
        raise SystemExit("duplicate or missing rows in the header matrix")
    fields = {"type": "public_types", "call": "public_functions", "concept": "concepts",
              "alias": "associated_types", "deleted": "deleted_overloads"}
    for row in rows:
        for category, column in fields.items():
            expected = {symbol for header, kind, symbol, _ in api
                        if kind == category and header == row["header"]}
            if expected != set(row[column].split()):
                raise SystemExit(f'{row["header"]}: stale {column}')
        members = {symbol for header, kind, symbol, _ in api if header == row["header"]
                   and kind in {"field", "enumerator", "constant"}}
        if members != set(row["data_members_and_enumerators"].split()):
            raise SystemExit(f'{row["header"]}: stale public data members')
        count = sum(1 for header, kind, _, _ in api if kind == "call" and header == row["header"])
        if count != int(row["callable_overloads"]):
            raise SystemExit(f'{row["header"]}: stale overload count')
        for column in ("positive_tests", "negative_tests", "boundary_tests", "error_tests",
                       "allocation_tests", "documentation_examples", "declared_targets"):
            if not row[column]:
                raise SystemExit(f'{row["header"]}: missing {column}')


def check_concepts(api):
    """Check source-level positive and negative assertions for every public concept."""
    tests = {}
    for path in (ROOT / "test").glob("trees*_test.cpp"):
        code = re.sub(r"//[^\n]*|/\*.*?\*/", "", path.read_text(), flags=re.S)
        tests[path.name] = " ".join(re.findall(r"static_assert\((.*?)\);", code, re.S))
    for header, kind, name, _ in api:
        if kind != "concept":
            continue
        pattern = rf"(!?)\b\w+::{name}\s*<"
        signs = {sign for source in tests.values() for sign in re.findall(pattern, source)}
        if signs != {"!", ""}:
            raise SystemExit(f"{header}: missing positive or negative assertion for {name}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("ast", type=Path)
    parser.add_argument("coverage", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--matrix", type=Path)
    args = parser.parse_args()
    api = list(inventory(args.ast))
    headers = {"trees/" + p.name for p in (INCLUDE / "trees").glob("*.hpp")}
    if not headers or headers != {row[0] for row in api}:
        raise SystemExit("dump and public headers disagree")
    check_concepts(api)
    if args.matrix:
        verify_records(args.matrix, api)
    observed = executed(args.coverage)
    if not observed:
        raise SystemExit("missing tree coverage")
    calls = defaultdict(list)
    for header, kind, symbol, line in api:
        if kind == "call":
            calls[header, symbol].append(line)
    missing = []
    with args.output.open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(("header", "kind", "qualified_name", "declaration_line",
                         "measured_test_targets"))
        for header, kind, symbol, line in api:
            sites = observed[header, symbol]
            evidence = ""
            if kind == "call":
                overloads = calls[header, symbol]
                if len(overloads) == len(sites):
                    found = sorted(sites)[overloads.index(line)]
                    evidence = " ".join(sorted(sites[found]))
                else:
                    missing.append((header, symbol, line, len(sites)))
            writer.writerow((header, kind, symbol, line, evidence))
    print(f"{len(api)} declarations, {sum(map(len, calls.values()))} callable overloads")
    for row in missing:
        print("Unconfirmed", *row)
    if missing and args.strict:
        raise SystemExit("unconfirmed public calls")


if __name__ == "__main__":
    main()
