# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Run native header, registration, ODR and mutation checks outside the source tree."""

import argparse
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


HASH = Path(__file__).resolve().parents[2]
ROOT = HASH.parents[1]
PUBLIC = HASH / "include/webcpp"
TREES = PUBLIC / "hash/trees"
GLOBALS = """namespace app { struct tree {}; }
int root, left, right, input, output, value, state, node, policy, data, proof, cache;
int leaf, length, count, position, height, offset, tree, size, slot, order, storage;
"""


def collect():
    """GEN-001. Derive the inventory from disk, never the Jamfile alone."""
    headers = sorted(p.relative_to(PUBLIC).as_posix() for p in TREES.rglob("*.hpp"))
    headers.append("hash/trees.hpp")
    if not TREES.is_dir() or len(headers) < 2:
        raise SystemExit("missing public tree headers")
    jam = re.sub(r"#.*", "", (HASH / "test/Jamfile").read_text())
    registrations = re.findall(r"webcpp\.headers-alone\s+hash\s*:[^;]*;", jam)
    registered = Counter(re.findall(r"hash/trees(?:/\w+)*\.hpp", "\n".join(registrations)))
    if Counter(headers) != registered:
        missing, extra = Counter(headers) - registered, registered - Counter(headers)
        raise SystemExit(f"missing registrations: {missing}, duplicate or obsolete: {extra}")
    for header in headers:
        source = (PUBLIC / header).read_text()
        includes = re.findall(r'^\s*#include\s*[<"]webcpp/([^>"]+)', source, re.M)
        if not includes or includes[0] != "hash/config.hpp":
            raise SystemExit(f"{header} does not include hash/config.hpp first")
        if any(not inc.startswith("hash/") for inc in includes):
            raise SystemExit(f"{header} imports another WebCPP library directly")
    print(f"{len(headers)} headers registered exactly once")
    return headers


def check_headers(headers, directory, compiler, no_exceptions):
    """GEN-001, GEN-002. Link all independent objects into a single consumer."""
    exceptions = "off" if no_exceptions else "on"
    compile_args = [*compiler]
    if no_exceptions:
        compile_args.append("-fno-exceptions")
    objects = []
    includes = [f"#include <webcpp/{header}>\n" for header in headers]
    umbrella = "#include <webcpp/hash.hpp>\n"

    def compile_unit(name, source):
        cpp, obj = directory / f"{name}.cpp", directory / f"{name}.o"
        cpp.write_text(source)
        subprocess.run([*compile_args, "-c", cpp, "-o", obj], check=True)
        objects.append(obj)

    for number, include in enumerate(includes):
        compile_unit(f"unit{number}", include * 2 + f"int unit{number}() {{ return 0; }}\n")
        print(f"exceptions {exceptions}, isolated {headers[number]}")

    compile_unit("all", GLOBALS + "".join(includes) + umbrella +
                 "int other() { return webcpp::hash::trees::position{}.height != 0; }\n")
    compile_unit("main", umbrella + "".join(reversed(includes)) + """
int other();
int main() {
    webcpp::hash::sha2_256 hasher;
    hasher.update("abc", 3);
    return other() || boost::hash2::to_string(hasher.result()) !=
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
}
""")
    if shutil.which("nm"):
        symbols = subprocess.check_output(["nm", "-C", "-g", "--defined-only", *objects],
                                          text=True)
        exported = re.findall(r"^[0-9a-f]+ [BRTD] .*webcpp::hash::trees::.*$", symbols, re.M)
        if exported:
            raise SystemExit(f"unexpected strong definitions: {exported}")
        print("nm found no strong public tree definitions")
    if no_exceptions:
        objects.append(ROOT / "tools/throw_exception.cpp")
    executable = directory / "check"
    subprocess.run([*compile_args, *objects, "-o", executable], check=True)
    subprocess.run([executable], check=True)
    print(f"exceptions {exceptions}, linked and ran {len(includes) + 2} translation units")


# Only our new compositions are changed. Each mutant must compile, run and
# produce an assertion failure where an unmodified binary previously passed.
MUTATIONS = (
    ("swapped carry operands", "trees_test", "frontier",
     "*current_peak, std::as_const(carry_value)", "std::as_const(carry_value), *current_peak"),
    ("stale cache hit", "trees_test", "cache",
     "->invalidated = true", "->invalidated = false"),
    ("extra forest sibling", "trees_forest_test", "forest",
     "if (!proof_nodes.empty())", "if (proof_nodes.size() > 1)"),
    ("misreported compressed size", "trees_sparse_test", "sparse",
     "return output_count;", "return output_count + 1;"),
)


def check_mutations(directory, compiler):
    baselines = set()
    for name, test, stem, old, new in MUTATIONS:
        source = HASH / "test" / f"{test}.cpp"
        program = directory / "test"
        if test not in baselines:
            subprocess.run([*compiler, source, "-o", program], check=True)
            subprocess.run([program], check=True)
            baselines.add(test)
        with TemporaryDirectory(dir=directory) as overlay:
            path = Path(overlay) / "webcpp/hash/trees" / f"{stem}.hpp"
            path.parent.mkdir(parents=True)
            original = (TREES / path.name).read_text()
            if original.count(old) != 1:
                raise SystemExit(f"{name} does not select exactly one site")
            path.write_text(original.replace(old, new))
            subprocess.run([compiler[0], "-I", overlay, *compiler[1:], source,
                            "-o", program], check=True)
            run = subprocess.run([program], cwd=directory, capture_output=True, text=True)
            if run.returncode <= 0 or not re.search(r"[1-9]\d* errors? detected", run.stderr):
                raise SystemExit(f"{test} failed to diagnose {name}: {run.stderr[:400]}")
            assertion = next(line for line in run.stderr.splitlines() if "failed" in line)
            print(f"{name} rejected, exit {run.returncode}, {assertion[:200]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boost", type=Path, help="directory containing boost/version.hpp")
    parser.add_argument("--cxx", default="g++")
    parser.add_argument("--only", choices=("headers", "mutations"))
    args = parser.parse_args()
    compiler = [args.cxx, "-std=c++23", "-Wall", "-Wextra", "-Werror",
                "-I", HASH / "include", "-I", HASH.parent / "config/include",
                "-I", HASH.parent / "secure/include", "-isystem", args.boost.resolve()]
    print(subprocess.check_output([args.cxx, "--version"], text=True).splitlines()[0])
    headers = collect()
    with TemporaryDirectory() as tmp:
        if args.only != "mutations":
            for no_exceptions in (False, True):
                check_headers(headers, Path(tmp), compiler, no_exceptions)
        if args.only != "headers":
            check_mutations(Path(tmp), compiler)


if __name__ == "__main__":
    main()
