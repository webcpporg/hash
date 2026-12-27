# Copyright (c) 2026 WebCpp.org
#
# Distributed under the Boost Software License, Version 1.0. (See
# accompanying file LICENSE_1_0.txt or copy at
# https://www.boost.org/LICENSE_1_0.txt)

"""Prepare public equations for profiles.cpp, given five checked-out projects."""
import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

bitcoin, bep, ct, libtorrent, anacrolix = map(Path, sys.argv[1:])


def checked(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(path)
    return data


def transaction():
    global cursor
    start = cursor
    take(4)
    has_witness = block[cursor] == 0
    if has_witness:
        assert take(2) == b'\0\1'
    vin = cursor
    inputs = compact()
    for _ in range(inputs):
        take(36)
        take(compact())
        take(4)
    scripts = []
    for _ in range(compact()):
        take(8)
        scripts.append(take(compact()))
    end = cursor
    witness = []
    if has_witness:
        for _ in range(inputs):
            witness.append([take(compact()) for _ in range(compact())])
    stripped = block[start:start+4] + block[vin:end] + take(4)
    return stripped, block[start:cursor], scripts, witness


def take(n):
    global cursor
    cursor += n
    if cursor > len(block):
        raise ValueError("short block")
    return block[cursor-n:cursor]


def compact():
    value = take(1)[0]
    return value if value < 253 else int.from_bytes(take(1 << (value-252)), 'little')


for row in json.loads(checked(bitcoin/'src/test/data/blockfilters.json',
        'd9049756f744e561b882a8eff507582fb7cd74ed9cf5542bdac58257449ee2a2'))[1:]:
    block = bytes.fromhex(row[2])
    cursor = 80
    transactions = [transaction() for _ in range(compact())]
    assert cursor == len(block)
    print("block", row[0], block[36:68].hex(), len(transactions))
    for stripped, full, _, _ in transactions:
        print(stripped.hex(), full.hex())
    if row[0] in (926485, 1263442):
        scripts, witness = transactions[0][2:]
        outputs = [s[6:38] for s in scripts if s.startswith(bytes.fromhex("6a24aa21a9ed"))]
        print(witness[0][0].hex(), outputs[-1].hex())

# The deterministic FastRandomContext takes successive 32-byte keystream slices.
stream = subprocess.check_output(['openssl','enc','-chacha20','-K','00'*32,'-iv','00'*16],
                                 input=bytes(9001*32))
print("bench", stream.hex())
source = bep/'beps/bep_0052_torrent_creator.py'
checked(source,'d28ede84d078ad214558f23d2381efbc1465bd3c9ad175b4839477910ba6546e')
oracle = runpy.run_path(str(source))['FileHasher']
with tempfile.TemporaryDirectory() as folder:
    file = Path(folder)/'input'
    for n in (0,1,16383,16384,16385,32768,32769,65537,131073):
        file.write_bytes(bytes(i%251 for i in range(n)))
        item = oracle(file,32768)
        print('file',n,item.root.hex() if n else '-',item.piecesv2.hex() if n>32768 else '-')

for mode in ('consistency','inclusion'):
    for path in sorted((ct/'testdata'/mode).rglob('*.json')):
        case = json.loads(path.read_bytes())
        keys = ('size1','size2','root1','root2') if mode == 'consistency' else (
            'leafIdx','treeSize','leafHash','root')
        fields = [case.get(k) for k in keys]
        digests = [base64.b64decode(v or '') for v in fields[2:] + (case.get('proof') or [])]
        print(mode, int(not case['wantErr']), *fields[:2], len(digests),
              *(v.hex() or '-' for v in digests))


def files(tree):
    for key, subtree in tree.items():
        if not key:
            yield subtree
        else:
            yield from files(subtree)


decode = runpy.run_path(str(source))["decode"]
for base, names in [
    (libtorrent / "test/test_torrents",
     ("v2_empty_file", "v2_multipiece_file", "v2_identical_files",
      "v2_invalid_piece_layer", "v2_invalid_piece_layer_root", "v2_invalid_piece_layer_size",
      "v2_no_piece_layers", "v2_incomplete_piece_layer")),
    (anacrolix / "testdata",
     ("bittorrent-v2-test", "bittorrent-v2-hybrid-test", "v2-multi-piece")),
]:
    for name in names:
        torrent = decode((base / (name + ".torrent")).read_bytes().strip())
        info = torrent[b"info"]
        length = info[b"piece length"]
        layers = torrent.get(b"piece layers", {})
        entries = list(files(info[b"file tree"]))
        outcome = "invalid" if name.startswith("v2_invalid") else (
            "incomplete" if name in ("v2_no_piece_layers", "v2_incomplete_piece_layer")
            else "valid")
        print("metadata", outcome, length, len(entries))
        for item in entries:
            root = item.get(b"pieces root", b"")
            layer = layers.get(root, b"")
            print(item[b"length"], root.hex() or "-",
                  (layer.hex() or "-") if isinstance(layer, bytes) else "invalid")
