# External tree checks

The B2 suite and every example work offline. These optional, larger native
runs use independent local source trees. Use the revision and license fields
in the draft hash-trees change under reference/*-sources.csv. A source row
can describe an implementation studied for behavior without importing any
of its tests. Such rows are excluded from executed vector counts.

Build from libs/hash with BOOST pointing to the directory containing
boost/version.hpp. Set WORK to a writable directory and DATA to the parent
directory of the checkouts. Use Python 3, OpenSSL with ChaCha20 for the
deterministic Bitcoin Core input stream, and a Python hashlib build with
SHA-512/256 for the independent forest oracle. Use only trusted checkouts.
The profiles driver executes the checksum-checked Python FileHasher script.

```bash
set -eu
flags="-std=c++23 -O2 -Wall -Wextra -Werror -Iinclude -I../config/include -I../secure/include"
for profile in profiles mssmt utreexo
do
    g++ $flags -isystem "$BOOST" "test/interop/$profile.cpp" -o "$WORK/$profile"
done
g++ $flags -isystem "$BOOST" test/trees_mls_test.cpp -o "$WORK/mls"
python3 test/interop/profiles.py "$DATA/bitcoin" "$DATA/bep" "$DATA/ct" \
    "$DATA/lt" "$DATA/ana" > "$WORK/trees.in"
"$WORK/profiles" < "$WORK/trees.in"
python3 test/trees_mls_vectors.py "$WORK/mls" "$DATA/mls"
python3 test/interop/utreexo.py "$WORK/utreexo" "$DATA/rustreexo/test_values" \
    "$DATA/pytreexo/tests"
python3 test/interop/mssmt.py "$WORK/mssmt" "$DATA"
python3 test/interop/headers.py "$BOOST"
```

To repeat a C++ build without exceptions add -fno-exceptions and link
../../tools/throw_exception.cpp. The MLS driver has an explicit --fetch
switch to populate an empty vector directory. For the other corpora use
git clone followed by git checkout --detach at the recorded commit in a
new directory. The short profile directory names mean Bitcoin Core,
bittorrent.org, transparency-dev/merkle, libtorrent and anacrolix/torrent,
respectively. The sparse driver expects taproot-assets, bips and mssmtrb
alongside the other projects. The pytreexo directory is optional.

The Python readers supply fields and known answers. They never supply an
expected post-state as the initial snapshot for the C++ transition. The
first driver checks the raw block-header bytes, the last matching SegWit
coinbase output, the benchmark digest, file roots and piece layers, validity
of torrent metadata, and point and consistency witnesses. CT's compact
subtree API needs a different encoding and is outside these two checks.
Keep large third-party data, generated input and binaries out of the checkout.
