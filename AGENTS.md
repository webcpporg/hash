# Working on hash

webcpp's rules apply here: read the superproject's
[CODING-GUIDELINES.md](../../CODING-GUIDELINES.md)
(<https://github.com/webcpporg/webcpp/blob/main/CODING-GUIDELINES.md>) and its
[AGENTS.md](../../AGENTS.md)
(<https://github.com/webcpporg/webcpp/blob/main/AGENTS.md>) first. This file holds only what is
specific to hash.

## What hash is

- **webcpp's own library** (`"port-of": null`), a wrapper: Boost.Hash2's algorithms by alias, and
  C libraries (XKCP, BLAKE3, libsodium, BearSSL, OpenSSL) behind backends.
- **Two constructions of webcpp's own, and no primitive:** HKDF and PBKDF2 over Boost.Hash2's
  `hmac<H>` (`backends::hash2`), and Keccak-256's sponge over XKCP's permutation.
- **Oracles.** Boost.Hash2 and the other backends' agreement on random inputs, and the standards'
  own vectors, are the evidence.

## Cautions

- Every C library is upstream code (CODING-GUIDELINES.md chapter 5 rule 1): never modify
  third-party code; a defect found in a dependency is reported to the owner, who submits the fix
  upstream, and until upstream applies it the pin may point at our fork's branch carrying exactly
  that patch. BearSSL is f8a2f3d of webcpporg/bearssl's branch webcpp-pin: upstream 7bea48e
  and the two fixes submitted upstream, the ECDSA nonce's (ae63032) and P-256's scalar check's
  (ec57f88), which do not touch hashing; the pin returns to upstream once they are applied.
  A moved pin is a change of its own (rule 12).
- A test is declared through `hash-run` in `test/Jamfile`, which runs it with exceptions and
  without.
- Every function that computes on a key, a password or a key derivation's secret input holds
  `secure::timing_guard` (webcpp::secure's, `<webcpp/secure/timing_guard.hpp>`) as its first
  statement (`timing_scope{seed_value != 0}` where the arguments decide whether the call is keyed);
  unkeyed digests and Boost.Hash2's types by alias hold none. A new keyed function, or a keyed cell
  that `doc/capabilities.json` gains (a MAC, a key derivation, a password hash, on any backend),
  holds the guard and gets its call in that backend's `test/timing_coverage_<backend>_test.cpp`,
  which fails until it does. The seam support (`test/support/timing_seam.hpp`) counts hash's own
  guards by their file, under `include/webcpp/hash/`, in `timing_entries`, and every guard in
  `timing_all_entries`. `checksums::double_sha256` is the one unkeyed hash that holds the guard
  (codecs runs it on a WIF key's payload), and is checked in `test/checksums_test.cpp`.
- Every wipe of a secret or of a failed output is `secure::erase_secret` over a span
  (`<webcpp/secure/erase_secret.hpp>`); a test sees each one through secure's seam
  `WEBCPP_SECURE_TEST_WIPE_RECORD` (`test/support/wipe_record.hpp`). hash depends on config and
  secure, and, through its one target `/webcpp/hash//base58_with_checksum`, on codecs: only
  `include/webcpp/hash/base58_with_checksum.hpp` includes a codecs header (an include boundary),
  so that `checksums.hpp`, which `hash.hpp` includes, needs none.
- `include/webcpp/hash/detail/canary.h` is a C header: it is in neither the headers-alone list nor
  `meta/include-boundaries.json`.
- Every local and parameter of a C++ function in `include/` takes two words, the role then the kind
  (`timing_scope`, `salt_bytes`, `completion_token`): MSVC's C4459 at /W4 /WX stops a user's program
  that has a global of a one-word name a header's function declares (a template's only where it is
  instantiated). `test/user_globals_test.cpp` declares a global of each one-word name a header once
  had, then calls every cell. HKDF's public functions keep `salt`, the name the change hkdf-pieces
  gives them: a function template's parameter raises no C4459. The XKCP adapter's C declarations
  (`detail/xkcp.hpp`) keep `src/xkcp_adapter.c`'s names: a declaration without a body raises no
  C4459.
