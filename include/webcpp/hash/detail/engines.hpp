// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_HASH_DETAIL_ENGINES_HPP
#define WEBCPP_HASH_DETAIL_ENGINES_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/byte_pieces.hpp>
#include <webcpp/hash/error.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/hash2/has_constant_size.hpp>
#include <boost/hash2/hmac.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

namespace webcpp::hash {

/**
 The parameters of a digest (spec 2.15), defined in `digest.hpp`; declared here for the engines,
 which take them.

 @tparam Digest A tag of `digests`.
*/
template <class Digest>
struct digest_options;

/**
 The parameters of a MAC (spec 2.15), defined in `mac.hpp`; declared here for the engines.

 @tparam Mac A tag of `macs`.
*/
template <class Mac>
struct mac_options;

/** Argon2's parameters (spec 2.15), defined in `argon2.hpp`; declared here for the engines. */
struct argon2_parameters;

/**
 The fixed input of SP 800-108's KBKDF in counter mode, defined in `kdf_standards.hpp`; declared
 here for the engines.
*/
struct kbkdf_options;

}  // namespace webcpp::hash

namespace webcpp::hash::detail {

/** False for every `T`: a `static_assert` that fires only when its template is instantiated. */
template <class T>
inline constexpr bool always_false = false;

#ifdef WEBCPP_HASH_NO_EXCEPTIONS
/**
 Whether the build has no exceptions (`WEBCPP_HASH_NO_EXCEPTIONS`): then `backends::botan`, whose
 library reports its errors by throwing, is refused with its own text, linked or not.
*/
inline constexpr bool botan_without_exceptions = true;
#else
/**
 Whether the build has no exceptions (`WEBCPP_HASH_NO_EXCEPTIONS`): then `backends::botan`, whose
 library reports its errors by throwing, is refused with its own text, linked or not.
*/
inline constexpr bool botan_without_exceptions = false;
#endif

/**
 The family's guards of a tag of `macs` (spec 2.15), defined in `mac.hpp`; declared here so that
 an engine can check its own sizes against them, which `mac.hpp` may include before it defines
 them.

 @tparam Mac A tag of `macs`.
*/
template <class Mac>
struct mac_traits;

/** No limit beyond the spec's own: the largest 64-bit size. */
inline constexpr std::uint64_t no_limit = UINT64_MAX;

/**
 The longest input and output a backend's C library takes, in bytes, where its interface holds a
 length in a narrower type than `std::size_t`. The public functions' guards read it
 after the spec's own guards and before any call of the backend, and refuse a longer output with
 `invalid_output_size`, a longer input with `input_too_long` and more iterations with
 `invalid_iterations`, the output untouched. The
 primary template, every backend's unless its header specialises it, has no limit; a
 specialisation gives every member.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
struct backend_limits {
    /** HKDF's salt (`hkdf_extract`, `hkdf`). */
    static constexpr std::uint64_t hkdf_salt = no_limit;
    /** HKDF's input keying material (`hkdf_extract`, `hkdf`). */
    static constexpr std::uint64_t hkdf_input_key_material = no_limit;
    /** HKDF's pseudorandom key (`hkdf_expand`). */
    static constexpr std::uint64_t hkdf_pseudorandom_key = no_limit;
    /** HKDF's info (`hkdf_expand`, `hkdf`), within `hkdf_max_application_info_size`. */
    static constexpr std::uint64_t hkdf_application_info = no_limit;
    /** HKDF's output (`hkdf_expand`, `hkdf`), within 255 digests. */
    static constexpr std::uint64_t hkdf_output = no_limit;
    /** PBKDF2's password. */
    static constexpr std::uint64_t pbkdf2_password = no_limit;
    /** PBKDF2's salt. */
    static constexpr std::uint64_t pbkdf2_salt = no_limit;
    /** PBKDF2's output, within (2^32 - 1) digests. */
    static constexpr std::uint64_t pbkdf2_output = no_limit;
    /**
     PBKDF2's iteration count (`invalid_iterations` beyond it); a specialisation that does not
     declare it has no limit of iterations.
    */
    static constexpr std::uint64_t pbkdf2_iterations = no_limit;
    /** Argon2id's password. */
    static constexpr std::uint64_t argon2id_password = no_limit;
    /** Argon2id's salt. */
    static constexpr std::uint64_t argon2id_salt = no_limit;
    /** Argon2id's output. */
    static constexpr std::uint64_t argon2id_output = no_limit;
    /** scrypt's password. */
    static constexpr std::uint64_t scrypt_password = no_limit;
    /** scrypt's salt. */
    static constexpr std::uint64_t scrypt_salt = no_limit;
    /** scrypt's output. */
    static constexpr std::uint64_t scrypt_output = no_limit;
};

/**
 The HKDF of a backend over an hmac (spec section 2.12), which the backend's header specialises
 for each hmac it has. The primary template is reached only by a backend without HKDF, and
 refuses with spec 3.3's text.

 A specialisation has three static member functions, each `noexcept`, called by the public
 functions of `hkdf.hpp` only after every guard of spec 2.8 has passed; an engine does the work
 and no check, and wipes every intermediate it makes, on success and on failure:

 @code
 using digest_type = typename Hmac::result_type;
 using bytes = std::span<std::uint8_t const>;
 // RFC 5869 2.2: the PRK of `input_key_material` under `salt_bytes` (empty: HashLen zeros).
 static boost::system::result<digest_type> extract(bytes salt_bytes,
                                                   bytes input_key_material) noexcept;
 // RFC 5869 2.3: `output_key_material` (1 to 255 digests) from `pseudorandom_key` (one digest)
 // and `application_info` (at most hkdf_max_application_info_size bytes).
 static boost::system::result<void> expand(std::span<std::uint8_t> output_key_material,
                                           bytes pseudorandom_key, bytes application_info) noexcept;
 // Both steps.
 static boost::system::result<void> extract_and_expand(std::span<std::uint8_t> output_key_material,
                                                       bytes salt_bytes, bytes input_key_material,
                                                       bytes application_info) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could not
 allocate; the public function then zeroes the output. A backend that has `hkdf` alone
 (BearSSL) gives `extract` and `expand` a `static_assert` of their own (spec 3.3).

 @tparam Backend A backend of `backends`. @tparam Hmac A Boost.Hash2 hmac over a digest.
*/
template <class Backend, class Hmac>
struct hkdf_engine {
    // clang-format off
    static_assert(!std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: backends::webcrypto is asynchronous: call async_hkdf (or async_pbkdf2, async_digest, async_hmac) with a completion token, or name a synchronous backend.");
    // clang-format on
    static_assert(
        std::is_same_v<Backend, backends::webcrypto>,
        "webcpp::hash: this backend has no HKDF. The backends that have HKDF: "
        "backends::hash2 (every hmac), backends::bitcoin_crypto and backends::sodium "
        "(hmac_sha2_256, hmac_sha2_512), "
        "backends::bearssl (MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512; hkdf alone), "
        "backends::openssl (every hmac but hmac_ripemd_128) and backends::botan (every hmac "
        "but hmac_ripemd_128 and hmac_sha2_512_224).");
};

#ifdef WEBCPP_HASH_DETAIL_TEST_HKDF_PIECES_SLICE
// The test seam's value; the Doc Comment is in the #else branch, the one the reference reads.
inline constexpr std::uint64_t hkdf_pieces_slice_seam = WEBCPP_HASH_DETAIL_TEST_HKDF_PIECES_SLICE;
#else
/**
 The most bytes an engine of HKDF over pieces hands its HMAC in one update, on every backend: no
 limit, unless the test seam `WEBCPP_HASH_DETAIL_TEST_HKDF_PIECES_SLICE` lowers it, so that a test
 feeds every piece in small slices and checks the bytes are the same (Review Focus 4 of the change
 hkdf-pieces).
*/
inline constexpr std::uint64_t hkdf_pieces_slice_seam = no_limit;
#endif
// A slice of no byte would never advance for_each_slice.
static_assert(hkdf_pieces_slice_seam >= 1,
              "WEBCPP_HASH_DETAIL_TEST_HKDF_PIECES_SLICE is at least 1");

/**
 The most bytes `Backend`'s HMAC takes in one update: a `std::size_t`'s range, the primary
 template's, for a backend whose update takes a `size_t` (`backends::hash2`); a backend whose
 update takes a narrower length (an `int`, a `long`, or a `size_t` of 32 bits beside a 64-bit one)
 specialises it with that type's largest value.

 @tparam Backend A backend of `backends`. A specialisation is at least 1, as
 @ref for_each_slice requires.
*/
template <class Backend>
inline constexpr std::uint64_t hkdf_pieces_update_max = SIZE_MAX;

/**
 The most bytes an engine of HKDF over pieces on `Backend` hands its HMAC in one update: the
 backend's @ref hkdf_pieces_update_max, or the test seam's @ref hkdf_pieces_slice_seam where it is
 lower. A piece longer than it is fed in slices (@ref for_each_slice), so that no piece is refused
 for its size.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
inline constexpr std::uint64_t hkdf_pieces_slice =
    hkdf_pieces_update_max<Backend> < hkdf_pieces_slice_seam ? hkdf_pieces_update_max<Backend>
                                                             : hkdf_pieces_slice_seam;

/**
 Hands `update_call` every byte of `input_pieces`, in order, as spans of at most `SliceMax` bytes:
 each piece in one span when it fits, else in slices of `SliceMax` bytes and a last shorter one. An
 empty piece is skipped (an HMAC's zero-length update changes nothing, and some C libraries take
 no null pointer).

 @tparam SliceMax The most bytes of one call, at least 1 (a slice of no byte would never advance,
 so 0 does not compile). @tparam Update A callable taking a `std::span<std::uint8_t const>`.
 @param input_pieces The pieces. @param update_call What reads each slice.
*/
template <std::uint64_t SliceMax, class Update>
    requires(SliceMax >= 1)
constexpr void for_each_slice(byte_pieces input_pieces, Update&& update_call) noexcept(
    noexcept(update_call(byte_pieces::value_type{}))) {
    for (byte_pieces::value_type remaining_piece : input_pieces) {
        while (!remaining_piece.empty()) {
            std::size_t const slice_size = remaining_piece.size() > SliceMax
                                               ? static_cast<std::size_t>(SliceMax)
                                               : remaining_piece.size();
            update_call(remaining_piece.first(slice_size));
            remaining_piece = remaining_piece.subspan(slice_size);
        }
    }
}

/**
 HKDF over pieces of a backend over an hmac (design D2 and D4 of the change hkdf-pieces), on the
 backend's streaming HMAC, which the backend's header specialises for each hmac whose HMAC it has.
 The primary template is reached only by a backend without that HMAC, and refuses.

 A specialisation has three static member functions, each `noexcept`, called by the public
 functions of `hkdf.hpp` only after their guards (RFC 5869's output and pseudorandom key sizes,
 then the backend's HMAC key limits) have passed; an engine feeds each piece to the HMAC, in
 slices of at most @ref hkdf_pieces_slice bytes (@ref for_each_slice), copies none, allocates
 nothing in webcpp's code, and wipes every HMAC state, every block T(i) and the pseudorandom key
 between the steps, on success and on failure:

 @code
 using digest_type = typename Hmac::result_type;
 using bytes = std::span<std::uint8_t const>;
 // RFC 5869 2.2: PRK = HMAC(salt or HashLen zeros, piece_1 | ... | piece_n).
 static boost::system::result<digest_type> extract(bytes salt_bytes,
                                                   byte_pieces input_key_material) noexcept;
 // RFC 5869 2.3: T(i) = HMAC(PRK, T(i - 1) | piece_1 | ... | piece_n | i).
 static boost::system::result<void> expand(std::span<std::uint8_t> output_key_material,
                                           bytes pseudorandom_key,
                                           byte_pieces application_info) noexcept;
 // Both steps, the PRK wiped between them.
 static boost::system::result<void> extract_and_expand(std::span<std::uint8_t> output_key_material,
                                                       bytes salt_bytes,
                                                       byte_pieces input_key_material,
                                                       byte_pieces application_info) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could not
 allocate; the public function then zeroes the output.

 @tparam Backend A backend of `backends`. @tparam Hmac A Boost.Hash2 hmac over a digest.
*/
template <class Backend, class Hmac>
struct hkdf_pieces_engine {
    // clang-format off
    static_assert(!std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: backends::webcrypto is asynchronous: call async_hkdf_extract, async_hkdf_expand or async_hkdf with a completion token, or name a synchronous backend.");
    // clang-format on
    static_assert(std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: this backend has no HMAC for HKDF over pieces. The backends that "
                  "have hkdf_extract, hkdf_expand and hkdf over pieces: backends::hash2 (every "
                  "hmac), backends::bitcoin_crypto and backends::sodium (hmac_sha2_256, "
                  "hmac_sha2_512), backends::bearssl "
                  "(MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512), backends::openssl (every "
                  "hmac but hmac_ripemd_128) and backends::botan (every hmac but hmac_ripemd_128 "
                  "and hmac_sha2_512_224).");
};

/**
 The body of `extract_and_expand` of every pieces engine: Extract, an early return of its error,
 Expand over the PRK, and the PRK wiped before the result returns (on success and on failure of
 the Expand). One copy, so that the wipe is the same on every backend.

 @tparam Engine A pieces engine with `extract(salt_bytes, input_key_material)` returning a
 `boost::system::result` of the PRK's byte array and `expand(output_key_material, pseudorandom_key,
 application_info)`.
 @param output_key_material The OKM. @param salt_bytes The salt.
 @param input_key_material The input keying material's pieces.
 @param application_info The info's pieces.
 @return Success, or the Extract's or the Expand's error.
*/
template <class Engine>
[[nodiscard]] boost::system::result<void> hkdf_pieces_extract_and_expand(
    std::span<std::uint8_t> output_key_material, std::span<std::uint8_t const> salt_bytes,
    byte_pieces input_key_material, byte_pieces application_info) noexcept {
    auto pseudorandom_key = Engine::extract(salt_bytes, input_key_material);
    if (!pseudorandom_key) {
        return pseudorandom_key.error();
    }
    auto& pseudorandom_key_bytes = pseudorandom_key.unsafe_value();
    auto derive_result = Engine::expand(
        output_key_material,
        std::span<std::uint8_t const>(pseudorandom_key_bytes.data(), pseudorandom_key_bytes.size()),
        application_info);
    secure::erase_secret(std::span(&pseudorandom_key_bytes, 1));
    return derive_result;
}

/**
 The most blocks of PBKDF2's output a backend derives: RFC 8018's 2^32 - 1, unless the backend's
 header names fewer (backends::botan's 2^32 - 2); `pbkdf2` refuses a longer output with
 `invalid_output_size`.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
inline constexpr std::uint64_t pbkdf2_max_blocks = 0xffffffffULL;

/**
 The PBKDF2 of a backend over an hmac (spec section 2.12), specialised as @ref hkdf_engine is.
 A specialisation has one static member function, called after the guards of spec 2.9:

 @code
 // RFC 8018 5.2: `output_bytes` (1 to (2^32 - 1) digests) from `password_bytes` and
 // `salt_bytes`, by `iteration_count` (at least 1) rounds of Hmac.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> password_bytes,
                                           std::span<std::uint8_t const> salt_bytes,
                                           std::uint64_t iteration_count) noexcept;
 @endcode

 @tparam Backend A backend of `backends`. @tparam Hmac A Boost.Hash2 hmac over a digest.
*/
template <class Backend, class Hmac>
struct pbkdf2_engine {
    // clang-format off
    static_assert(!std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: backends::webcrypto is asynchronous: call async_hkdf (or async_pbkdf2, async_digest, async_hmac) with a completion token, or name a synchronous backend.");
    // clang-format on
    static_assert(std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: this backend has no PBKDF2. The backends that have pbkdf2: "
                  "backends::hash2 (every hmac), backends::openssl (every hmac but "
                  "hmac_ripemd_128) and backends::botan (every hmac but hmac_ripemd_128 and "
                  "hmac_sha2_512_224).");
};

/** The costs an Argon2id engine accepts beyond spec section 2.10's lower bounds. */
struct argon2id_limits {
    /**
     The most memory, in bytes (libsodium's `crypto_pwhash_argon2id_MEMLIMIT_MAX`; OpenSSL's m of
     at most 2^32 - 1 KiB, within a `size_t`; Botan's 8 GiB, 2 GiB on wasm32).
    */
    std::uint64_t memory;
};

/**
 The costs a scrypt engine accepts beyond RFC 7914's conditions: `scrypt` refuses a cost past `n`
 or `rp` with `invalid_parameters` (a library's interface that holds it in a narrower type), and,
 last, one past a partial cell's own bounds, the four `served_` members, with
 `unsupported_by_backend` (ruling R41). Every member's default is no limit.
*/
struct scrypt_limits {
    /** The largest N (libsodium's `_ll` refuses an N above `UINT32_MAX`). */
    std::uint64_t n = no_limit;
    /**
     The largest r p (OpenSSL passes 128 r p bytes to PBKDF2 as an `int`): RFC 7914's bound, r p
     below 2^30, unless the engine names a narrower one.
    */
    std::uint64_t rp = no_limit;
    /** The largest N the engine computes (Botan: 2^22). */
    std::uint64_t served_n = no_limit;
    /** The largest r the engine computes (Botan: 256). */
    std::uint64_t served_r = no_limit;
    /** The largest p the engine computes (Botan: 1,024). */
    std::uint64_t served_p = no_limit;
    /** The most memory, 128 r (N + p) bytes, the engine allocates (Botan: 8 GiB and 2 MiB). */
    std::uint64_t served_memory = no_limit;
};

/**
 The Argon2id of a backend (spec sections 2.10 and 2.12), which `backends::sodium`,
 `backends::openssl` and `backends::botan` specialise. The primary template refuses every other
 backend with spec 3.3's text; its members exist so that the refusal is the only error.

 A specialisation has a constant and a static member function, called by `argon2id` only after
 every guard of spec 2.10 has passed, the memory a multiple of 1,024 bytes within `limits`:

 @code
 static constexpr argon2id_limits limits{...};
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> password_bytes,
                                           std::span<std::uint8_t const> salt_bytes,
                                           std::uint64_t pass_count,
                                           std::size_t memory_limit) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could not
 allocate; the public function then zeroes the output.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
struct argon2id_engine {
    // backends::sodium, the default, reaches this template only when the program does not link
    // libsodium, whose header specialises it: the refusal is then sodium.hpp's own (spec 5.7).
    // backends::openssl reaches it only when the program does not link OpenSSL, whose header
    // specialises it too: the refusal is then the one of every function on backends::openssl;
    // and backends::botan only when the program cannot have Botan (not linked, or no
    // exceptions), as every function on it is refused.
    static_assert(!std::is_same_v<Backend, backends::sodium>,
                  "webcpp::hash: backends::sodium needs libsodium. Add /third_party//sodium to the "
                  "program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//sodium ;");
    static_assert(!std::is_same_v<Backend, backends::openssl>,
                  "webcpp::hash: backends::openssl needs OpenSSL. Add /webcpp/hash//openssl to "
                  "the program's Jamfile (native, wasip2 and wasip3): exe app : app.cpp "
                  "/webcpp/hash//hash /webcpp/hash//openssl ;");
    // clang-format off
    static_assert(!(std::is_same_v<Backend, backends::botan> && !botan_without_exceptions),
                  "webcpp::hash: backends::botan needs Botan. Add /third_party//botan to the program's Jamfile (native and Emscripten, with exceptions): exe app : app.cpp /webcpp/hash//hash /third_party//botan ;");
    static_assert(!(std::is_same_v<Backend, backends::botan> && botan_without_exceptions),
                  "webcpp::hash: backends::botan needs exceptions: Botan reports its errors by throwing, and its header declares nothing without them. Build with exception-handling=on, or name another backend.");
    // clang-format on
    static_assert(std::is_same_v<Backend, backends::sodium> ||
                      std::is_same_v<Backend, backends::openssl> ||
                      std::is_same_v<Backend, backends::botan>,
                  "webcpp::hash: argon2id is in backends::sodium, backends::openssl and "
                  "backends::botan alone. Name one, and add /third_party//sodium, "
                  "/webcpp/hash//openssl or /third_party//botan to the program's Jamfile.");

    /** Never read: the refusal has stopped the build. */
    static constexpr argon2id_limits limits{0};

    /** Never called: the refusal has stopped the build. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*password_bytes*/,
        std::span<std::uint8_t const> /*salt_bytes*/, std::uint64_t /*pass_count*/,
        std::size_t /*memory_limit*/) noexcept {
        return error::backend_failure;
    }
};

/**
 The scrypt of a backend (spec sections 2.11 and 2.12), which `backends::sodium`,
 `backends::openssl` and `backends::botan` specialise, as @ref argon2id_engine is. A
 specialisation's `derive` is called by `scrypt` only after every guard of spec 2.11 has passed,
 the costs within `limits`:

 @code
 static constexpr scrypt_limits limits{...};
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> password_bytes,
                                           std::span<std::uint8_t const> salt_bytes,
                                           std::uint64_t cost_n, std::uint32_t block_size_r,
                                           std::uint32_t parallelism_p) noexcept;
 @endcode

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
struct scrypt_engine {
    // backends::sodium, the default, reaches this template only when the program does not link
    // libsodium, whose header specialises it: the refusal is then sodium.hpp's own (spec 5.7).
    // backends::openssl reaches it only when the program does not link OpenSSL, whose header
    // specialises it too: the refusal is then the one of every function on backends::openssl;
    // and backends::botan only when the program cannot have Botan (not linked, or no
    // exceptions), as every function on it is refused.
    static_assert(!std::is_same_v<Backend, backends::sodium>,
                  "webcpp::hash: backends::sodium needs libsodium. Add /third_party//sodium to the "
                  "program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//sodium ;");
    static_assert(!std::is_same_v<Backend, backends::openssl>,
                  "webcpp::hash: backends::openssl needs OpenSSL. Add /webcpp/hash//openssl to "
                  "the program's Jamfile (native, wasip2 and wasip3): exe app : app.cpp "
                  "/webcpp/hash//hash /webcpp/hash//openssl ;");
    // clang-format off
    static_assert(!(std::is_same_v<Backend, backends::botan> && !botan_without_exceptions),
                  "webcpp::hash: backends::botan needs Botan. Add /third_party//botan to the program's Jamfile (native and Emscripten, with exceptions): exe app : app.cpp /webcpp/hash//hash /third_party//botan ;");
    static_assert(!(std::is_same_v<Backend, backends::botan> && botan_without_exceptions),
                  "webcpp::hash: backends::botan needs exceptions: Botan reports its errors by throwing, and its header declares nothing without them. Build with exception-handling=on, or name another backend.");
    // clang-format on
    static_assert(std::is_same_v<Backend, backends::sodium> ||
                      std::is_same_v<Backend, backends::openssl> ||
                      std::is_same_v<Backend, backends::botan>,
                  "webcpp::hash: scrypt is in backends::sodium, backends::openssl and "
                  "backends::botan alone. Name one, and add /third_party//sodium, "
                  "/webcpp/hash//openssl or /third_party//botan to the program's Jamfile.");

    /** Never read: the refusal has stopped the build. */
    static constexpr scrypt_limits limits{.n = 0};

    /** Never called: the refusal has stopped the build. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*password_bytes*/,
        std::span<std::uint8_t const> /*salt_bytes*/, std::uint64_t /*cost_n*/,
        std::uint32_t /*block_size_r*/, std::uint32_t /*parallelism_p*/) noexcept {
        return error::backend_failure;
    }
};

/**
 The BLAKE2b subkeys of a backend (libsodium's `crypto_kdf`), behind `blake2b_subkey`, which
 `backends::sodium` alone specialises, as @ref scrypt_engine is. The primary template refuses
 every other backend with spec 3.3's text; its member exists so that the refusal is the only
 error.

 A specialisation's `derive` is called by `blake2b_subkey` only after every guard has passed (the
 subkey of 16 to 64 bytes, the master key of 32 bytes, the context of 8 bytes; ruling R22):

 @code
 // The subkey of output_bytes.size() bytes: BLAKE2b of the empty message under master_key, with
 // subkey_id in 8 little-endian bytes then 8 zero bytes as the salt, and context_bytes then 8 zero
 // bytes as the personalisation.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> master_key,
                                           std::uint64_t subkey_id,
                                           std::span<std::uint8_t const> context_bytes) noexcept;
 @endcode

 A failure is `error::backend_failure`; the public function then zeroes the output.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
struct blake2b_subkey_engine {
    // backends::sodium, the default, reaches this template only when the program does not link
    // libsodium, whose header specialises it: the refusal is then the one of every function on
    // backends::sodium (spec 5.7).
    static_assert(!std::is_same_v<Backend, backends::sodium>,
                  "webcpp::hash: backends::sodium needs libsodium. Add /third_party//sodium to the "
                  "program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//sodium ;");
    static_assert(std::is_same_v<Backend, backends::sodium>,
                  "webcpp::hash: blake2b_subkey is in backends::sodium alone. Name "
                  "backends::sodium and add /third_party//sodium to the program's Jamfile.");

    /** Never called: the refusal has stopped the build. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*master_key*/,
        std::uint64_t /*subkey_id*/, std::span<std::uint8_t const> /*context_bytes*/) noexcept {
        return error::backend_failure;
    }
};

/**
 Whether `Hmac` is a Boost.Hash2 hmac over a hash whose result is a digest: what every key
 derivation takes (spec section 3.3).

 @tparam Hmac Any type.
*/
template <class Hmac>
struct is_digest_hmac : std::false_type {};

/** A Boost.Hash2 hmac is a digest hmac when its hash's result has a constant size. */
template <class H>
struct is_digest_hmac<boost::hash2::hmac<H>>
    : std::bool_constant<boost::hash2::has_constant_size<typename H::result_type>::value &&
                         !std::is_integral_v<typename H::result_type>> {};

/** Whether the program links `Backend`: backends::hash2 always, another when its target says so. */
template <class Backend>
inline constexpr bool linked_v = false;

/** backends::hash2 needs no library. */
template <>
inline constexpr bool linked_v<backends::hash2> = true;

#ifdef WEBCPP_HASH_HAS_XKCP
/** `/third_party//xkcp` defines `WEBCPP_HASH_HAS_XKCP`. */
template <>
inline constexpr bool linked_v<backends::xkcp> = true;
#endif

#ifdef WEBCPP_HASH_HAS_BLAKE3
/** `/third_party//blake3` defines `WEBCPP_HASH_HAS_BLAKE3`. */
template <>
inline constexpr bool linked_v<backends::blake3> = true;
#endif

#ifdef WEBCPP_HASH_HAS_SODIUM
/** `/third_party//sodium` defines `WEBCPP_HASH_HAS_SODIUM`. */
template <>
inline constexpr bool linked_v<backends::sodium> = true;
#endif

#ifdef WEBCPP_HASH_HAS_BEARSSL
/** `/third_party//bearssl` defines `WEBCPP_HASH_HAS_BEARSSL`. */
template <>
inline constexpr bool linked_v<backends::bearssl> = true;
#endif

#ifdef WEBCPP_HASH_HAS_OPENSSL
/** `/webcpp/hash//openssl` defines `WEBCPP_HASH_HAS_OPENSSL`. */
template <>
inline constexpr bool linked_v<backends::openssl> = true;
#endif

#ifdef WEBCPP_HASH_HAS_BITCOIN_CRYPTO
template <>
inline constexpr bool linked_v<backends::bitcoin_crypto> = true;
#endif

#if defined(WEBCPP_HASH_HAS_BOTAN) && !defined(WEBCPP_HASH_NO_EXCEPTIONS)
/**
 `/third_party//botan` defines `WEBCPP_HASH_HAS_BOTAN`; a build without exceptions cannot have
 Botan, which reports its errors by throwing (`backends/botan.hpp` declares nothing then).
*/
template <>
inline constexpr bool linked_v<backends::botan> = true;
#endif

/**
 The default backend of a tag that has none (spec 4.1, design D34): no backend of
 `backends::hash2`, `backends::xkcp`, `backends::blake3` and `backends::sodium` has it, so a call
 names its backend. Each family's engines refuse it with the text "... has no default backend.
 Name one of: ...".
*/
struct no_default {};

/**
 Whether `Backend` is the backend of a library, C's or Botan's, which a program links by its Jamfile
 line.
*/
template <class Backend>
inline constexpr bool library_backend_v =
    std::is_same_v<Backend, backends::bitcoin_crypto> || std::is_same_v<Backend, backends::xkcp> ||
    std::is_same_v<Backend, backends::blake3> || std::is_same_v<Backend, backends::sodium> ||
    std::is_same_v<Backend, backends::bearssl> || std::is_same_v<Backend, backends::openssl> ||
    std::is_same_v<Backend, backends::botan>;

/**
 Whether `Backend` is a library's backend that the program does not link, or, for
 `backends::botan`, cannot have: one without `WEBCPP_HASH_HAS_BOTAN` or built without exceptions.
*/
template <class Backend>
inline constexpr bool missing_library_v = library_backend_v<Backend> && !linked_v<Backend>;

/**
 Whether the refusal of a family's tag on `Backend` is another text than the tag's own "not in
 this backend": @ref needs_library's, for a library the program does not link or for
 `backends::webcrypto`, which no synchronous function takes, or the tag's "no default backend",
 for @ref no_default. Each tag's refusal states its text only when this is false, so that a
 refused call shows one message.
*/
template <class Backend>
inline constexpr bool refused_elsewhere_v =
    missing_library_v<Backend> || std::is_same_v<Backend, no_default> ||
    std::is_same_v<Backend, backends::webcrypto>;

/**
 Stops a call of the families on a library's backend that the program does not link, with the
 Jamfile line to add (spec 5.7), whichever tag the call names: the backend's header, which holds
 its engines, is included only when the program links it; a call on `backends::botan` in a build
 without exceptions, which Botan needs, whether linked or not; and a call on `backends::webcrypto`,
 which only the asynchronous family takes (spec 11.2), on every target. A base of each tag's
 refusal; it is empty for every other backend.

 @tparam Backend A backend of `backends`.
*/
template <class Backend>
struct needs_library {
    static_assert(!(std::is_same_v<Backend, backends::bitcoin_crypto> &&
                    missing_library_v<Backend>),
                  "webcpp::hash: backends::bitcoin_crypto needs Bitcoin Core. "
                  "Add /webcpp/hash//bitcoin_crypto to the program's Jamfile.");
    // clang-format off
    static_assert(!(std::is_same_v<Backend, backends::xkcp> && missing_library_v<Backend>),
                  "webcpp::hash: backends::xkcp needs XKCP. Add /third_party//xkcp to the program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//xkcp ;");
    static_assert(!(std::is_same_v<Backend, backends::blake3> && missing_library_v<Backend>),
                  "webcpp::hash: backends::blake3 needs BLAKE3's C implementation. Add /third_party//blake3 to the program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//blake3 ;");
    static_assert(!(std::is_same_v<Backend, backends::sodium> && missing_library_v<Backend>),
                  "webcpp::hash: backends::sodium needs libsodium. Add /third_party//sodium to the program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//sodium ;");
    static_assert(!(std::is_same_v<Backend, backends::bearssl> && missing_library_v<Backend>),
                  "webcpp::hash: backends::bearssl needs BearSSL. Add /third_party//bearssl to the program's Jamfile: exe app : app.cpp /webcpp/hash//hash /third_party//bearssl ;");
    static_assert(!(std::is_same_v<Backend, backends::openssl> && missing_library_v<Backend>),
                  "webcpp::hash: backends::openssl needs OpenSSL. Add /webcpp/hash//openssl to the program's Jamfile (native, wasip2 and wasip3): exe app : app.cpp /webcpp/hash//hash /webcpp/hash//openssl ;");
    static_assert(!(std::is_same_v<Backend, backends::botan> && missing_library_v<Backend> && !botan_without_exceptions),
                  "webcpp::hash: backends::botan needs Botan. Add /third_party//botan to the program's Jamfile (native and Emscripten, with exceptions): exe app : app.cpp /webcpp/hash//hash /third_party//botan ;");
    static_assert(!(std::is_same_v<Backend, backends::botan> && botan_without_exceptions),
                  "webcpp::hash: backends::botan needs exceptions: Botan reports its errors by throwing, and its header declares nothing without them. Build with exception-handling=on, or name another backend.");
    static_assert(!std::is_same_v<Backend, backends::webcrypto>,
                  "webcpp::hash: backends::webcrypto is asynchronous: call async_hkdf (or async_pbkdf2, async_digest, async_hmac) with a completion token, or name a synchronous backend.");
    // clang-format on
};

/**
 What an engine that serves every value the family's guards accept declares (spec 2.15): no
 narrower limit. A digest or MAC engine inherits it, or declares the same members with its own
 limits, which the public functions read after their own guards and answer with
 `error::unsupported_by_backend` (ruling R41).
*/
struct full_engine {
    /** The shortest output the engine produces: the family's own limit. */
    static constexpr std::uint64_t min_output = 0;

    /** The longest output the engine produces: the family's own limit. */
    static constexpr std::uint64_t max_output = no_limit;

    /**
     Whether the engine takes these options (a digest's): every option, here.

     @return true.
    */
    template <class Options>
    static constexpr bool accepts(Options const& /*algorithm_options*/) noexcept {
        return true;
    }

    /**
     Whether the engine takes these options, key size and output size (a MAC's): all, here.

     @return true.
    */
    template <class Options>
    static constexpr bool accepts(Options const& /*algorithm_options*/, std::size_t /*key_size*/,
                                  std::size_t /*output_size*/) noexcept {
        return true;
    }
};

/**
 The digest of a backend (spec 2.15), behind `digest_of` and `hasher`, which the backend's header
 specialises fully for each tag of `digests` it has (one tag at a time: a partial specialisation
 over several tags would be ambiguous with the tags' refusals below). The primary template is
 reached only by a type that is not a tag of `digests`, which it refuses; each tag's partial
 specialisation below refuses a backend without the tag, naming those that have it.

 A specialisation has these members, each function `noexcept`, called by the public functions
 only after every guard of the family has passed (the output size within the tag's
 `detail::digest_traits` and within `min_output` and `max_output`, the options checked by the traits
 and accepted by `accepts`); an engine does the work and no check, and wipes every intermediate it
 makes:

 @code
 // The incremental state: default-constructible, nothrow move-constructible and move-assignable.
 // It may own a resource (OpenSSL's EVP_MD_CTX*, a Botan object); a moved-from state owns none.
 using state = ...;
 // The shortest and the longest output the backend produces, 0 and no_limit when they are the
 // family's (a fixed-size digest's guards already hold the output to its size); an output outside
 // them is unsupported_by_backend.
 static constexpr std::uint64_t min_output = ...;
 static constexpr std::uint64_t max_output = ...;
 // Whether the backend takes these options, every one the family accepts or fewer.
 static bool accepts(digest_options<Digest> const& algorithm_options) noexcept;
 // Starts a hash in `digest_state`, a default-constructed state.
 static boost::system::result<void> init(state& digest_state,
                                         digest_options<Digest> const& algorithm_options) noexcept;
 // Absorbs `input_bytes`, of any size.
 static boost::system::result<void> update(state& digest_state,
                                           std::span<std::uint8_t const> input_bytes) noexcept;
 // Writes the result, of output_bytes.size() bytes; called once per init.
 static boost::system::result<void> finish(state& digest_state,
                                           std::span<std::uint8_t> output_bytes) noexcept;
 // Wipes the state and frees what it owns: called once after every init, whether init, update
 // and finish succeeded or not, and on each state moved from; a second call does nothing.
 static void destroy(state& digest_state) noexcept;
 // init, update and finish at once, the state wiped.
 static boost::system::result<void> one_shot(std::span<std::uint8_t> output_bytes,
                                             std::span<std::uint8_t const> input_bytes,
                                             digest_options<Digest> const& algorithm_options)
 noexcept;
 @endcode

 @ref full_engine gives `min_output`, `max_output` and `accepts` to an engine without narrower
 limits. A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could
 not allocate;
 the public function then zeroes the output, and a `hasher` is spent.

 @tparam Backend A backend of `backends`. @tparam Digest A tag of `digests`.
*/
template <class Backend, class Digest>
struct digest_engine;

/**
 The members a refused digest engine gives, so that its refusal is the only error of the call:
 never called, since the refusal has stopped the build.

 @tparam Digest The tag refused.
*/
template <class Digest>
struct refused_digest_engine : full_engine {
    /** No state. */
    struct state {};

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> init(
        state& /*digest_state*/, digest_options<Digest> const& /*algorithm_options*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> update(
        state& /*digest_state*/, std::span<std::uint8_t const> /*input_bytes*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> finish(
        state& /*digest_state*/, std::span<std::uint8_t> /*output_bytes*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. */
    static void destroy(state& /*digest_state*/) noexcept {}

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> one_shot(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*input_bytes*/,
        digest_options<Digest> const& /*algorithm_options*/) noexcept {
        return error::backend_failure;
    }
};

/** A type that is not a tag of `digests`: refused (spec 3.3). */
template <class Backend, class Digest>
struct digest_engine : refused_digest_engine<Digest> {
    static_assert(always_false<Digest>,
                  "webcpp::hash: digest_of and hasher take a tag of webcpp::hash::digests, as "
                  "digests::sha2_256.");
};

// The refusal of each tag of `digests` on a backend that lacks it (spec 3.3): the text names the
// backends of its row of doc/capabilities.json, which capabilities_test checks.

/** `digests::md5` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::md5> : refused_digest_engine<digests::md5>,
                                              needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::md5 is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `digests::sha1` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha1> : refused_digest_engine<digests::sha1>,
                                               needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha1 is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan, "
                  "backends::bitcoin_crypto.");
};

/** `digests::sha2_224` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_224> : refused_digest_engine<digests::sha2_224>,
                                                   needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha2_224 is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `digests::sha2_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_256> : refused_digest_engine<digests::sha2_256>,
                                                   needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::sha2_256 is not in this backend. Name one of: backends::hash2, "
        "backends::sodium, backends::bearssl, backends::openssl, backends::botan, "
        "backends::bitcoin_crypto.");
};

/** `digests::sha2_384` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_384> : refused_digest_engine<digests::sha2_384>,
                                                   needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha2_384 is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `digests::sha2_512` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_512> : refused_digest_engine<digests::sha2_512>,
                                                   needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::sha2_512 is not in this backend. Name one of: backends::hash2, "
        "backends::sodium, backends::bearssl, backends::openssl, backends::botan, "
        "backends::bitcoin_crypto.");
};

/** `digests::sha2_512_224` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_512_224> : refused_digest_engine<digests::sha2_512_224>,
                                                       needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha2_512_224 is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl.");
};

/** `digests::sha2_512_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha2_512_256> : refused_digest_engine<digests::sha2_512_256>,
                                                       needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha2_512_256 is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl, backends::botan.");
};

/** `digests::sha3_224` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha3_224> : refused_digest_engine<digests::sha3_224>,
                                                   needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha3_224 is not in this backend. Name one of: "
                  "backends::hash2, backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::sha3_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha3_256> : refused_digest_engine<digests::sha3_256>,
                                                   needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::sha3_256 is not in this backend. Name one of: backends::hash2, "
        "backends::xkcp, backends::sodium, backends::openssl, backends::botan, "
        "backends::bitcoin_crypto.");
};

/** `digests::sha3_384` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha3_384> : refused_digest_engine<digests::sha3_384>,
                                                   needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sha3_384 is not in this backend. Name one of: "
                  "backends::hash2, backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::sha3_512` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sha3_512> : refused_digest_engine<digests::sha3_512>,
                                                   needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::sha3_512 is not in this backend. Name one of: backends::hash2, "
        "backends::xkcp, backends::sodium, backends::openssl, backends::botan.");
};

/** `digests::shake_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::shake_128> : refused_digest_engine<digests::shake_128>,
                                                    needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::shake_128 is not in this backend. Name one of: backends::hash2, "
        "backends::xkcp, backends::sodium, backends::bearssl, backends::openssl, backends::botan.");
};

/** `digests::shake_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::shake_256> : refused_digest_engine<digests::shake_256>,
                                                    needs_library<Backend> {
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::shake_256 is not in this backend. Name one of: backends::hash2, "
        "backends::xkcp, backends::sodium, backends::bearssl, backends::openssl, backends::botan.");
};

/** `digests::keccak_224` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::keccak_224> : refused_digest_engine<digests::keccak_224>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::keccak_224 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::keccak_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::keccak_256> : refused_digest_engine<digests::keccak_256>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::keccak_256 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::keccak_384` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::keccak_384> : refused_digest_engine<digests::keccak_384>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::keccak_384 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::keccak_512` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::keccak_512> : refused_digest_engine<digests::keccak_512>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::keccak_512 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `digests::cshake_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::cshake_128> : refused_digest_engine<digests::cshake_128>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::cshake_128 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::cshake_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::cshake_256> : refused_digest_engine<digests::cshake_256>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::cshake_256 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::kt128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::kt128> : refused_digest_engine<digests::kt128>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::kt128 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::kt256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::kt256> : refused_digest_engine<digests::kt256>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::kt256 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::turboshake_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::turboshake_128>
    : refused_digest_engine<digests::turboshake_128>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::turboshake_128 is not in this backend. Name one of: "
                  "backends::xkcp, backends::sodium.");
};

/** `digests::turboshake_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::turboshake_256>
    : refused_digest_engine<digests::turboshake_256>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::turboshake_256 is not in this backend. Name one of: "
                  "backends::xkcp, backends::sodium.");
};

/** `digests::tuplehash_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::tuplehash_128>
    : refused_digest_engine<digests::tuplehash_128>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::tuplehash_128 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::tuplehash_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::tuplehash_256>
    : refused_digest_engine<digests::tuplehash_256>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::tuplehash_256 is not in this backend. Name one of: "
                  "backends::xkcp.");
};

/** `digests::parallelhash_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::parallelhash_128>
    : refused_digest_engine<digests::parallelhash_128>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::parallelhash_128 is not in this backend. Name one of: "
                  "backends::xkcp (a block size that is a power of two of at least 8 bytes).");
};

/** `digests::parallelhash_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::parallelhash_256>
    : refused_digest_engine<digests::parallelhash_256>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::parallelhash_256 is not in this backend. Name one of: "
                  "backends::xkcp (a block size that is a power of two of at least 8 bytes).");
};

/** `digests::blake2b` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::blake2b> : refused_digest_engine<digests::blake2b>,
                                                  needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::blake2b is not in this backend. Name one of: "
                  "backends::hash2, backends::sodium, backends::openssl, backends::botan.");
};

/** `digests::blake2s_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::blake2s_256> : refused_digest_engine<digests::blake2s_256>,
                                                      needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::blake2s_256 is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl, backends::botan.");
};

/** `digests::blake3` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::blake3> : refused_digest_engine<digests::blake3>,
                                                 needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::blake3 is not in this backend. Name one of: "
                  "backends::blake3.");
};

/** `digests::ripemd_160` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::ripemd_160> : refused_digest_engine<digests::ripemd_160>,
                                                     needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::ripemd_160 is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl, backends::botan, backends::bitcoin_crypto.");
};

/** `digests::md5_sha1` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::md5_sha1> : refused_digest_engine<digests::md5_sha1>,
                                                   needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: digests::md5_sha1 has no default backend. Name one of: "
                  "backends::bearssl, backends::openssl.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::md5_sha1 is not in this backend. Name one of: "
                  "backends::bearssl, backends::openssl.");
};

/** `digests::sm3` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::sm3> : refused_digest_engine<digests::sm3>,
                                              needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: digests::sm3 has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::sm3 is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");
};

/** `digests::streebog_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::streebog_256> : refused_digest_engine<digests::streebog_256>,
                                                       needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: digests::streebog_256 has no default backend. Name one of: "
                  "backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::streebog_256 is not in this backend. Name one of: "
                  "backends::botan.");
};

/** `digests::streebog_512` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::streebog_512> : refused_digest_engine<digests::streebog_512>,
                                                       needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: digests::streebog_512 has no default backend. Name one of: "
                  "backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: digests::streebog_512 is not in this backend. Name one of: "
                  "backends::botan.");
};

/** `digests::whirlpool` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::whirlpool> : refused_digest_engine<digests::whirlpool>,
                                                    needs_library<Backend> {
    static_assert(
        !std::is_same_v<Backend, no_default>,
        "webcpp::hash: digests::whirlpool has no default backend. Name one of: backends::botan.");
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::whirlpool is not in this backend. Name one of: backends::botan.");
};

/** `digests::skein_512` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct digest_engine<Backend, digests::skein_512> : refused_digest_engine<digests::skein_512>,
                                                    needs_library<Backend> {
    static_assert(
        !std::is_same_v<Backend, no_default>,
        "webcpp::hash: digests::skein_512 has no default backend. Name one of: backends::botan.");
    static_assert(
        refused_elsewhere_v<Backend>,
        "webcpp::hash: digests::skein_512 is not in this backend. Name one of: backends::botan.");
};

/**
 The MAC of a backend (spec 2.15), behind `mac`, which the backend's header specialises fully for
 each tag of `macs` it has, as @ref digest_engine is. The primary template is reached only by a
 type that is not a tag of `macs`, which it refuses; each tag's partial specialisation below
 refuses a backend without the tag, naming those that have it, and `macs::hmac<D>` over a digest
 no backend has HMAC over refuses with its own text.

 A specialisation has these members, each function `noexcept`, called by `mac` only after every
 guard of the family has passed (the output and key sizes within the tag's `detail::mac_traits`,
 the options checked by the traits and accepted by `accepts`):

 @code
 // Whether the backend takes these options, a key of key_size bytes and a tag of output_size
 // bytes, every one the family accepts or fewer; refused: unsupported_by_backend.
 static bool accepts(mac_options<Mac> const& algorithm_options, std::size_t key_size,
                     std::size_t output_size) noexcept;
 // The tag of `input_bytes` under `key_bytes`, of output_bytes.size() bytes (for HMAC, the digest
 // cut to it: RFC 2104, section 5), every intermediate wiped.
 static boost::system::result<void> compute(std::span<std::uint8_t> output_bytes,
                                            std::span<std::uint8_t const> key_bytes,
                                            std::span<std::uint8_t const> input_bytes,
                                            mac_options<Mac> const& algorithm_options) noexcept;
 @endcode

 @ref full_engine gives `accepts` to an engine without narrower limits. A failure is
 `error::backend_failure`, or `errc::not_enough_memory`; `mac` then zeroes the output.

 @tparam Backend A backend of `backends`. @tparam Mac A tag of `macs`.
*/
template <class Backend, class Mac>
struct mac_engine;

/**
 The members a refused MAC engine gives, so that its refusal is the only error of the call.

 @tparam Mac The tag refused.
*/
template <class Mac>
struct refused_mac_engine : full_engine {
    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> compute(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*key_bytes*/,
        std::span<std::uint8_t const> /*input_bytes*/,
        mac_options<Mac> const& /*algorithm_options*/) noexcept {
        return error::backend_failure;
    }
};

/** A type that is not a tag of `macs`: refused (spec 3.3). */
template <class Backend, class Mac>
struct mac_engine : refused_mac_engine<Mac> {
    static_assert(always_false<Mac>,
                  "webcpp::hash: mac takes a tag of webcpp::hash::macs, as "
                  "macs::hmac<digests::sha2_256>.");
};

/**
 HMAC over a digest no backend has HMAC over (spec 3.3): one without a standard HMAC
 (`digests::md5_sha1`, design D41), or an extendable-output function, over which HMAC is not
 defined.
*/
template <class Backend, class Digest>
struct mac_engine<Backend, macs::hmac<Digest>> : refused_mac_engine<macs::hmac<Digest>>,
                                                 needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac over this digest has no default backend: no "
                  "backend has it.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac over this digest is in no backend.");
};

// The refusal of each tag of `macs` on a backend that lacks it (spec 3.3), as the digests'.

/** `macs::hmac<digests::md5>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::md5>> : refused_mac_engine<macs::hmac<digests::md5>>,
                                                       needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::md5> is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha1>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha1>>
    : refused_mac_engine<macs::hmac<digests::sha1>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha1> is not in this backend. Name one of: "
                  "backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha2_224>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_224>>
    : refused_mac_engine<macs::hmac<digests::sha2_224>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_224> is not in this backend. Name one "
                  "of: backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha2_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_256>>
    : refused_mac_engine<macs::hmac<digests::sha2_256>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_256> is not in this backend. Name one "
                  "of: backends::hash2, backends::sodium, backends::bearssl, backends::openssl, "
                  "backends::botan, backends::bitcoin_crypto.");
};

/** `macs::hmac<digests::sha2_384>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_384>>
    : refused_mac_engine<macs::hmac<digests::sha2_384>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_384> is not in this backend. Name one "
                  "of: backends::hash2, backends::bearssl, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha2_512>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_512>>
    : refused_mac_engine<macs::hmac<digests::sha2_512>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_512> is not in this backend. Name one "
                  "of: backends::hash2, backends::sodium, backends::bearssl, backends::openssl, "
                  "backends::botan, backends::bitcoin_crypto.");
};

/** `macs::hmac<digests::sha2_512_224>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_512_224>>
    : refused_mac_engine<macs::hmac<digests::sha2_512_224>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_512_224> is not in this backend. Name "
                  "one of: backends::hash2, backends::openssl.");
};

/** `macs::hmac<digests::sha2_512_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha2_512_256>>
    : refused_mac_engine<macs::hmac<digests::sha2_512_256>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha2_512_256> is not in this backend. Name "
                  "one of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha3_224>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha3_224>>
    : refused_mac_engine<macs::hmac<digests::sha3_224>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha3_224> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha3_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha3_256>>
    : refused_mac_engine<macs::hmac<digests::sha3_256>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha3_256> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha3_384>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha3_384>>
    : refused_mac_engine<macs::hmac<digests::sha3_384>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha3_384> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sha3_512>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sha3_512>>
    : refused_mac_engine<macs::hmac<digests::sha3_512>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sha3_512> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::ripemd_160>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::ripemd_160>>
    : refused_mac_engine<macs::hmac<digests::ripemd_160>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::ripemd_160> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::blake2b>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::blake2b>>
    : refused_mac_engine<macs::hmac<digests::blake2b>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::blake2b> is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::blake2s_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::blake2s_256>>
    : refused_mac_engine<macs::hmac<digests::blake2s_256>>, needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::blake2s_256> is not in this backend. Name one "
                  "of: backends::hash2, backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::keccak_224>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::keccak_224>>
    : refused_mac_engine<macs::hmac<digests::keccak_224>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::keccak_224> has no default backend. Name one "
                  "of: backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::keccak_224> is not in this backend. Name one "
                  "of: backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::keccak_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::keccak_256>>
    : refused_mac_engine<macs::hmac<digests::keccak_256>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::keccak_256> has no default backend. Name one "
                  "of: backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::keccak_256> is not in this backend. Name one "
                  "of: backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::keccak_384>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::keccak_384>>
    : refused_mac_engine<macs::hmac<digests::keccak_384>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::keccak_384> has no default backend. Name one "
                  "of: backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::keccak_384> is not in this backend. Name one "
                  "of: backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::keccak_512>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::keccak_512>>
    : refused_mac_engine<macs::hmac<digests::keccak_512>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::keccak_512> has no default backend. Name one "
                  "of: backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::keccak_512> is not in this backend. Name one "
                  "of: backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::sm3>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::sm3>> : refused_mac_engine<macs::hmac<digests::sm3>>,
                                                       needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::sm3> has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::sm3> is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");
};

/** `macs::hmac<digests::streebog_256>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::streebog_256>>
    : refused_mac_engine<macs::hmac<digests::streebog_256>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::streebog_256> has no default backend. Name "
                  "one of: backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::streebog_256> is not in this backend. Name "
                  "one of: backends::botan.");
};

/** `macs::hmac<digests::streebog_512>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::streebog_512>>
    : refused_mac_engine<macs::hmac<digests::streebog_512>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::streebog_512> has no default backend. Name "
                  "one of: backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::streebog_512> is not in this backend. Name "
                  "one of: backends::botan.");
};

/** `macs::hmac<digests::whirlpool>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::whirlpool>>
    : refused_mac_engine<macs::hmac<digests::whirlpool>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::whirlpool> has no default backend. Name one "
                  "of: backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::whirlpool> is not in this backend. Name one "
                  "of: backends::botan.");
};

/** `macs::hmac<digests::skein_512>` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::hmac<digests::skein_512>>
    : refused_mac_engine<macs::hmac<digests::skein_512>>, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: macs::hmac<digests::skein_512> has no default backend. Name one "
                  "of: backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::hmac<digests::skein_512> is not in this backend. Name one "
                  "of: backends::botan.");
};

/** `macs::kmac_128` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::kmac_128> : refused_mac_engine<macs::kmac_128>,
                                             needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::kmac_128 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `macs::kmac_256` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::kmac_256> : refused_mac_engine<macs::kmac_256>,
                                             needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::kmac_256 is not in this backend. Name one of: "
                  "backends::xkcp, backends::openssl, backends::botan.");
};

/** `macs::siphash_2_4` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::siphash_2_4> : refused_mac_engine<macs::siphash_2_4>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::siphash_2_4 is not in this backend. Name one of: "
                  "backends::hash2, backends::sodium, backends::openssl, backends::botan, "
                  "backends::bitcoin_crypto.");
};

/** `macs::siphash_2_4x` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::siphash_2_4x> : refused_mac_engine<macs::siphash_2_4x>,
                                                 needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::siphash_2_4x is not in this backend. Name one of: "
                  "backends::sodium, backends::openssl.");
};

/** `macs::blake2b_mac` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::blake2b_mac> : refused_mac_engine<macs::blake2b_mac>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::blake2b_mac is not in this backend. Name one of: "
                  "backends::sodium, backends::openssl, backends::botan.");
};

/** `macs::blake2s_mac` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct mac_engine<Backend, macs::blake2s_mac> : refused_mac_engine<macs::blake2s_mac>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: macs::blake2s_mac is not in this backend. Name one of: "
                  "backends::hash2, backends::openssl.");
};

/**
 The values of RFC 9106 an Argon2 engine takes, within those `argon2` accepts (spec 2.15): a value
 the family accepts outside them is `error::unsupported_by_backend` (rulings R16, R24). Each
 member's default is RFC 9106's own bound, which an engine without that limit keeps.
*/
struct argon2_limits {
    /** The fewest passes, t (RFC 9106: 1). */
    std::uint32_t min_passes = 1;
    /** The most memory, m, in KiB (RFC 9106: 2^32 - 1). */
    std::uint32_t max_memory_kibibytes = 0xffffffffU;
    /** The most lanes, p (RFC 9106: 2^24 - 1). */
    std::uint32_t max_lanes = 0xffffffU;
    /** The shortest tag, in bytes (RFC 9106: 4). */
    std::uint64_t min_output = 4;
    /** The shortest salt, in bytes (RFC 9106: 8). */
    std::uint64_t min_salt = 8;
    /** The longest salt, in bytes (RFC 9106: 2^32 - 1). */
    std::uint64_t max_salt = 0xffffffffULL;
    /** Whether the engine takes a secret, K. */
    bool secret = true;
    /** Whether the engine takes associated data, X. */
    bool associated_data = true;
};

/**
 Argon2 of one variant on a backend (spec 2.15), behind `argon2`, which the backend's header
 specialises fully for each variant it has. The primary template is reached only by a type that is
 not `kdfs::argon2d`, `kdfs::argon2i` or `kdfs::argon2id`, which it refuses; each variant's partial
 specialisation below refuses a backend without it.

 A specialisation has a constant and a static member function, called by `argon2` only after every
 guard of RFC 9106 and every limit of `limits` has passed:

 @code
 static constexpr argon2_limits limits{...};
 // RFC 9106, version 0x13: the tag of output_bytes.size() bytes.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> password_bytes,
                                           std::span<std::uint8_t const> salt_bytes,
                                           argon2_parameters const& cost_parameters) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the memory cannot be
 allocated; `argon2` then zeroes the output.

 @tparam Backend A backend of `backends`. @tparam Variant `kdfs::argon2d`, `kdfs::argon2i` or
 `kdfs::argon2id`.
*/
template <class Backend, class Variant>
struct argon2_engine;

/**
 The members a refused Argon2 engine gives, so that its refusal is the only error of the call.

 @tparam Variant The variant refused.
*/
template <class Variant>
struct refused_argon2_engine {
    /** Never read. */
    static constexpr argon2_limits limits{};

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*password_bytes*/,
        std::span<std::uint8_t const> /*salt_bytes*/,
        argon2_parameters const& /*cost_parameters*/) noexcept {
        return error::backend_failure;
    }
};

/** A type that is not a variant of Argon2: refused (spec 3.3). */
template <class Backend, class Variant>
struct argon2_engine : refused_argon2_engine<Variant> {
    static_assert(always_false<Variant>,
                  "webcpp::hash: argon2 takes kdfs::argon2d, kdfs::argon2i or kdfs::argon2id.");
};

// The refusal of each variant on a backend that lacks it (spec 3.3), as the digests'.

/** `kdfs::argon2d` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct argon2_engine<Backend, kdfs::argon2d> : refused_argon2_engine<kdfs::argon2d>,
                                               needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::argon2d has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::argon2d is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");
};

/** `kdfs::argon2i` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct argon2_engine<Backend, kdfs::argon2i> : refused_argon2_engine<kdfs::argon2i>,
                                               needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::argon2i is not in this backend. Name one of: "
                  "backends::sodium, backends::openssl, backends::botan.");
};

/** `kdfs::argon2id` on a backend without it (spec 3.3, design D34). */
template <class Backend>
struct argon2_engine<Backend, kdfs::argon2id> : refused_argon2_engine<kdfs::argon2id>,
                                                needs_library<Backend> {
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::argon2id is not in this backend. Name one of: "
                  "backends::sodium, backends::openssl, backends::botan.");
};

/**
 The narrower limits of an engine of `kbkdf`, `sskdf` or `x963kdf` (`kdf_standards.hpp`), within
 the standard's: the public functions read them after the standard's guards and answer a longer
 input with `error::unsupported_by_backend` (ruling R41). The defaults are no limit.
*/
struct kdf_standard_limits {
    /** The longest key (`kbkdf`) or shared secret (`sskdf`, `x963kdf`), in bytes. */
    std::uint64_t max_key = no_limit;
    /** The longest fixed or shared info (`sskdf`, `x963kdf`), in bytes. */
    std::uint64_t max_info = no_limit;
    /** The longest output, in bytes. */
    std::uint64_t max_output = no_limit;
};

/**
 SP 800-108's KBKDF in counter mode over an hmac on a backend, behind `kbkdf`, which the
 backend's header specialises for each hmac it has (`backends::openssl`, `backends::botan`). The
 primary template is reached by every other backend, and by `kbkdf`'s default, which has none
 (design D34); it refuses at compile time, and its members exist so that the refusal is the only
 error.

 A specialisation has a constant and a static member function, called by `kbkdf` only after every
 guard of SP 800-108 and every limit of `limits` has passed, and, where it declares one, a
 `constexpr` `accepts`, whose false is `unsupported_by_backend` (a fixed input the backend cannot
 write):

 @code
 static constexpr kdf_standard_limits limits{...};
 static constexpr bool accepts(kbkdf_options const& algorithm_options) noexcept;  // optional
 // K_OUT, output_bytes.size() bytes, from K_IN, key_bytes, and the fixed input algorithm_options
 // states.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> key_bytes,
                                           kbkdf_options const& algorithm_options) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could not
 allocate; `kbkdf` then zeroes the output.

 @tparam Backend A backend of `backends`, or `no_default`. @tparam Hmac A Boost.Hash2 hmac.
*/
template <class Backend, class Hmac>
struct kbkdf_engine : needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::kbkdf_hmac has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::kbkdf_hmac is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");

    /** Never read: the refusal has stopped the build. */
    static constexpr kdf_standard_limits limits{};

    /** Never called: the refusal has stopped the build. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*key_bytes*/,
        kbkdf_options const& /*algorithm_options*/) noexcept {
        return error::backend_failure;
    }
};

/**
 The members a refused engine of `sskdf` or `x963kdf` gives, so that its refusal is the only error
 of the call.
*/
struct refused_digest_kdf_engine {
    /** Never read. */
    static constexpr kdf_standard_limits limits{};

    /** Never called. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*secret_bytes*/,
        std::span<std::uint8_t const> /*fixed_or_shared_info*/) noexcept {
        return error::backend_failure;
    }
};

/**
 SP 800-56C's one-step KDF over a digest (its hash form) on a backend, behind `sskdf`, which the
 backend's header specialises for the digests it has (`backends::openssl`, `backends::botan`). The
 primary template refuses every other backend, and `sskdf`'s default, which has none (design D34).

 A specialisation has a constant and a static member function, called by `sskdf` only after every
 guard of SP 800-56C and every limit of `limits` has passed:

 @code
 static constexpr kdf_standard_limits limits{...};
 // output_bytes.size() bytes: H(counter || Z || FixedInfo) for counter 1, 2, ..., concatenated.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> secret_bytes,
                                           std::span<std::uint8_t const> fixed_info) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory`; `sskdf` then zeroes the
 output.

 @tparam Backend A backend of `backends`, or `no_default`. @tparam Digest A tag of `digests`.
*/
template <class Backend, class Digest>
struct sskdf_engine : refused_digest_kdf_engine, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::sskdf has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::sskdf is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");
};

/**
 ANSI X9.63's KDF over a digest on a backend, behind `x963kdf`, as @ref sskdf_engine is behind
 `sskdf`: the counter follows the shared secret, H(Z || counter || SharedInfo).

 @code
 static constexpr kdf_standard_limits limits{...};
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> secret_bytes,
                                           std::span<std::uint8_t const> shared_info) noexcept;
 @endcode

 @tparam Backend A backend of `backends`, or `no_default`. @tparam Digest A tag of `digests`.
*/
template <class Backend, class Digest>
struct x963kdf_engine : refused_digest_kdf_engine, needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::x963kdf has no default backend. Name one of: "
                  "backends::openssl, backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::x963kdf is not in this backend. Name one of: "
                  "backends::openssl, backends::botan.");
};

/**
 bcrypt on a backend (OpenBSD's password hash, as its modular crypt string), behind `bcrypt` and
 `bcrypt_verify` (`bcrypt.hpp`), which the backend's header specialises (`backends::botan` alone).
 The primary template is reached by every other backend, and by the default of `kdfs::bcrypt`,
 which has none (design D34); it refuses at compile time, and its members exist so that the
 refusal is the only error.

 A specialisation has a constant and two static member functions, called by `bcrypt.hpp` only after
 every guard of its function has passed, and each a cost within `max_cost`:

 @code
 // The highest cost the backend computes; a higher one, within bcrypt's 31, is
 // unsupported_by_backend.
 static constexpr std::uint32_t max_cost = ...;
 // The 60 characters of password_bytes' bcrypt under the 16-byte salt_bytes, of bcrypt_cost (4 to
 // max_cost) and version_character ('a', 'b' or 'y'): the password of at most 72 bytes, without a
 // zero byte.
 static boost::system::result<void> generate(std::span<char> output_characters,
                                             std::span<std::uint8_t const> password_bytes,
                                             std::span<std::uint8_t const> salt_bytes,
                                             std::uint32_t bcrypt_cost,
                                             char version_character) noexcept;
 // Whether password_bytes gives encoded_hash, 60 characters of bcrypt's form, compared in constant
 // time.
 static boost::system::result<bool> verify(std::span<std::uint8_t const> password_bytes,
                                           std::string_view encoded_hash) noexcept;
 @endcode

 A failure is `error::backend_failure`, or `errc::not_enough_memory` when the library could not
 allocate; `bcrypt` then zeroes the output.

 @tparam Backend A backend of `backends`, or `no_default`.
*/
template <class Backend>
struct bcrypt_engine : needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::bcrypt has no default backend. Name one of: "
                  "backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::bcrypt is not in this backend. Name one of: "
                  "backends::botan.");

    /** Never read: the refusal has stopped the build. */
    static constexpr std::uint32_t max_cost = 0;

    /** Never called: the refusal has stopped the build. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> generate(
        std::span<char> /*output_characters*/, std::span<std::uint8_t const> /*password_bytes*/,
        std::span<std::uint8_t const> /*salt_bytes*/, std::uint32_t /*bcrypt_cost*/,
        char /*version_character*/) noexcept {
        return error::backend_failure;
    }

    /** Never called: the refusal has stopped the build. @return backend_failure. */
    [[nodiscard]] static boost::system::result<bool> verify(
        std::span<std::uint8_t const> /*password_bytes*/,
        std::string_view /*encoded_hash*/) noexcept {
        return error::backend_failure;
    }
};

/**
 OpenBSD's bcrypt_pbkdf on a backend, behind `bcrypt_pbkdf` (`bcrypt.hpp`), which the backend's
 header specialises (`backends::botan` alone), as @ref bcrypt_engine is. A specialisation's
 `derive` is called only after every guard of `bcrypt_pbkdf` (OpenBSD's limits) has passed:

 @code
 // output_bytes.size() bytes (1 to 1,024) from password_bytes (1 byte or more) and salt_bytes (1 to
 // 1,048,576 bytes), by round_count (1 or more) rounds of bcrypt's hash.
 static boost::system::result<void> derive(std::span<std::uint8_t> output_bytes,
                                           std::span<std::uint8_t const> password_bytes,
                                           std::span<std::uint8_t const> salt_bytes,
                                           std::uint32_t round_count) noexcept;
 @endcode

 @tparam Backend A backend of `backends`, or `no_default`.
*/
template <class Backend>
struct bcrypt_pbkdf_engine : needs_library<Backend> {
    static_assert(!std::is_same_v<Backend, no_default>,
                  "webcpp::hash: kdfs::bcrypt_pbkdf has no default backend. Name one of: "
                  "backends::botan.");
    static_assert(refused_elsewhere_v<Backend>,
                  "webcpp::hash: kdfs::bcrypt_pbkdf is not in this backend. Name one of: "
                  "backends::botan.");

    /** Never called: the refusal has stopped the build. @return backend_failure. */
    [[nodiscard]] static boost::system::result<void> derive(
        std::span<std::uint8_t> /*output_bytes*/, std::span<std::uint8_t const> /*password_bytes*/,
        std::span<std::uint8_t const> /*salt_bytes*/, std::uint32_t /*round_count*/) noexcept {
        return error::backend_failure;
    }
};

}  // namespace webcpp::hash::detail

#endif  // WEBCPP_HASH_DETAIL_ENGINES_HPP
