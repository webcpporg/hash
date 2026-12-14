// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_HASH_DETAIL_BITCOIN_CRYPTO_BRIDGE_HPP
#define WEBCPP_HASH_DETAIL_BITCOIN_CRYPTO_BRIDGE_HPP

// ABI boundary shared with a separately built bridge. No exception-dependent
// WebCpp or Boost definitions cross this boundary.
#include <cstddef>
#include <cstdint>

#include <webcpp/hash/detail/canary.h>

namespace webcpp::hash::detail::btc {
/** Checks the Core pin and dispatch owner at link time. */
extern "C" void WEBCPP_HASH_DETAIL_BITCOIN_CANARY() noexcept;

// One private initializer for the digest engines, MuHash and Merkle reduction.
/** Initializes SHA-256 dispatch exactly once. */
[[nodiscard]] bool prepare_sha256() noexcept;

/** Primitive bound by an operation table. */
enum class algorithm : std::uint8_t {
    /** SHA-1. */
    sha1,
    /** SHA-256. */
    sha256,
    /** SHA-512. */
    sha512,
    /** SHA3-256. */
    sha3,
    /** RIPEMD-160. */
    ripemd,
    /** HMAC-SHA-256. */
    hmac256,
    /** HMAC-SHA-512. */
    hmac512,
    /** SipHash-2-4. */
    sip24,
};

/** Returns the inline storage size in bytes. */
constexpr std::size_t capacity(algorithm id_value) noexcept {
    switch (id_value) {
        case algorithm::sha1:
        case algorithm::ripemd: return 96;
        case algorithm::sha256: return 104;
        case algorithm::sha512: return 200;
        case algorithm::sha3: return 216;
        case algorithm::hmac256: return 208;
        case algorithm::hmac512: return 400;
        case algorithm::sip24: return 48;
    }
    return 0;
}

/** Private versioned bridge for one primitive. */
struct operations {
    /** Constructs a state in caller storage. */
    bool (*start)(void*, std::uint8_t const*, std::size_t) noexcept;
    /** Adds bytes to an initialized state. */
    void (*append)(void*, std::uint8_t const*, std::size_t) noexcept;
    /** Writes the full result. */
    void (*finish)(void*, std::uint8_t*) noexcept;
};

// Each algorithm has its own entry so the linker can discard unused algorithms.
extern "C" {
/** Operations for SHA-1. */
extern operations const webcpp_hash_btc_v1_sha1;
/** Operations for SHA-256. */
extern operations const webcpp_hash_btc_v1_sha256;
/** Operations for SHA-512. */
extern operations const webcpp_hash_btc_v1_sha512;
/** Operations for SHA3-256. */
extern operations const webcpp_hash_btc_v1_sha3;
/** Operations for RIPEMD-160. */
extern operations const webcpp_hash_btc_v1_ripemd;
/** Operations for HMAC-SHA-256. */
extern operations const webcpp_hash_btc_v1_hmac256;
/** Operations for HMAC-SHA-512. */
extern operations const webcpp_hash_btc_v1_hmac512;
/** Operations for SipHash-2-4. */
extern operations const webcpp_hash_btc_v1_sip24;
}

/** Selects one table without retaining unrelated algorithms. */
template <algorithm Id>
constexpr operations const& provider() noexcept {
    if constexpr (Id == algorithm::sha1) {
        return webcpp_hash_btc_v1_sha1;
    }
    if constexpr (Id == algorithm::sha256) {
        return webcpp_hash_btc_v1_sha256;
    }
    if constexpr (Id == algorithm::sha512) {
        return webcpp_hash_btc_v1_sha512;
    }
    if constexpr (Id == algorithm::sha3) {
        return webcpp_hash_btc_v1_sha3;
    }
    if constexpr (Id == algorithm::ripemd) {
        return webcpp_hash_btc_v1_ripemd;
    }
    if constexpr (Id == algorithm::hmac256) {
        return webcpp_hash_btc_v1_hmac256;
    }
    if constexpr (Id == algorithm::hmac512) {
        return webcpp_hash_btc_v1_hmac512;
    }
    if constexpr (Id == algorithm::sip24) {
        return webcpp_hash_btc_v1_sip24;
    }
}
}  // namespace webcpp::hash::detail::btc
#endif
