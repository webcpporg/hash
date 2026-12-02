// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Checksums that other libraries' formats append to a payload. `checksums::double_sha256` is the
 checksum of Bitcoin's Base58Check: the first 4 bytes of SHA-256 applied twice. It has the shape of
 webcpp::codecs' `formats::base58_checksum` (a `size` and a `compute`), and this header includes no
 codecs header: a program builds its own base58 instance with it, another bound or another
 alphabet:

 @code
 using long_base58_with_checksum = webcpp::codecs::formats::basic_base58<
     1024, webcpp::codecs::formats::bitcoin_alphabet, webcpp::hash::checksums::double_sha256>;
 @endcode

 The format with Bitcoin's alphabet and 100 bytes is `<webcpp/hash/base58_with_checksum.hpp>`.

 @see "Digests", in the guide.
*/
#ifndef WEBCPP_HASH_CHECKSUMS_HPP
#define WEBCPP_HASH_CHECKSUMS_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/hash2/sha2.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::hash::checksums {

/**
 The checksum of Base58Check: the first 4 bytes of SHA-256 of SHA-256 of the payload.

 It runs on secrets (a WIF key's payload is one), so it is constant time: Boost.Hash2's SHA-256 is
 a fixed sequence of 32-bit operations with no branch on the data and no table indexed by it, with
 no backend and no failure, on every target. `compute` holds `secure::timing_guard` and wipes both
 digests and both hashers' states.
*/
struct double_sha256 {
    /** The checksum's bytes. */
    static constexpr std::size_t size = 4;

    /**
     Writes the first 4 bytes of SHA-256 of SHA-256 of `payload_bytes` to `checksum_bytes`.

     @param payload_bytes The payload, which may be secret.
     @param checksum_bytes The checksum.
    */
    static void compute(std::span<std::uint8_t const> payload_bytes,
                        std::span<std::uint8_t, size> checksum_bytes) noexcept {
        secure::timing_guard const timing_scope;
        boost::hash2::sha2_256 first_hasher;
        first_hasher.update(payload_bytes.data(), payload_bytes.size());
        auto first_digest = first_hasher.result();
        boost::hash2::sha2_256 second_hasher;
        second_hasher.update(first_digest.data(), first_digest.size());
        auto second_digest = second_hasher.result();
        for (std::size_t byte_index = 0; byte_index < size; ++byte_index) {
            checksum_bytes[byte_index] = second_digest.data()[byte_index];
        }
        secure::erase_secret(std::span(&first_hasher, 1));
        secure::erase_secret(std::span(&second_hasher, 1));
        secure::erase_secret(std::span(&first_digest, 1));
        secure::erase_secret(std::span(&second_digest, 1));
    }
};

}  // namespace webcpp::hash::checksums

#endif  // WEBCPP_HASH_CHECKSUMS_HPP
