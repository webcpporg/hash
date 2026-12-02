// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Base58Check, as Bitcoin writes addresses, WIF keys and BIP-32 keys: base58 in Bitcoin's alphabet
 of a payload of at most 100 bytes followed by the first 4 bytes of its double SHA-256, a format
 registered into webcpp::codecs. This is the one header of webcpp::hash that includes codecs, and
 the target `/webcpp/hash//base58_with_checksum` brings it:

 @code
 // exe app : app.cpp /webcpp/hash//base58_with_checksum ;
 auto text = webcpp::codecs::encode(webcpp::hash::formats::base58_with_checksum, payload);
 auto key = webcpp::codecs::decode<webcpp::codecs::secret_bytes<100>>(
     webcpp::hash::formats::base58_with_checksum, wif_text);
 @endcode

 The payload carries a version byte and the rest of the address or key: the format gives the
 payload, the program reads it. A decode with no secret token gives a public result: decode a WIF
 key with `codecs::tokens::secret` or into a `codecs::secret_bytes`.

 @see "Digests", in the guide.
*/
#ifndef WEBCPP_HASH_BASE58_WITH_CHECKSUM_HPP
#define WEBCPP_HASH_BASE58_WITH_CHECKSUM_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/checksums.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>

namespace webcpp::hash::formats {

/**
 The type of `base58_with_checksum`: `codecs::formats::basic_base58` of 100 bytes, Bitcoin's
 alphabet and the checksum `checksums::double_sha256`.
*/
using base58_with_checksum_t =
    codecs::formats::basic_base58<100, codecs::formats::bitcoin_alphabet, checksums::double_sha256>;

/** Base58Check: Bitcoin's addresses, WIF keys and BIP-32 keys, a payload of up to 100 bytes. */
inline constexpr base58_with_checksum_t base58_with_checksum{};

}  // namespace webcpp::hash::formats

#endif  // WEBCPP_HASH_BASE58_WITH_CHECKSUM_HPP
