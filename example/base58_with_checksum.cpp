// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Base58Check, as a domain library such as webcpp::bitcoin would use it: the address of the
// Bitcoin wiki's "Technical background of version 1 Bitcoin addresses" (version byte 0 and the
// 20 bytes of a hash160, 1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs) written from its payload, and a
// compressed WIF key of Bitcoin Core's key_io_valid.json
// (L5nJeqKmpHp4P7F8ZYyjwc5a7P4d8EabuGAzfGJk7yC1BJyzNaEd, whose key is ff778740...b843f8) read into
// a secret result: version byte 0x80, the 32 bytes of the key and 0x01 for a compressed public
// key, 34 bytes. Both agree with Bitcoin Core's test vectors and with Python's hashlib.sha256
// over the payload.

// tag::example[]
#include "hex.hpp"

#include <webcpp/hash/base58_with_checksum.hpp>
#include <webcpp/secure/constant_time_equal.hpp>

#include <cstdint>
#include <iostream>
#include <string>

int main() {
    namespace codecs = webcpp::codecs;
    auto const& format = webcpp::hash::formats::base58_with_checksum;

    // An address: the version byte 0 and a hash160, then the checksum is appended.
    auto const payload = example::from_hex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    auto const address = codecs::encode(format, payload);
    if (!address) {
        std::cerr << address.error().message() << '\n';
        return 1;
    }
    std::cout << "address " << address.value() << '\n';

    // A WIF key is a secret: the in-place form, a codecs::secret_bytes, holds it in the result
    // itself (no heap) and wipes it when destroyed. Decoding it with codecs::tokens::secret
    // gives a heap vector of the same secret kind.
    std::string const wif = "L5nJeqKmpHp4P7F8ZYyjwc5a7P4d8EabuGAzfGJk7yC1BJyzNaEd";
    auto const key = codecs::decode<codecs::secret_bytes<100>>(format, wif);
    if (!key) {
        std::cerr << key.error().message() << '\n';
        return 1;
    }
    auto const bytes = key.value().view();
    std::cout << "wif payload " << bytes.size() << " bytes, version "
              << example::hex(bytes.first(1)) << ", compressed flag " << example::hex(bytes.last(1))
              << '\n';

    // One character changed is a mistyped key, never another key.
    std::string typo = wif;
    typo[10] = typo[10] == '2' ? '3' : '2';
    auto const refused = codecs::decode<codecs::secret_bytes<100>>(format, typo);
    std::cout << "typo " << (refused ? "accepted" : refused.error().message()) << '\n';

    // The key is compared in place, in constant time, never copied into a text of its own.
    auto const expected_key =
        example::from_hex("ff778740f88ddcf102aeb81daee289c044c4a4571c4b6f287400f4b8e0b843f8");
    if (address.value() != "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs" || bytes.size() != 34 ||
        !webcpp::secure::constant_time_equal(bytes.subspan(1, 32), expected_key) || refused) {
        return 1;
    }
}

// end::example[]
