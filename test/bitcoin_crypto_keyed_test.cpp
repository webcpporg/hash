// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/bitcoin_crypto.hpp"

#include <webcpp/hash/backends/bitcoin_crypto.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/mac.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <numeric>
#include <span>
#include <string_view>

namespace {
namespace hash = webcpp::hash;
using backend = hash::backends::bitcoin_crypto;
using oracle = hash::backends::hash2;
using byte = std::uint8_t;
using bytes = std::span<byte const>;

void require_keyed(bool ok, char const* message) {
    if (!ok) {
        static_cast<void>(std::fprintf(stderr, "Keyed test failed: %s\n", message));
        std::exit(1);
    }
}

bool matches_hex(bytes data, std::string_view expected) {
    constexpr std::string_view digits = "0123456789abcdef";
    if (expected.size() != data.size() * 2) {
        return false;
    }
    for (auto const value : data) {
        if (expected[0] != digits[value >> 4U] || expected[1] != digits[value & 15U]) {
            return false;
        }
        expected.remove_prefix(2);
    }
    return true;
}

template <class Digest, std::size_t Size>
void check_hmac(std::string_view expected) {
    using algorithm = hash::macs::hmac<Digest>;
    static_assert(hash::backend_has_v<backend, algorithm, void>);

    // Scenario: Given RFC 4231 case 1, the full tag and every supported prefix agree.
    std::array<byte, 20> key{};
    key.fill(0x0b);
    constexpr std::array<byte, 8> input{'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
    std::array<byte, Size + 1> tag{};
    for (std::size_t n = 9; n <= Size + 1; ++n) {
        tag.fill(0xa5);
        auto const output = std::span(tag).first(n);
        auto const result = hash::mac<algorithm, backend>(output, key, input);
        if (n == 9 || n > Size) {
            require_keyed(!result && result.error() == hash::error::invalid_output_size,
                          "HMAC output size");
        } else {
            require_keyed(result && matches_hex(output, expected.substr(0, 2 * n)), "RFC 4231");
        }
        auto const untouched = bytes(tag).subspan(result ? n : 0);
        require_keyed(std::ranges::all_of(untouched, [](byte b) { return b == 0xa5; }),
                      "HMAC guard and write boundary");
    }

    // When the key crosses the HMAC block boundary, compare both key paths with Hash2.
    std::array<byte, (2 * Size) + 1> long_key{};
    std::iota(long_key.begin(), long_key.end(), byte{1});
    for (bytes const secret : {bytes{}, bytes(long_key).first(2 * Size), bytes(long_key)}) {
        std::array<byte, Size> actual{};
        std::array<byte, Size> reference{};
        require_keyed(hash::mac<algorithm, backend>(actual, secret, bytes{}) &&
                          hash::mac<algorithm, oracle>(reference, secret, bytes{}) &&
                          actual == reference,
                      "HMAC empty input and key boundaries");
    }
}

void check_siphash() {
    using algorithm = hash::macs::siphash_2_4;
    static_assert(hash::backend_has_v<backend, algorithm, void>);
    static_assert(!hash::backend_has_v<backend, hash::macs::siphash_2_4x, void>);

    // Scenario: Given the reference key 00..0f, check little-endian output and length wrap.
    std::array<byte, 16> key{};
    std::iota(key.begin(), key.end(), byte{0});
    std::array<byte, 257> input{};
    std::iota(input.begin(), input.end(), byte{0});
    std::array<byte, 8> actual{};
    std::array<byte, 8> reference{};
    for (std::size_t n = 0; n <= input.size(); ++n) {
        auto const message = bytes(input).first(n);
        require_keyed(hash::mac<algorithm, backend>(actual, key, message) &&
                          hash::mac<algorithm, oracle>(reference, key, message) &&
                          actual == reference,
                      "SipHash agreement");
        if (n == 0) {
            require_keyed(matches_hex(actual, "310e0edd47db6f72"), "SipHash empty message");
        }
    }
    auto const bad = hash::mac<algorithm, backend>(actual, bytes(key).first(15), input);
    require_keyed(!bad && bad.error() == hash::error::invalid_key_size && actual == reference,
                  "SipHash key guard");
}

template <class Hmac>
void check_hkdf() {
    constexpr std::size_t size = typename Hmac::result_type().size();
    static_assert(hash::backend_has_v<backend, hash::kdfs::hkdf, Hmac>);
    static_assert(hash::backend_has_v<backend, hash::kdfs::hkdf_pieces, Hmac>);

    // Scenario: Given RFC 5869 A.1 inputs, extract and expand both whole and in pieces.
    std::array<byte, 22> material{};
    material.fill(0x0b);
    std::array<byte, 13> salt{};
    std::iota(salt.begin(), salt.end(), byte{0});
    std::array<byte, 10> info{};
    std::iota(info.begin(), info.end(), byte{0xf0});
    std::array<bytes, 3> const parts{bytes(material).first(9), bytes{}, bytes(material).subspan(9)};
    std::array<bytes, 2> const context{bytes(info).first(4), bytes(info).subspan(4)};
    auto whole = hash::hkdf_extract<Hmac, backend>(salt, material);
    auto split = hash::hkdf_extract<Hmac, backend>(salt, parts);
    auto expected = hash::hkdf_extract<Hmac, oracle>(salt, material);
    require_keyed(whole && split && expected && *whole == *expected && *split == *expected,
                  "HKDF extract agreement");
    std::array<byte, 42> reference{};
    std::array<byte, 42> combined{};
    std::array<byte, 42> expanded{};
    std::array<byte, 42> by_parts{};
    std::array<byte, 42> expanded_parts{};
    require_keyed(hash::hkdf<Hmac, oracle>(reference, salt, material, info) &&
                      hash::hkdf<Hmac, backend>(combined, salt, material, info) &&
                      hash::hkdf<Hmac, backend>(by_parts, salt, parts, context) &&
                      hash::hkdf_expand<Hmac, backend>(expanded, *whole, info) &&
                      hash::hkdf_expand<Hmac, backend>(expanded_parts, *split, context) &&
                      combined == reference && expanded == reference && by_parts == reference &&
                      expanded_parts == reference,
                  "HKDF whole and split agreement");
    if constexpr (size == 32) {
        require_keyed(matches_hex(reference,
                                  "3cb25f25faacd57a90434f64d0362f2a"
                                  "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                                  "34007208d5b887185865"),
                      "RFC 5869 A.1");
    }

    // Check the last legal counter byte and the first length needing another block.
    std::array<byte, (255 * size) + 1> longest{};
    std::array<byte, (255 * size) + 1> expected_max{};
    auto const maximum = std::span(longest).first(255 * size);
    require_keyed(hash::hkdf<Hmac, backend>(maximum, salt, parts, context) &&
                      hash::hkdf<Hmac, oracle>(std::span(expected_max).first(255 * size), salt,
                                               material, info) &&
                      longest == expected_max,
                  "HKDF 255 blocks");
    auto const excessive = hash::hkdf<Hmac, backend>(longest, salt, material, info);
    require_keyed(!excessive && excessive.error() == hash::error::invalid_output_size &&
                      longest == expected_max,
                  "HKDF excessive output guard");

    // When the context exceeds the single-buffer limit, only the pieces overload accepts it.
    std::array<byte, hash::hkdf_max_application_info_size + 1> large{};
    large.back() = 0x37;
    std::array<bytes, 3> const pieces{bytes(large).first(129), bytes{}, bytes(large).subspan(129)};
    auto const refused = hash::hkdf<Hmac, backend>(combined, salt, material, large);
    require_keyed(
        !refused && refused.error() == hash::error::input_too_long && combined == reference,
        "HKDF info guard");
    auto const short_key =
        hash::hkdf_expand<Hmac, backend>(combined, bytes(*whole).first(size - 1), pieces);
    require_keyed(
        !short_key && short_key.error() == hash::error::invalid_key_size && combined == reference,
        "HKDF expand key guard");
    std::array<byte, size + 1> multi{};
    std::array<byte, size + 1> baseline{};
    require_keyed(hash::hkdf<Hmac, backend>(multi, bytes{}, parts, pieces) &&
                      hash::hkdf<Hmac, oracle>(baseline, bytes{}, parts, pieces) &&
                      multi == baseline,
                  "HKDF long pieces and a partial second block");
}
}  // namespace

void test_keyed() {
    check_hmac<hash::digests::sha2_256, 32>(
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check_hmac<hash::digests::sha2_512, 64>(
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    check_siphash();
    check_hkdf<hash::hmac_sha2_256>();
    check_hkdf<hash::hmac_sha2_512>();
    std::puts("PASS HMAC, SipHash-2-4 and HKDF with single and fragmented inputs");
}
