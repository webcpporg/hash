// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Build both the bridge and this test with the same timing and wipe instrumentation.
#include "support/timing_seam.hpp"
#include "support/wipe_record.hpp"

#include <webcpp/hash/backends/bitcoin_crypto.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>

namespace {
namespace wh = webcpp::hash;
namespace recorder = webcpp::test;
using provider = wh::backends::bitcoin_crypto;
using bytes = std::span<std::uint8_t const>;

template <class Tag, std::size_t Width, std::size_t Storage>
void mac_guard() {
    std::array<std::uint8_t, 16> key{};
    std::array<std::uint8_t, Width> result{};
    auto const before = recorder::timing_entries;
    recorder::clear_wipes();
    BOOST_TEST((wh::mac<Tag, provider>(result, key, key).has_value()));
    auto sizes = recorder::wiped_sizes();
    BOOST_TEST_EQ(recorder::timing_entries, before + 1);
    BOOST_TEST(std::ranges::count(sizes, Width) >= 1);
    BOOST_TEST(std::ranges::count(sizes, Storage) >= 1);
    auto const old = result;
    BOOST_TEST((!wh::mac<Tag, provider>(std::span(result).first(1), key, key)));
    BOOST_TEST(result == old);
    BOOST_TEST_EQ(recorder::timing_entries, before + 2);
}

template <class Hmac, std::size_t Width, std::size_t Storage>
void kdf_guard() {
    std::array<std::uint8_t, 17> data{};
    std::array<bytes, 2> const pieces{data, data};
    std::array<std::uint8_t, Width + 1> result{};
    auto const before = recorder::timing_entries;
    recorder::clear_wipes();
    BOOST_TEST((wh::hkdf<Hmac, provider>(result, data, pieces, pieces).has_value()));
    auto sizes = recorder::wiped_sizes();
    BOOST_TEST_EQ(recorder::timing_entries, before + 1);
    // Three HMACs, one retained PRK and the expansion block.
    BOOST_TEST(std::ranges::count(sizes, Storage) >= 3);
    BOOST_TEST(std::ranges::count(sizes, Width) >= 2);
    BOOST_TEST((wh::hkdf<Hmac, provider>(result, data, data, data).has_value()));
    BOOST_TEST_EQ(recorder::timing_entries, before + 2);
    recorder::clear_wipes();
}
}  // namespace

int main() {
    mac_guard<wh::macs::hmac<wh::digests::sha2_256>, 32, 208>();
    mac_guard<wh::macs::hmac<wh::digests::sha2_512>, 64, 400>();
    mac_guard<wh::macs::siphash_2_4, 8, 48>();
    kdf_guard<wh::hmac_sha2_256, 32, 208>();
    kdf_guard<wh::hmac_sha2_512, 64, 400>();
    auto const before = recorder::timing_entries;
    std::array<std::uint8_t, 32> output{};
    BOOST_TEST((wh::digest_of<wh::digests::sha2_256, provider>(output, bytes{}).has_value()));
    BOOST_TEST_EQ(recorder::timing_entries, before);
    recorder::clear_wipes();
    return boost::report_errors();
}
