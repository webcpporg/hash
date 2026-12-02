// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// checksums::double_sha256 (design D1, D4): the first 4 bytes of SHA-256 of SHA-256 of the payload,
// for the empty payload, for the Bitcoin wiki's "Technical background of version 1 Bitcoin
// addresses" example and for "hello"; a payload of every length around SHA-256's block (a block
// boundary changes which padding the hasher writes) against two applications of the algorithm
// itself; no allocation (operator new and, where the target counts it, the C library's);
// secure::timing_guard entered, through secure's seam, and no byte of the output changed by it;
// and every digest and hasher state erased, through secure's wipe record. This translation unit
// includes no codecs header (the checksum needs none; checksums_codecs_test.cpp checks the shape).

#include "support/timing_seam.hpp"

#include <webcpp/hash/checksums.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/hash2/sha2.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/counting.hpp"
#include "support/hex.hpp"
#include "support/wipe_record.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifndef WEBCPP_SECURE_TEST_WIPE_RECORD
#error "checksums_test is built with WEBCPP_SECURE_TEST_WIPE_RECORD (test/Jamfile)"
#endif

namespace {

namespace test = webcpp::test;
using webcpp::hash::checksums::double_sha256;

std::array<std::uint8_t, 4> checksum_of(std::span<std::uint8_t const> payload_bytes) {
    std::array<std::uint8_t, 4> checksum{};
    double_sha256::compute(payload_bytes, checksum);
    return checksum;
}

std::string hex_of(std::span<std::uint8_t const> payload_bytes) {
    auto const checksum = checksum_of(payload_bytes);
    return test::to_hex(checksum);
}

std::span<std::uint8_t const> bytes_of(std::string_view text) {
    return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
}

void known_values() {
    BOOST_TEST_EQ(double_sha256::size, 4U);
    BOOST_TEST_EQ(hex_of({}), "5df6e0e2");
    auto const wiki = test::from_hex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    BOOST_TEST_EQ(hex_of(wiki), "c7f18fe8");
    BOOST_TEST_EQ(hex_of(bytes_of("hello")), "9595c9df");
}

// The same by two applications of Boost.Hash2's SHA-256, over every length up to three blocks.
void every_length() {
    std::vector<std::uint8_t> payload_bytes;
    for (std::size_t length = 0; length <= 200; ++length) {
        boost::hash2::sha2_256 first_hasher;
        first_hasher.update(payload_bytes.data(), payload_bytes.size());
        auto const first_digest = first_hasher.result();
        boost::hash2::sha2_256 second_hasher;
        second_hasher.update(first_digest.data(), first_digest.size());
        auto const second_digest = second_hasher.result();
        auto const checksum = checksum_of(payload_bytes);
        bool const equal = std::equal(checksum.begin(), checksum.end(), second_digest.data());
        if (!BOOST_TEST(equal)) {
            std::cerr << "  length " << length << '\n';
        }
        payload_bytes.push_back(static_cast<std::uint8_t>((length * 7U) + 3U));
    }
}

void allocates_nothing() {
    auto const payload_bytes = test::from_hex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    std::array<std::uint8_t, 4> checksum{};
    std::size_t const before = test::allocations();
    double_sha256::compute(payload_bytes, checksum);
    BOOST_TEST_EQ(test::allocations(), before);
    // The counter moves where it counts, so that the zero above says something.
    std::size_t const moved_before = test::allocations();
    ::operator delete(::operator new(16));
    BOOST_TEST_GT(test::allocations(), moved_before);
}

void enters_its_guard() {
    auto const payload_bytes = test::from_hex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    std::array<std::uint8_t, 4> checksum{};
    test::require_enters("webcpp::hash::checksums::double_sha256::compute",
                         [&] { double_sha256::compute(payload_bytes, checksum); });
    BOOST_TEST_EQ(test::to_hex(checksum), "c7f18fe8");
    // The guard is the one guard: a call enters exactly one.
    std::size_t const before = test::timing_all_entries;
    double_sha256::compute(payload_bytes, checksum);
    BOOST_TEST_EQ(test::timing_all_entries, before + 1);
}

// Each digest and each hasher's state is erased: the two hashers' states (the size of Hash2's
// SHA-256 object), then the two digests (32 bytes each), every byte zero afterwards.
void wipes_every_digest() {
    auto const payload_bytes = test::from_hex("00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    std::array<std::uint8_t, 4> checksum{};
    test::clear_wipes();
    double_sha256::compute(payload_bytes, checksum);
    std::vector<std::size_t> const sizes = test::wiped_sizes();
    std::size_t const state_size = sizeof(boost::hash2::sha2_256);
    std::vector<std::size_t> const expected{state_size, state_size, 32, 32};
    BOOST_TEST_ALL_EQ(sizes.begin(), sizes.end(), expected.begin(), expected.end());
    BOOST_TEST_EQ(test::to_hex(checksum), "c7f18fe8");
}

}  // namespace

int main() {
    known_values();
    every_length();
    allocates_nothing();
    enters_its_guard();
    wipes_every_digest();
    return webcpp::test::exit_status(boost::report_errors());
}
