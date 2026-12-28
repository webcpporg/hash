// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <array>
#include <boost/core/lightweight_test.hpp>
#include <cstdint>
#include <span>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include "support/mock_backend.hpp"

namespace {
struct checked_pieces {};
}  // namespace

namespace webcpp::hash::detail {
// Enforce the pointer precondition of memcpy even in a build without UBSan.
template <>
struct digest_engine<::checked_pieces, digests::sha2_256>
    : digest_engine<test::mock, digests::sha2_256> {
    static boost::system::result<void> update(state& hashed,
                                              std::span<std::uint8_t const> input) noexcept {
        if (input.data() == nullptr) {
            return error::backend_failure;
        }
        return digest_engine<test::mock, digests::sha2_256>::update(hashed, input);
    }
};
}  // namespace webcpp::hash::detail

namespace {
namespace t = webcpp::hash::trees;
using byte_array = std::array<std::uint8_t, 32>;

struct pairs {
    using commitment_type = byte_array;

    static boost::system::result<byte_array> leaf(t::position /*node_position*/,
                                                  byte_array const& a) {
        return a;
    }

    static boost::system::result<byte_array> parent(t::position /*node_position*/,
                                                    byte_array const& a, byte_array const& b) {
        return t::hash_pieces<webcpp::hash::digests::sha2_256, 32>({a, b});
    }

    static boost::system::result<byte_array> unpaired(t::position /*node_position*/,
                                                      byte_array const& a) {
        return a;
    }

    static boost::system::result<byte_array> empty_root() { return byte_array{}; }
};

void engine_failures() {
    namespace h = webcpp::hash;
    namespace test = webcpp::test;
    byte_array const part{};
    for (auto const knob :
         {&test::mock_knobs::init, &test::mock_knobs::update, &test::mock_knobs::finish}) {
        test::mock_reset();
        test::mock_control.*knob = h::error::backend_failure;
        auto const failure = t::hash_pieces<h::digests::sha2_256, 32, test::mock>({part, part});
        BOOST_TEST(failure.error() == h::error::backend_failure);
        BOOST_TEST_EQ(test::mock_control.live, 0);
        BOOST_TEST_EQ(test::mock_control.violations, 0);
    }
    test::mock_reset();
}

// GEN-046, MLS-007. A blank node has a nonempty header and a missing body.
void empty_pieces() {
    namespace test = webcpp::test;
    using tag = webcpp::hash::digests::sha2_256;
    std::array<std::uint8_t, 1> const first{1};
    std::array<std::uint8_t, 2> const last{2, 3};
    std::array<std::uint8_t, 3> const joined{1, 2, 3};
    std::span<std::uint8_t const> const blank{};
    test::mock_reset();
    auto const checked =
        t::hash_pieces<tag, 32, checked_pieces>({blank, first, blank, last, blank});
    BOOST_TEST(checked && checked->front() == 6);
    BOOST_TEST_EQ(test::mock_control.updates, 5);
    test::mock_reset();
    auto const empty = t::hash_pieces<tag, 32, checked_pieces>({});
    BOOST_TEST(empty && empty->front() == 0);
    BOOST_TEST_EQ(test::mock_control.updates, 0);
    test::mock_reset();
    auto const actual = t::hash_pieces<tag, 32>({blank, first, blank, last, blank});
    auto const expected = t::hash_pieces<tag, 32>({joined});
    BOOST_TEST(actual && expected && *actual == *expected);
}
}  // namespace

int main() {
    engine_failures();
    empty_pieces();
    pairs p;
    t::basic_frontier<byte_array, 2> f;
    std::array<byte_array, 2> const leaves{};
    auto const v = t::compute_root(leaves, p, f);
    BOOST_TEST(v && v->front() == 0xf5);
    BOOST_TEST_EQ(f.size(), 2U);
    return boost::report_errors();
}
