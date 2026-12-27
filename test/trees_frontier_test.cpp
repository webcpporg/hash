// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <array>
#include <boost/core/lightweight_test.hpp>
#include <cstdint>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include "support/mock_backend.hpp"

namespace {
namespace t = webcpp::hash::trees;
using byte_array = std::array<std::uint8_t, 32>;

struct pairs {
    using commitment_type = byte_array;

    boost::system::result<byte_array> leaf(t::position, byte_array const& a) { return a; }

    boost::system::result<byte_array> parent(t::position, byte_array const& a,
                                             byte_array const& b) {
        return t::hash_pieces<webcpp::hash::digests::sha2_256, 32>({a, b});
    }

    boost::system::result<byte_array> unpaired(t::position, byte_array const& a) { return a; }

    boost::system::result<byte_array> empty_root() { return byte_array{}; }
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
}  // namespace

int main() {
    engine_failures();
    pairs p;
    t::basic_frontier<byte_array, 2> f;
    auto v = t::compute_root(std::array<byte_array, 2>{}, p, f);
    BOOST_TEST(v && v->front() == 0xf5);
    BOOST_TEST_EQ(f.size(), 2U);
    return boost::report_errors();
}
