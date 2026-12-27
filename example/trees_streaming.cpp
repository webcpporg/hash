// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "hex.hpp"
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/frontier.hpp>

#include <cstdint>
#include <iostream>
#include <ranges>
#include <sstream>

int main() {
    namespace trees = webcpp::hash::trees;
    trees::basic_frontier<example::bitcoin_node, 3> frontier;
    example::bitcoin policy;
    // Each record identifies a synthetic, little-endian transaction digest.
    auto const digest = [](std::uint32_t index) {
        return example::hash_bytes{static_cast<std::uint8_t>(index)};
    };
    for (auto const* fragment : {"1 2", "3", "4 5"}) {
        std::istringstream input(fragment);
        auto records = std::views::istream<std::uint32_t>(input);
        if (!trees::append_range(frontier, records, policy, digest)) {
            return 1;
        }
        auto const snapshot = frontier.root(policy);
        if (!snapshot) {
            return 1;
        }
        std::cout << frontier.size() << " records " << example::hex(snapshot->bytes) << '\n';
    }
}

// end::example[]
