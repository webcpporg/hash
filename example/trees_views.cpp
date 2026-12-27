// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include <webcpp/hash/trees/hash_tree.hpp>

#include "trees_profiles.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <ranges>

namespace trees = webcpp::hash::trees;
using digest = example::hash_bytes;
using slot = trees::node_slot<digest>;

int main() {
    trees::basic_hash_tree<digest, std::array<slot, 7>> tree(4);
    example::torrent policy;
    // Read clean leaves even while the parent hashes are pending.
    for (std::uint8_t i : {1, 3}) {
        if (!trees::update_leaf(tree, i, digest{i}, policy)) {
            return 1;
        }
    }
    auto const view = tree.view();
    auto ready = view.leaves() |
                 std::views::filter([](slot const& s) { return s.value && !s.dirty; }) |
                 std::views::transform(
                     [](slot const& s) { return static_cast<unsigned>(s.value->front()); });
    std::cout << "first bytes";
    std::ranges::for_each(ready, [](unsigned byte) { std::cout << ' ' << byte; });

    // Topology describes all positions, including absent leaves.
    auto shape = view.shape();
    auto const print_index = [&](trees::position pos) { std::cout << ' ' << shape.in_order(pos); };
    std::cout << "\nancestors of leaf 3";
    std::ranges::for_each(shape.ancestors({.height = 0, .offset = 3}), print_index);
    std::cout << "\npostorder";
    std::ranges::for_each(shape.postorder(), print_index);
    std::cout << '\n';
}

// end::example[]
