// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include <webcpp/hash/trees/hash_tree.hpp>

#include "trees_profiles.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>

namespace trees = webcpp::hash::trees;
using digest = example::hash_bytes;
using slot = trees::node_slot<digest>;

int main() {
    // Seven external slots hold the four leaves and all three parents.
    std::array<slot, 7> memory{};
    trees::basic_hash_tree<digest, std::span<slot>> tree(4, memory, trees::layout::inorder);
    example::torrent policy;
    for (std::uint8_t i = 0; i < 4; ++i) {
        if (!trees::update_leaf(tree, i, digest{i}, policy)) {
            return 1;
        }
    }
    if (!trees::recompute_dirty(tree, policy)) {
        return 1;
    }

    auto const view = tree.view();
    std::cout << std::ranges::size(view.leaves()) << " leaves, " << view.nodes().size()
              << " slots\n";
    std::cout << "level sizes";
    for (auto level : view.shape().levels()) {
        std::cout << ' ' << std::ranges::size(level);
    }
    std::cout << "\nright subtree (in-order indices)";
    for (auto const pos : view.shape().subtree({.height = 1, .offset = 1})) {
        if (!view.at(pos)) {
            return 1;
        }
        std::cout << ' ' << view.shape().in_order(pos);
    }
    std::cout << '\n';
}

// end::example[]
