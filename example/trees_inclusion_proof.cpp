// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/proof.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

namespace trees = webcpp::hash::trees;

int main() {
    using digest = example::hash_bytes;
    example::torrent policy;
    std::array<digest, 4> leaves{};
    trees::basic_hash_tree<digest, std::array<trees::node_slot<digest>, 7>> store(4);
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        leaves[i][0] = static_cast<std::uint8_t>(i + 1);
        if (!trees::update_leaf(store, i, leaves[i], policy)) {
            return 1;
        }
    }
    auto root = trees::recompute_dirty(store, policy);
    if (!root) {
        return 1;
    }

    trees::basic_proof<digest, 2> proof;
    if (!trees::make_inclusion_proof(store.view(), 1, proof)) {
        return 1;
    }
    store.clear();
    auto accepted = trees::verify_inclusion(*root, leaves[1], 1, 4, proof.view(), policy);
    leaves[1][0] ^= 1U;
    auto changed = trees::verify_inclusion(*root, leaves[1], 1, 4, proof.view(), policy);
    if (!accepted || !*accepted || !changed || *changed) {
        return 1;
    }
    std::cout << "Original accepted, changed leaf rejected.\n";
}

// end::example[]
