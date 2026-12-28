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

    std::array<std::size_t, 2> const offsets{1, 0};
    std::array const values{leaves[1], leaves[0]};
    trees::basic_proof<digest, 4> combined;
    trees::basic_proof<digest, 4> individual;
    if (!trees::make_multiproof(store.view(), offsets, combined)) {
        return 1;
    }
    std::size_t count = 0;
    for (auto const offset : offsets) {
        if (!trees::make_inclusion_proof(store.view(), offset, individual)) {
            return 1;
        }
        count += individual.size();
    }
    auto ok = trees::verify_multiproof(*root, offsets, values, 4, combined.view(), policy);
    if (!ok || !*ok) {
        return 1;
    }
    std::cout << combined.size() << " shared witness versus " << count << " individual siblings\n";
}

// end::example[]
