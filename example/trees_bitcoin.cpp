// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "hex.hpp"
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/proof.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <iostream>

namespace trees = webcpp::hash::trees;

int main() {
    // Testnet block 180480, in header byte order. The last transaction has
    // no real sibling at two levels, so its proof has only one element.
    std::array<char const*, 5> const ids{
        "5dc73dc711cf4df0ba807deb1ddcc63697039a723e5d349037cfb38a3948c71e",
        "289a6b4ac0c9074db4ce702a30c6fa5c070afb0d472d66d45d259355ba72a962",
        "d04df8c100f368234c37d69e8f688436a61629e7e708080bd8761175ee60b788",
        "db982b9fff464f8ee5ee26e22255eacca33a31a56354d7a0b0e28a3b7f4e9328",
        "352b1b6a5b50e99d07029ffba6c0b9b38fab0d77014df7902216ba5b7ce70b5f",
    };
    using node = example::bitcoin_node;
    example::bitcoin policy;
    using slots = std::array<trees::node_slot<node>, 15>;
    trees::basic_hash_tree<node, slots> block(8, slots(), trees::layout::breadth_first, 5);
    for (std::size_t i = 0; i < ids.size(); ++i) {
        auto bytes = example::from_hex(ids[i]);
        example::hash_bytes txid{};
        std::ranges::copy(bytes, txid.begin());
        if (!trees::update_leaf(block, i, txid, policy)) {
            return 1;
        }
    }
    auto root = trees::recompute_dirty(block, policy);
    if (!root || root->mutated ||
        example::hex(root->bytes) !=
            "d2e826bfd7ef0beaa891a7eedbc92cd6a544a6cb61c7bdaa436762eb2123ef97") {
        return 1;
    }
    trees::basic_proof<node, 3> proof;
    if (!trees::make_inclusion_proof(block.view(), 4, proof)) {
        return 1;
    }
    auto leaf = block.view().at({.height = 0, .offset = 4});
    if (!leaf) {
        return 1;
    }
    auto verified = trees::verify_inclusion(*root, *leaf, 4, 5, proof.view(), policy);
    if (!verified || !*verified) {
        return 1;
    }
    std::cout << example::hex(root->bytes) << " mutated " << root->mutated << " siblings "
              << proof.size() << '\n';
}

// end::example[]
