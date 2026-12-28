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

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

namespace trees = webcpp::hash::trees;

int main() {
    std::vector<std::uint8_t> file(65537);
    for (std::size_t i = 0; i < file.size(); ++i) {
        file[i] = static_cast<std::uint8_t>(i % 251);
    }
    std::array<example::hash_bytes, 4> pieces{};
    auto summary = example::file_root(file, 32768, pieces);
    if (!summary || !summary->root || summary->count != 3) {
        return 1;
    }
    example::torrent policy{.base = 1};
    auto virtual_piece = example::torrent::empty_at(1);
    if (!virtual_piece) {
        return 1;
    }
    pieces[3] = *virtual_piece;
    trees::basic_hash_tree<example::hash_bytes,
                           std::array<trees::node_slot<example::hash_bytes>, 7>>
        layer(4);
    for (std::size_t i = 0; i < pieces.size(); ++i) {
        if (!trees::update_leaf(layer, i, pieces[i], policy)) {
            return 1;
        }
    }
    auto root = trees::recompute_dirty(layer, policy);
    if (!root || summary->root != *root) {
        return 1;
    }
    trees::basic_proof<example::hash_bytes, 2> proof;
    if (!trees::make_inclusion_proof(layer.view(), 2, proof)) {
        return 1;
    }
    auto ok = trees::verify_inclusion(*root, pieces[2], 2, 4, proof.view(), policy);
    if (!ok || !*ok) {
        return 1;
    }
    std::cout << summary->count << " pieces, root " << example::hex(*root) << '\n';
}

// end::example[]
