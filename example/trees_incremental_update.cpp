// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <ranges>

namespace trees = webcpp::hash::trees;
using digest = example::hash_bytes;
using slot = trees::node_slot<digest>;

namespace {
struct counted {
    using commitment_type = digest;
    static constexpr auto leaf = example::torrent::leaf;
    static constexpr auto empty_root = example::torrent::empty_root;

    example::torrent policy;
    std::size_t calls{};

    [[nodiscard]] boost::system::result<digest> unpaired(trees::position pos,
                                                         digest const& left) const {
        return policy.unpaired(pos, left);
    }

    boost::system::result<digest> parent(trees::position pos, digest const& a, digest const& b) {
        ++calls;
        return example::torrent::parent(pos, a, b);
    }
};
}  // namespace

int main() {
    trees::basic_hash_tree<digest, std::array<slot, 7>> tree(4);
    std::array leaves{digest{1}, digest{2}, digest{3}, digest{4}};
    counted policy;
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        if (!trees::update_leaf(tree, i, leaves[i], policy)) {
            return 1;
        }
    }
    if (!trees::recompute_dirty(tree, policy)) {
        return 1;
    }
    std::cout << "initial hashes " << policy.calls << '\n';

    // Two sibling edits share both ancestors. Reuse the other subtree.
    leaves[0] = digest{7};
    leaves[1] = digest{8};
    for (std::size_t i = 0; i < 2; ++i) {
        if (!trees::update_leaf(tree, i, leaves[i], policy)) {
            return 1;
        }
    }
    if (tree.root()) {
        return 1;
    }
    std::cout << "dirty parents " << std::ranges::distance(tree.dirty_nodes()) << '\n';
    policy.calls = 0;
    auto updated = trees::recompute_dirty(tree, policy);
    if (!updated) {
        return 1;
    }
    std::cout << "incremental hashes " << policy.calls << '\n';

    policy.calls = 0;
    trees::basic_frontier<digest, 3> workspace;
    auto rebuilt = trees::compute_root(leaves, policy, workspace);
    if (!rebuilt || *rebuilt != *updated) {
        return 1;
    }
    std::cout << "rebuild hashes " << policy.calls << ", roots agree\n";
}

// end::example[]
