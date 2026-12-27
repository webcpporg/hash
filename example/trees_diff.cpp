// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include <webcpp/hash/trees/hash_tree.hpp>

#include <boost/system/result.hpp>
#include "trees_profiles.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

namespace trees = webcpp::hash::trees;
using digest = example::hash_bytes;
using slot = trees::node_slot<digest>;

int main() {
    // Both peers commit to eight ordered block digests using the same policy.
    example::torrent policy;
    trees::basic_hash_tree<digest, std::array<slot, 15>> local(8);
    for (std::uint8_t i = 0; i < 8; ++i) {
        if (!trees::update_leaf(local, i, digest{i}, policy)) {
            return 1;
        }
    }
    if (!trees::recompute_dirty(local, policy)) {
        return 1;
    }
    auto peer = local;
    if (!trees::update_leaf(peer, 4, digest{42}, policy) ||
        !trees::update_leaf(peer, 6, digest{63}, policy)) {
        return 1;
    }
    auto trusted = trees::recompute_dirty(peer, policy);
    if (!trusted) {
        return 1;
    }

    // Equal subtrees need no block requests.
    auto sent = trees::diff(local.view(), peer.view(),
                            [](trees::position pos) -> boost::system::result<bool> {
                                std::cout << "request block " << pos.offset << '\n';
                                return true;
                            });
    if (!sent || !*sent) {
        return 1;
    }

    // Publish only after checking the candidate against the trusted root.
    auto candidate = local;
    auto updated = trees::copy_changed_nodes(candidate, peer.view(), policy);
    if (!updated || *updated != *trusted) {
        return 1;
    }
    local = candidate;
    std::cout << "snapshots synchronized\n";
}

// end::example[]
