// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "hex.hpp"
#include "trees_profiles.hpp"

#include <webcpp/hash/kdf.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/policies.hpp>

#include <array>
#include <iostream>

int main() {
    namespace trees = webcpp::hash::trees;
    using sha256 = webcpp::hash::digests::sha2_256;
    auto const left = trees::hash_pieces<sha256, 32>({example::bytes("left")});
    auto const right = trees::hash_pieces<sha256, 32>({example::bytes("right")});
    if (!left || !right) {
        return 1;
    }
    // The example policy hashes each ordered pair once with SHA-256.
    example::torrent policy;
    std::array const leaves{*left, *right};
    trees::basic_frontier<example::hash_bytes, 2> workspace;
    auto const root = trees::compute_root(leaves, policy, workspace);
    if (!root) {
        std::cerr << root.error().message() << '\n';
        return 1;
    }
    std::cout << example::hex(*root) << '\n';
}

// end::example[]
