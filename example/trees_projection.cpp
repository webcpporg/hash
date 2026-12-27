// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "hex.hpp"
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/frontier.hpp>

#include <array>
#include <cstdint>
#include <iostream>

namespace {
struct transaction {
    example::hash_bytes txid;
    std::uint64_t amount;
};
}  // namespace

int main() {
    namespace trees = webcpp::hash::trees;
    std::array const records{transaction{.txid = {1}, .amount = 25},
                             transaction{.txid = {2}, .amount = 5}};
    example::bitcoin policy;
    trees::basic_frontier<example::bitcoin_node, 2> workspace;
    auto const root = trees::compute_root(records, policy, workspace, &transaction::txid);
    if (!root || root->mutated) {
        return 1;
    }
    std::cout << example::hex(root->bytes) << '\n';
}

// end::example[]
