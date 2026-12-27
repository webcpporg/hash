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
#include <iostream>
#include <ranges>
#include <vector>

int main() {
    namespace trees = webcpp::hash::trees;
    using digest = example::hash_bytes;
    std::array const records{digest{1}, digest{}, digest{2}, digest{3}};
    std::vector<digest> const storage(records.begin(), records.end());
    // In this application a zero entry denotes an unused slot.
    auto occupied =
        storage | std::views::filter([](digest const& item) { return item != digest{}; });
    example::torrent policy;
    trees::basic_frontier<digest, 3> workspace;
    auto const root = trees::compute_root(occupied, policy, workspace);
    if (!root) {
        return 1;
    }
    std::cout << workspace.size() << " occupied slots, root " << example::hex(*root) << '\n';
}

// end::example[]
