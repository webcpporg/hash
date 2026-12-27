// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/frontier.hpp>

#include <array>
#include <cstdio>

int main() {
    namespace trees = webcpp::hash::trees;
    using digest = example::hash_bytes;
    std::array const input{digest{1}, digest{2}, digest{3}};
    trees::basic_frontier<digest, 2> workspace;
    // Budget includes the slots, occupancy flags, count and any alignment padding.
    static_assert(sizeof(workspace) <= 80);
    static_assert(decltype(workspace)::capacity() == 3);
    example::torrent policy;
    auto const root = trees::compute_root(input, policy, workspace);
    if (!root) {
        return 1;
    }
    // Printing is outside the computation.
    std::printf("96 input bytes, at most 80 workspace bytes, first root byte %02x\n",
                static_cast<unsigned>(root->front()));
}

// end::example[]
