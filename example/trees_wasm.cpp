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
    std::array const input{digest{1}, digest{2}, digest{3}, digest{4}};
    trees::basic_frontier<digest, 3> workspace;
    example::torrent policy;
    auto const root = trees::compute_root(input.begin(), input.end(), policy, workspace);
    if (!root) {
        return 1;
    }
    // No host files or platform services are needed.
    std::printf("%zu leaves, %zu digest bytes, first byte %02x\n", workspace.size(), root->size(),
                static_cast<unsigned>(root->front()));
}

// end::example[]
