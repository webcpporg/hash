// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include <webcpp/hash/trees/forest.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/policies.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>

namespace trees = webcpp::hash::trees;
namespace digests = webcpp::hash::digests;
using digest = std::array<std::uint8_t, 32>;
using node = trees::forest_node<digest>;

namespace {
struct utreexo {
    using commitment_type = digest;

    static boost::system::result<digest> leaf(trees::position /*location*/, digest const& value) {
        return value;
    }

    static boost::system::result<digest> parent(auto /*location*/, digest const& left,
                                                digest const& right) {
        return trees::hash_pieces<digests::sha2_512_256, 32>({left, right});
    }
};
}  // namespace

int main() {
    utreexo policy;
    std::array<digest, 5> values{};
    trees::basic_frontier<digest, 3> frontier;
    for (std::size_t i = 0; i < values.size(); ++i) {
        // The Rust test corpus uses one-byte preimages.
        auto leaf =
            trees::hash_pieces<digests::sha2_256, 32>({std::array{static_cast<std::uint8_t>(i)}});
        if (!leaf) {
            return 1;
        }
        values[i] = *leaf;
        if (i < 4) {
            if (!frontier.append(*leaf, policy)) {
                return 1;
            }
            std::cout << "leaves " << frontier.size() << ", roots "
                      << std::ranges::distance(frontier.roots()) << '\n';
        }
    }

    // A stump only keeps the historical count and a peak for each set bit.
    trees::forest_snapshot<digest> stump{.leaves = frontier.size()};
    stump.peaks[2] = frontier.peak(2);
    auto left =
        utreexo::parent(trees::forest_position{.height = 1, .offset = 0}, values[0], values[1]);
    auto right =
        utreexo::parent(trees::forest_position{.height = 1, .offset = 1}, values[2], values[3]);
    if (!left || !right) {
        return 1;
    }
    std::array erase{
        node{.location = {.height = 0, .offset = 0}, .value = values[0]},
        node{.location = {.height = 0, .offset = 1}, .value = values[1]},
    };
    std::array proof{node{.location = {.height = 1, .offset = 1}, .value = *right}};
    std::array retain{
        node{.location = {.height = 0, .offset = 2}, .value = values[2]},
        node{.location = {.height = 0, .offset = 3}, .value = values[3]},
    };
    std::array retained_proof{node{.location = {.height = 1, .offset = 0}, .value = *left}};
    std::array<node, 4> pending{};
    std::array<node, 4> removed{};
    std::array<node, 4> added{};
    std::array<trees::forest_position, 1> destroyed{};
    trees::forest_workspace<digest> const scratch{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };

    auto valid = trees::verify_forest_proof(stump, erase, proof, pending, policy);
    if (!valid || !*valid) {
        return 1;
    }
    auto change =
        trees::update_forest(stump, erase, proof, std::span(values).last(1), scratch, policy);
    if (!change) {
        return 1;
    }

    // Keep the promoted pair and remember the first new leaf.
    std::array<node, 3> targets{};
    std::array<node, 3> siblings{};
    auto size = trees::update_forest_proof(stump, retain, retained_proof, *change,
                                           std::array<std::size_t, 1>{0}, pending, targets,
                                           siblings, policy);
    if (!size) {
        return 1;
    }
    auto check =
        trees::verify_forest_proof(change->next, std::span(targets).first(size->targets),
                                   std::span(siblings).first(size->siblings), pending, policy);
    if (!check || !*check) {
        return 1;
    }
    std::cout << "historical leaves " << change->next.leaves << ", retained targets "
              << size->targets << ", siblings " << size->siblings << '\n';
}

// end::example[]
