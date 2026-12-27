// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "trees_mssmt.hpp"
#include "hex.hpp"

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#include <cstdint>
#include <iostream>
#include <limits>
#include <span>
#include <vector>

namespace trees = webcpp::hash::trees;
namespace msm = example::mssmt;

int main() {
    msm::empties empty_table{};
    if (!msm::initialize(empty_table)) {
        return 1;
    }
    msm::policy const profile{.branch_version = msm::version::v1, .empty_table = empty_table};

    // The application owns the storage for at most two keys and the reusable path.
    auto const slots = trees::sparse_storage_size<msm::policy>(2);
    if (!slots) {
        return 1;
    }
    std::vector<trees::sparse_node<msm::commitment>> storage(*slots);
    trees::basic_sparse_tree tree{profile, std::span(storage)};
    msm::proof path{};
    msm::key const left_key{};
    msm::key const right_key{1};
    auto const left = msm::leaf(example::bytes("left"), 3);
    auto const right = msm::leaf(example::bytes("right"), 5);
    if (!left || !right || !tree.replace(left_key, *left, path)) {
        return 1;
    }
    auto const root = tree.replace(right_key, *right, path);
    if (!root || !trees::make_inclusion_proof(tree, left_key, path)) {
        return 1;
    }
    std::cout << "root " << example::hex(root->hash_value) << "\nsum " << root->total_sum << '\n';

    // Across a trust boundary, use an independently authenticated root.
    msm::wire encoded{};
    auto const length = msm::encode(path, encoded, profile);
    if (!length || !msm::decode(std::span(encoded).first(*length), path, profile)) {
        return 1;
    }
    auto const included = trees::verify_inclusion(*root, left_key, *left, path, profile);
    if (!included || !*included) {
        return 1;
    }
    std::cout << "included, proof bytes " << *length << '\n';

    auto const large = msm::leaf({}, std::numeric_limits<std::uint64_t>::max());
    if (!large ||
        tree.replace(left_key, *large, path).error() != webcpp::hash::error::input_too_long ||
        tree.root() != root) {
        return 1;
    }
    auto const changed = tree.replace(left_key, *right, path);
    if (!changed) {
        return 1;
    }
    std::cout << "overflow rejected, replacement sum " << changed->total_sum << '\n';
    auto const reduced = tree.replace(right_key, empty_table.front(), path);
    if (!reduced || !trees::make_non_inclusion_proof(tree, right_key, path)) {
        return 1;
    }
    auto const absent = trees::verify_non_inclusion(*reduced, right_key, path, profile);
    if (!absent || !*absent) {
        return 1;
    }
    std::cout << "absent, remaining sum " << reduced->total_sum << '\n';
}

// end::example[]
