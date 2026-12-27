// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Reads only the validated, checksum-pinned records of mssmt.py.
#include "../../example/trees_mssmt.hpp"
#include "../support/hex.hpp"

#include <boost/core/lightweight_test.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {
namespace trees = webcpp::hash::trees;
namespace msm = example::mssmt;
using tree_type = trees::basic_sparse_tree<msm::policy>;
using webcpp::test::from_hex;

msm::key parse_key(std::string const& text) {
    msm::key result{};
    auto const bytes = from_hex(text);
    if (BOOST_TEST_EQ(bytes.size(), result.size())) {
        std::ranges::copy(bytes, result.begin());
    }
    return result;
}

bool apply(tree_type& tree, std::string const& operation, msm::key const& leaf_key) {
    // MSM-010, MSM-018, MSM-019, MSM-020
    std::string hex;
    std::uint64_t sum{};
    if (!BOOST_TEST(std::cin >> hex >> sum)) {
        return false;
    }
    auto const leaf = msm::leaf(from_hex(hex == "-" ? "" : hex), sum);
    if (!BOOST_TEST(leaf.has_value())) {
        return false;
    }
    auto const before = tree.root();
    msm::proof scratch{};
    auto const after = tree.replace(leaf_key, *leaf, scratch);
    if (operation == "overflow") {
        return BOOST_TEST(after.error() == webcpp::hash::error::input_too_long) &&
               BOOST_TEST(tree.root() == before);
    }
    if (!BOOST_TEST(after.has_value()) || !BOOST_TEST(tree.at(leaf_key) == leaf)) {
        return false;
    }
    if (operation == "delete") {
        return BOOST_TEST(trees::make_non_inclusion_proof(tree, leaf_key, scratch).has_value());
    }
    return true;
}

bool prove(tree_type const& tree, msm::policy const& profile, msm::commitment const& root,
           msm::key const& leaf_key, bool occupied) {
    // MSM-011, MSM-012, MSM-015
    std::string text;
    if (!BOOST_TEST(std::cin >> text)) {
        return false;
    }
    auto const wire = from_hex(text);
    msm::proof decoded{};
    msm::proof generated{};
    if (!BOOST_TEST(msm::decode(wire, decoded, profile).has_value())) {
        return false;
    }
    auto const leaf = tree.at(leaf_key);
    if (!BOOST_TEST(leaf.has_value())) {
        return false;
    }
    auto const valid = occupied ? trees::verify_inclusion(root, leaf_key, *leaf, decoded, profile)
                                : trees::verify_non_inclusion(root, leaf_key, decoded, profile);
    if (!BOOST_TEST(valid == true)) {
        return false;
    }
    auto const made = occupied ? trees::make_inclusion_proof(tree, leaf_key, generated)
                               : trees::make_non_inclusion_proof(tree, leaf_key, generated);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(generated == decoded)) {
        return false;
    }
    msm::wire encoded{};
    auto const n = msm::encode(generated, encoded, profile);
    return BOOST_TEST(n == wire.size()) &&
           BOOST_TEST(std::ranges::equal(wire, std::span(encoded).first(*n)));
}

bool check_root(tree_type const& tree, msm::commitment& root, std::string const& key) {
    root.hash_value = parse_key(key);
    return BOOST_TEST(std::cin >> root.total_sum) && BOOST_TEST(tree.root() == root);
}

bool run_tree(msm::policy const& profile) {
    std::size_t leaves{};
    std::size_t operations{};
    if (!BOOST_TEST(std::cin >> leaves >> operations)) {
        return false;
    }
    auto const size = trees::sparse_storage_size<msm::policy>(leaves);
    if (!BOOST_TEST(size.has_value())) {
        return false;
    }
    std::vector<trees::sparse_node<msm::commitment>> storage(*size);
    tree_type tree{profile, storage};
    msm::commitment root{};
    for (std::size_t j = 0; j < operations; ++j) {
        std::string op;
        std::string key;
        if (!BOOST_TEST(std::cin >> op >> key)) {
            return false;
        }
        if (op == "root") {
            if (!check_root(tree, root, key)) {
                return false;
            }
        } else if (op == "member" || op == "absent") {
            if (!prove(tree, profile, root, parse_key(key), op == "member")) {
                return false;
            }
        } else if (!apply(tree, op, parse_key(key))) {
            return false;
        }
    }
    return true;
}
}  // namespace

int main() {
    msm::empties table{};
    if (!BOOST_TEST(msm::initialize(table).has_value())) {
        return boost::report_errors();
    }
    msm::policy const profile{.branch_version = msm::version::v0, .empty_table = table};
    std::size_t count{};
    if (!BOOST_TEST(std::cin >> count) || !BOOST_TEST(count > 0)) {
        return boost::report_errors();
    }
    for (std::size_t i = 0; i < count; ++i) {
        if (!run_tree(profile)) {
            return boost::report_errors();
        }
    }
    std::string extra;
    BOOST_TEST(!(std::cin >> extra));
    return boost::report_errors();
}
