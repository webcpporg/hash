// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "../example/trees_mssmt.hpp"
#include "../example/hex.hpp"
#include "support/hex.hpp"

#include <boost/core/lightweight_test.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>

namespace {
namespace trees = webcpp::hash::trees;
namespace msm = example::mssmt;
using webcpp::hash::error;
using webcpp::test::to_hex;
using tree_type = trees::basic_sparse_tree<msm::policy>;

constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();

struct buffers {
    msm::empties empty_table{};
    std::array<trees::sparse_node<msm::commitment>, 513> storage{};
    msm::proof work{};
    msm::proof siblings{};
    msm::proof decoded{};
    msm::wire bytes{};
    msm::wire other_bytes{};
};

void canonical(buffers const& state) {
    // MSM-001, MSM-002, MSM-003, MSM-004, MSM-007
    auto const& table = state.empty_table;
    msm::policy const v0{.branch_version = msm::version::v0, .empty_table = table};
    msm::policy const v1{.branch_version = msm::version::v1, .empty_table = table};
    BOOST_TEST(to_hex(table[0].hash_value) ==
               "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc");
    BOOST_TEST(to_hex(table[256].hash_value) ==
               "b1e8e8f2dc3b266452988cfe169aa73be25405eeead02ab5dd6b3c6fd0ca8d67");
    for (std::size_t h = 0; h < 256; ++h) {
        BOOST_TEST(v1.parent(h + 1, table[h], table[h]) == table[h + 1]);
        BOOST_TEST(v0.parent(h + 1, table[h], table[h]) == table[h + 1]);
        BOOST_TEST_EQ(table[h].total_sum, 0U);
    }
    auto const occupied = msm::leaf(example::bytes("left"), 0);
    if (!BOOST_TEST(occupied.has_value())) {
        return;
    }
    BOOST_TEST(*occupied != table[0]);
    BOOST_TEST(v0.parent(1, *occupied, *occupied) != v1.parent(1, *occupied, *occupied));
    auto nonempty = table[0];
    nonempty.total_sum = 1;
    BOOST_TEST(v0.parent(1, nonempty, table[0]) != v1.parent(1, nonempty, table[0]));
    for (auto const bit : {0U, 7U, 8U, 15U, 16U, 127U, 128U, 254U, 255U}) {
        msm::key key{};
        key[bit / 8] = static_cast<std::uint8_t>(1U << (bit % 8));
        for (std::size_t i = 0; i < 256; ++i) {
            BOOST_TEST_EQ(msm::policy::bit(key, i), i == bit);
        }
    }
    BOOST_TEST(to_hex(msm::amount(0x0102030405060708ULL)) == "0102030405060708");
}

void vectors(buffers& state, msm::version version) {
    // MSM-005, MSM-006, MSM-013, MSM-014, MSM-015, MSM-020
    msm::policy const profile{.branch_version = version, .empty_table = state.empty_table};
    tree_type tree{profile, state.storage};
    msm::key const a{};
    msm::key const b{1};
    auto const left = msm::leaf(example::bytes("left"), 3);
    auto const right = msm::leaf(example::bytes("right"), 5);
    if (!BOOST_TEST(left && right)) {
        return;
    }
    auto const first = tree.replace(a, *left, state.work);
    auto const prior = trees::make_update_proof(tree, b, state.siblings);
    auto const root = tree.replace(b, *right, state.work);
    if (!BOOST_TEST(first && prior && root)) {
        return;
    }
    auto const v0 = version == msm::version::v0;
    const auto* const expected =
        v0 ? "0b37c4a105f9d928c87dfbe9f1329b4e7d41746fe956dfdb33cedce26348dd42"
           : "c7901fd145288ed984460ce100ce23dfea0c00435f01e836b8b2766f964c9a6f";
    BOOST_TEST(to_hex(root->hash_value) == expected);
    BOOST_TEST_EQ(root->total_sum, 8U);
    BOOST_TEST(trees::verify_update(*first, *root, b, *prior, *right, state.siblings, profile) ==
               true);
    if (!BOOST_TEST(trees::make_inclusion_proof(tree, a, state.siblings).has_value())) {
        return;
    }
    BOOST_TEST(trees::verify_inclusion(*root, a, *left, state.siblings, profile) == true);
    auto wrong_sum = *root;
    ++wrong_sum.total_sum;
    BOOST_TEST(trees::verify_inclusion(wrong_sum, a, *left, state.siblings, profile) == false);
    BOOST_TEST(trees::verify_inclusion(*root, b, *left, state.siblings, profile) == false);
    msm::policy const other{
        .branch_version = v0 ? msm::version::v1 : msm::version::v0,
        .empty_table = state.empty_table,
    };
    BOOST_TEST(trees::verify_inclusion(*root, a, *left, state.siblings, other) == false);
    auto const n = msm::encode(state.siblings, state.bytes, profile);
    if (!BOOST_TEST(n == 74U)) {
        return;
    }
    BOOST_TEST(msm::decode(std::span(state.bytes).first(*n), state.decoded, profile).has_value());
    BOOST_TEST(state.decoded == state.siblings);
    BOOST_TEST(msm::encode(state.decoded, state.other_bytes, profile) == n);
    BOOST_TEST(std::ranges::equal(std::span(state.bytes).first(*n),
                                  std::span(state.other_bytes).first(*n)));
    BOOST_TEST(tree.replace(b, state.empty_table[0], state.work) == first);
    BOOST_TEST(trees::make_non_inclusion_proof(tree, b, state.siblings).has_value());
    BOOST_TEST(trees::verify_non_inclusion(*first, b, state.siblings, profile) == true);
}

void bounds(buffers& state) {
    // MSM-008, MSM-009, MSM-017
    msm::policy const profile{.branch_version = msm::version::v0, .empty_table = state.empty_table};
    tree_type tree{profile, state.storage};
    msm::key const first{};
    msm::key last{};
    last.back() = 128;
    auto const full = msm::leaf({}, maximum);
    auto const near = msm::leaf({}, maximum - 1);
    auto const one = msm::leaf({}, 1);
    if (!BOOST_TEST(full && near && one)) {
        return;
    }
    auto const root = tree.replace(first, *full, state.work);
    if (!BOOST_TEST(root.has_value())) {
        return;
    }
    BOOST_TEST(tree.replace(last, *one, state.work).error() == error::input_too_long);
    BOOST_TEST(tree.root() == root);
    BOOST_TEST_EQ(tree.size(), 1U);
    BOOST_TEST_EQ(tree.node_count(), 257U);
    if (!BOOST_TEST(trees::make_inclusion_proof(tree, first, state.siblings).has_value())) {
        return;
    }
    state.siblings[0] = *one;
    BOOST_TEST(trees::verify_inclusion(*root, first, *full, state.siblings, profile).error() ==
               error::input_too_long);
    BOOST_TEST(tree.replace(first, *near, state.work).has_value());
    auto const final_root = tree.replace(last, *one, state.work);
    if (!BOOST_TEST(final_root.has_value())) {
        return;
    }
    BOOST_TEST_EQ(final_root->total_sum, maximum);
    BOOST_TEST_EQ(tree.node_count(), 258U);
    BOOST_TEST(tree.replace(first, *one, state.work).has_value());
    auto const reduced = tree.root();
    if (BOOST_TEST(reduced.has_value())) {
        BOOST_TEST_EQ(reduced->total_sum, 2U);
    }
}

void malformed(buffers& state) {
    // MSM-015, MSM-016
    msm::policy const profile{.branch_version = msm::version::v0, .empty_table = state.empty_table};
    std::copy_n(state.empty_table.begin(), 256, state.siblings.begin());
    auto const bytes = std::span(state.bytes);
    BOOST_TEST(msm::encode(state.siblings, bytes, profile) == 34U);
    BOOST_TEST(msm::decode(bytes.first(34), state.decoded, profile).has_value());
    BOOST_TEST(state.decoded == state.siblings);
    BOOST_TEST(!msm::decode(bytes.first(1), state.decoded, profile));
    BOOST_TEST(!msm::decode(bytes.first(33), state.decoded, profile));
    BOOST_TEST(!msm::decode(bytes.first(35), state.decoded, profile));
    bytes[2] = 0xfe;
    BOOST_TEST(!msm::decode(bytes.first(34), state.decoded, profile));
    bytes[0] = 1;
    bytes[1] = 1;
    BOOST_TEST(!msm::decode(bytes, state.decoded, profile));
    auto const one = msm::leaf({}, 1);
    if (!BOOST_TEST(one.has_value())) {
        return;
    }
    state.siblings.fill(*one);
    BOOST_TEST(msm::encode(state.siblings, bytes.first(256), profile).error() ==
               error::invalid_output_size);
    BOOST_TEST(msm::encode(state.siblings, bytes, profile) == bytes.size());
    BOOST_TEST(msm::decode(bytes, state.decoded, profile).has_value());
    BOOST_TEST(state.decoded == state.siblings);
    bytes.back() = 1;
    BOOST_TEST(!msm::decode(bytes, state.decoded, profile));
}
}  // namespace

int main() {
    auto state = std::make_unique<buffers>();
    if (BOOST_TEST(msm::initialize(state->empty_table).has_value())) {
        canonical(*state);
        vectors(*state, msm::version::v0);
        vectors(*state, msm::version::v1);
        bounds(*state);
        malformed(*state);
    }
    return boost::report_errors();
}
