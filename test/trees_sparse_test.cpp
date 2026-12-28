// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <boost/core/lightweight_test.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#ifndef WEBCPP_TEST_SPARSE_SANITIZER
#include "support/counting.hpp"
#endif

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace {
namespace trees = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;

struct value {
    std::size_t payload;
    value() = delete;

    explicit value(std::size_t input_value) : payload(input_value) {}

    bool operator==(value const&) const = default;
};

struct policy {
    using key_type = std::uint8_t;
    using commitment_type = value;
    static constexpr std::size_t depth = 3;
    std::size_t* calls;
    bool* fail;
    bool* fail_empty;
    std::size_t fail_at{};

    // GEN-004. Changing the private ordinal must not advance the cursor.
    static bool bit(key_type input_key, std::size_t& bit_index) noexcept {
        return (input_key & (1U << bit_index++)) != 0;
    }

    [[nodiscard]] result<value> parent(std::size_t height, value left, value right) const {
        ++*calls;
        if ((*fail && height == 2) || *calls == fail_at) {
            return error::backend_failure;
        }
        return value{(2 * left.payload) + right.payload};
    }

    [[nodiscard]] result<value> empty_at(std::size_t& height) const {
        ++height;
        if (*fail_empty) {
            return error::backend_failure;
        }
        return value{0};
    }
};

struct no_empties {
    using key_type = policy::key_type;
    using commitment_type = policy::commitment_type;
    static constexpr auto depth = policy::depth;
    static bool bit(key_type, std::size_t) noexcept;
    [[nodiscard]] result<value> parent(std::size_t, value, value) const;
};

struct invalid_bit : policy {
    [[nodiscard]] bool bit(key_type, std::size_t) const;
};

struct invalid_depth : policy {
    static constexpr std::size_t depth = 0;
};

static_assert(trees::sparse_policy<policy>);
static_assert(!trees::sparse_policy<no_empties>);
static_assert(!trees::sparse_policy<invalid_bit>);
static_assert(!trees::sparse_policy<invalid_depth>);
static_assert(!trees::sparse_policy<int>);
static_assert(!std::copy_constructible<trees::basic_sparse_tree<policy>>);

using path = std::array<value, 3>;

struct fixture {
    std::size_t calls{};
    bool fail{};
    bool fail_empty{};
    policy profile{.calls = &calls, .fail = &fail, .fail_empty = &fail_empty};
    std::array<trees::sparse_node<value>, 5> slots{};
    trees::basic_sparse_tree<policy> tree{profile, slots};
    path work{value{0}, value{0}, value{0}};
};

void updates() {
    fixture data;
    auto& tree = data.tree;
    BOOST_TEST(trees::sparse_storage_size<policy>(0) == 0U);
    BOOST_TEST(trees::sparse_storage_size<policy>(2) == 7U);
    BOOST_TEST(
        trees::sparse_storage_size<policy>((std::numeric_limits<std::size_t>::max)()).error() ==
        error::input_too_long);
    BOOST_TEST_EQ(tree.capacity(), 5U);
    BOOST_TEST(tree.root() == value{0});
    BOOST_TEST(tree.at(0) == value{0});
    BOOST_TEST(tree.replace(0, value{3}, std::span(data.work).first(2)).error() ==
               error::invalid_output_size);
    BOOST_TEST(tree.replace(0, value{3}, data.work) == value{24});
    BOOST_TEST_EQ(data.calls, 3U);
    BOOST_TEST_EQ(tree.size(), 1U);
    BOOST_TEST_EQ(tree.node_count(), 4U);
    BOOST_TEST(tree.replace(1, value{1}, data.work).error() == error::invalid_output_size);
    BOOST_TEST(tree.replace(4, value{1}, data.work) == value{28});
    BOOST_TEST_EQ(tree.node_count(), 5U);
    BOOST_TEST_EQ(tree.size(), 2U);
    data.fail = true;
    BOOST_TEST(tree.replace(0, value{8}, data.work).error() == error::backend_failure);
    BOOST_TEST(tree.root() == value{28});
    BOOST_TEST(tree.at(0) == value{3});
    data.fail = false;
    BOOST_TEST(tree.replace(0, value{0}, data.work) == value{4});
    BOOST_TEST_EQ(tree.node_count(), 4U);
    BOOST_TEST(tree.replace(0, value{1}, data.work) == value{12});
    BOOST_TEST(tree.replace(4, value{0}, data.work) == value{8});
    BOOST_TEST(tree.replace(0, value{0}, data.work) == value{0});
    BOOST_TEST(tree.replace(0, value{0}, data.work) == value{0});
    BOOST_TEST_EQ(tree.node_count(), 0U);
    BOOST_TEST_EQ(tree.size(), 0U);
    data.fail_empty = true;
    BOOST_TEST(tree.replace(0, value{1}, data.work).error() == error::backend_failure);
    BOOST_TEST(tree.root().error() == error::backend_failure);
    BOOST_TEST(tree.at(0).error() == error::backend_failure);
}

void proofs() {
    fixture data;
    auto const& policy_value = data.profile;
    auto& tree = data.tree;
    auto& path_nodes = data.work;
    auto const old_root = tree.replace(1, value{3}, path_nodes);
    if (!BOOST_TEST(old_root.has_value())) {
        return;
    }
    BOOST_TEST(trees::make_inclusion_proof(tree, 1, path_nodes).has_value());
    BOOST_TEST(trees::make_inclusion_proof(tree, 0, path_nodes).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::make_non_inclusion_proof(tree, 1, path_nodes).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::make_update_proof(tree, 1, path_nodes) == value{3});
    BOOST_TEST(trees::verify_update(*old_root, value{16}, 1, value{3}, value{4}, path_nodes,
                                    policy_value) == true);
    // Fail only on the first parent of the second path, after authentication
    // of the old state. A backend error must survive the first valid anchor.
    auto second_path_fault = policy_value;
    second_path_fault.fail_at = data.calls + policy::depth + 1;
    BOOST_TEST(trees::verify_update(*old_root, value{16}, 1, value{3}, value{4}, path_nodes,
                                    second_path_fault)
                   .error() == error::backend_failure);
    BOOST_TEST(trees::verify_update(value{8}, value{16}, 1, value{3}, value{4}, path_nodes,
                                    policy_value) == false);
    BOOST_TEST(trees::verify_update(*old_root, value{20}, 1, value{3}, value{4}, path_nodes,
                                    policy_value) == false);
    BOOST_TEST(trees::verify_inclusion(*old_root, 1, value{0}, path_nodes, policy_value).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::verify_inclusion(*old_root, 1, value{3}, std::span(path_nodes).first(2),
                                       policy_value)
                   .error() == error::invalid_parameters);
    BOOST_TEST(trees::verify_non_inclusion(*old_root, 1, path_nodes, policy_value) == false);
    BOOST_TEST(trees::make_non_inclusion_proof(tree, 0, path_nodes).has_value());
    BOOST_TEST(trees::verify_non_inclusion(*old_root, 0, path_nodes, policy_value) == true);
    BOOST_TEST(trees::make_inclusion_proof(tree, 1, {}).error() == error::invalid_output_size);
    BOOST_TEST(trees::make_non_inclusion_proof(tree, 0, {}).error() == error::invalid_output_size);
    BOOST_TEST(trees::verify_non_inclusion(*old_root, 0, {}, policy_value).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::verify_update(*old_root, *old_root, 1, value{3}, value{3}, {}, policy_value)
                   .error() == error::invalid_parameters);
    data.fail = true;
    BOOST_TEST(
        trees::verify_update(*old_root, *old_root, 1, value{3}, value{3}, path_nodes, policy_value)
            .error() == error::backend_failure);
    BOOST_TEST(trees::verify_inclusion(*old_root, 1, value{3}, path_nodes, policy_value).error() ==
               error::backend_failure);
    BOOST_TEST(trees::verify_non_inclusion(*old_root, 0, path_nodes, policy_value).error() ==
               error::backend_failure);
    data.fail = false;
    data.fail_empty = true;
    BOOST_TEST(trees::make_update_proof(tree, 1, path_nodes).error() == error::backend_failure);
    BOOST_TEST(trees::verify_non_inclusion(*old_root, 0, path_nodes, policy_value).error() ==
               error::backend_failure);
    BOOST_TEST(trees::verify_inclusion(*old_root, 1, value{3}, path_nodes, policy_value).error() ==
               error::backend_failure);
}

// Visit every subset of the eight leaves. The separate oracle assigns
// coefficient two for every left edge on a path and one for every right edge.
void every_subset() {
    fixture data;
    std::array<trees::sparse_node<value>, 15> slots{};
    trees::basic_sparse_tree<policy> tree{data.profile, slots};
    std::size_t previous{};
    for (std::size_t round = 1; round <= 256; ++round) {
        auto const next = round % 256;
        auto const mask = next ^ (next >> 1U);
        auto const key = static_cast<std::uint8_t>(std::countr_zero(mask ^ previous));
        value const leaf{(mask & (std::size_t{1} << key)) == 0 ? 0U : key + 1U};
        previous = mask;
        auto const candidate = tree.replace(key, leaf, data.work);
        if (!BOOST_TEST(candidate.has_value())) {
            return;
        }
        std::size_t expected{};
        for (std::size_t i = 0; i < 8; ++i) {
            if ((mask & (std::size_t{1} << i)) != 0) {
                expected += (i + 1) << (3U - static_cast<std::uint32_t>(std::popcount(i)));
            }
        }
        BOOST_TEST_EQ(tree.size(), static_cast<std::size_t>(std::popcount(mask)));
        BOOST_TEST_EQ(candidate->payload, expected);
        BOOST_TEST(tree.root() == candidate);
        BOOST_TEST(tree.at(key) == leaf);
        // Every sibling exists, so the only empty lookup classifies the
        // proposed replacement. Failure there must preserve the current root.
        if (mask == 255) {
            data.fail_empty = true;
            BOOST_TEST(tree.replace(key, value{0}, data.work).error() == error::backend_failure);
            BOOST_TEST(tree.root() == candidate);
            data.fail_empty = false;
        }
    }
    BOOST_TEST_EQ(tree.node_count(), 0U);
}

void packing() {
    fixture data;
    auto const& profile = data.profile;
    path nodes{value{0}, value{5}, value{0}};
    std::array<std::uint8_t, 1> bits{255};
    std::array<value, 1> packed{value{0}};
    BOOST_TEST(trees::compress_proof(nodes, packed, bits, profile) == 1U);
    BOOST_TEST_EQ(bits[0], 5U);
    BOOST_TEST(trees::expand_proof(packed, bits, data.work, profile).has_value());
    BOOST_TEST(nodes == data.work);
    bits[0] = 0x85;
    BOOST_TEST(trees::expand_proof(packed, bits, data.work, profile).error() ==
               error::invalid_parameters);
    bits[0] = 5;
    BOOST_TEST(trees::expand_proof(packed, bits, {}, profile).error() ==
               error::invalid_output_size);
    BOOST_TEST(trees::expand_proof(packed, {}, data.work, profile).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::expand_proof({}, bits, data.work, profile).error() ==
               error::invalid_parameters);
    BOOST_TEST(trees::compress_proof(nodes, {}, bits, profile).error() ==
               error::invalid_output_size);
    BOOST_TEST(trees::compress_proof(nodes, packed, {}, profile).error() ==
               error::invalid_output_size);
    BOOST_TEST(trees::compress_proof({}, packed, bits, profile).error() ==
               error::invalid_parameters);
    bits[0] = 5;
    packed[0] = value{0};
    BOOST_TEST(trees::expand_proof(packed, bits, data.work, profile).error() ==
               error::invalid_parameters);
    data.fail_empty = true;
    BOOST_TEST(trees::compress_proof(nodes, packed, bits, profile).error() ==
               error::backend_failure);
    BOOST_TEST(trees::expand_proof(packed, bits, data.work, profile).error() ==
               error::backend_failure);
}
}  // namespace

int main() {
#ifndef WEBCPP_TEST_SPARSE_SANITIZER
    auto const before = webcpp::test::allocations();
#endif
    updates();
    proofs();
    every_subset();
    packing();
#ifndef WEBCPP_TEST_SPARSE_SANITIZER
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
#endif
    return boost::report_errors();
}
