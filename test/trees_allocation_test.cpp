// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// GEN-027. Count each synchronous operation before reporting any assertion.
#include "../example/trees_profiles.hpp"
#include "support/counting.hpp"
#include "support/utreexo.hpp"

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace {

namespace trees = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;
using digest = example::hash_bytes;
using webcpp::test::allocations;

void streaming() {
    example::torrent policy;
    std::array<digest, 5> const leaves{};
    auto const before = allocations();
    trees::basic_frontier<digest, 4> frontier;
    auto const root = trees::compute_root(leaves, policy, frontier);
    auto const bad = trees::storage_size(SIZE_MAX);
    auto const empty = trees::compute_root(std::span(leaves).first(0), policy, frontier);
    auto const single = trees::compute_root(std::span(leaves).first(1), policy, frontier);
    trees::basic_frontier<digest, 2> small;
    auto const full = trees::compute_root(leaves, policy, small);
    auto const after = allocations();
    BOOST_TEST_EQ(before, after);
    BOOST_TEST(root && !bad);
    BOOST_TEST(empty.error() == error::invalid_parameters);
    BOOST_TEST(single && *single == leaves.front());
    BOOST_TEST(full.error() == error::invalid_output_size);
    BOOST_TEST_EQ(small.size(), 3U);
}

void folding() {
    using child_result = result<std::optional<std::size_t>>;
    auto const child = [](std::size_t index, std::size_t ordinal) -> child_result {
        if (index == 0 && ordinal < 2) {
            return std::optional{ordinal + 1};
        }
        return std::optional<std::size_t>{};
    };
    auto const sum = [](std::size_t index, auto values) -> result<std::size_t> {
        return values.empty() ? index : values[0] + values[1];
    };
    auto const store = [](std::size_t, std::size_t) -> result<void> { return {}; };
    auto const fail = [](std::size_t, std::size_t) -> result<void> {
        return error::backend_failure;
    };
    auto const before = allocations();
    std::array<trees::fold_frame<std::size_t, std::size_t>, 2> frames{};
    auto few = std::span(frames).first(1);
    auto const total = trees::fold_hashes(std::size_t{0}, child, sum, store, frames);
    auto const short_result = trees::fold_hashes(std::size_t{0}, child, sum, store, few);
    auto const interrupted = trees::fold_hashes(std::size_t{0}, child, sum, fail, frames);
    auto const after = allocations();
    BOOST_TEST_EQ(before, after);
    BOOST_TEST(total && *total == 3);
    BOOST_TEST(short_result.error() == error::invalid_output_size);
    BOOST_TEST(interrupted.error() == error::backend_failure);
}

void cache_storage() {
    trees::position const address{.height = 0, .offset = 0};
    auto const before = allocations();
    trees::basic_hash_cache<digest, 1> cache;
    auto const first = cache.insert_or_assign(1, address, digest{1});
    auto const full = cache.insert_or_assign(2, address, digest{2});
    auto const* saved = cache.find(1, address);
    auto const hit = saved != nullptr && *saved == digest{1} && cache.find(2, address) == nullptr;
    cache.invalidate(1, address);
    auto const stale = cache.find(1, address) != nullptr;
    cache.erase(1, address);
    // GEN-020. Guard both ends of the caller's undersized six-slot span.
    using slot = trees::node_slot<digest>;
    std::array<slot, 8> storage{};
    storage.front().value = digest{42};
    storage.back().value = digest{43};
    trees::basic_hash_tree<digest, std::span<slot>> short_store(4,
                                                                std::span(storage).subspan(1, 6));
    auto const too_small = short_store.replace(address, digest{1});
    auto const after = allocations();
    BOOST_TEST_EQ(before, after);
    BOOST_TEST(first && hit && !stale && cache.empty());
    BOOST_TEST(full.error() == error::invalid_output_size);
    BOOST_TEST(too_small.error() == error::invalid_output_size);
    BOOST_TEST(short_store.empty());
    BOOST_TEST(storage.front().value == digest{42} && !storage.front().dirty);
    BOOST_TEST(storage.back().value == digest{43} && !storage.back().dirty);
    for (auto const& cell : short_store.nodes()) {
        BOOST_TEST(!cell.dirty);
    }
}

void forest_storage() {
    namespace utr = webcpp::test::utreexo;
    utr::profile policy;
    utr::snapshot const state{.leaves = 1, .peaks = {digest{1}}};
    std::array targets{utr::node{.location = {.height = 0, .offset = 0}, .value = digest{1}}};
    std::array<utr::node, 1> pending{};
    std::array<utr::node, 1> removed{};
    std::array<utr::node, 3> added{};
    std::array<utr::point, 1> destroyed{};
    std::array<utr::node, 1> output{};
    std::array<utr::node, 1> proof{};
    trees::forest_workspace<digest> const scratch{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };
    std::array<digest, 1> const additions{digest{2}};
    auto const before = allocations();
    trees::forest_workspace<digest> const no_space{};
    auto const short_result = trees::update_forest(state, {}, {}, additions, no_space, policy);
    auto const changed = trees::update_forest(state, {}, {}, additions, scratch, policy);
    auto const after = allocations();
    BOOST_TEST_EQ(before, after);
    BOOST_TEST(short_result.error() == error::invalid_output_size);
    if (!BOOST_TEST(changed.has_value())) {
        return;
    }
    auto const start = allocations();
    auto const refreshed = trees::update_forest_proof(state, targets, {}, *changed, {}, pending,
                                                      output, proof, policy);
    auto const valid = trees::verify_forest_proof(changed->next, targets, proof, pending, policy);
    policy.fail = true;
    auto const failed = trees::verify_forest_proof(changed->next, targets, proof, pending, policy);
    auto const stop = allocations();
    BOOST_TEST_EQ(start, stop);
    BOOST_TEST(refreshed && refreshed->targets == 1 && refreshed->siblings == 1);
    BOOST_TEST(valid && *valid);
    BOOST_TEST(failed.error() == error::backend_failure);
}

struct interrupted_policy {
    using commitment_type = digest;

    static result<digest> parent(trees::position /*index*/, digest const& /*left*/,
                                 digest const& /*right*/) {
        return error::backend_failure;
    }

    static result<digest> unpaired(trees::position /*index*/, digest const& /*left*/) {
        return error::backend_failure;
    }

    static result<digest> empty_root() { return error::backend_failure; }
};

void dense_proofs() {
    example::torrent policy;
    interrupted_policy failure;
    std::array const leaves{digest{1}, digest{2}, digest{3}, digest{4}};
    auto const first = allocations();
    trees::basic_hash_tree<digest, std::array<trees::node_slot<digest>, 7>> tree(4);
    bool inserted = true;
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        inserted = inserted && trees::update_leaf(tree, i, leaves[i], policy).has_value();
    }
    auto const built = trees::recompute_dirty(tree, policy);
    auto const root = tree.root();
    auto const built_count = allocations();
    BOOST_TEST_EQ(first, built_count);
    if (!BOOST_TEST(inserted && built && root)) {
        return;
    }
    auto const before = allocations();
    trees::basic_proof<digest, 2> proof;
    trees::basic_proof<digest, 1> small;
    auto const made = trees::make_inclusion_proof(tree.view(), 0, proof);
    auto const short_output = trees::make_inclusion_proof(tree.view(), 0, small);
    auto const valid = trees::verify_inclusion(*root, leaves[0], 0, 4, proof.view(), policy);
    auto const error_result =
        trees::verify_inclusion(*root, leaves[0], 0, 4, proof.view(), failure);
    auto const changed = trees::update_leaf(tree, 0, digest{5}, policy);
    auto const interrupted = trees::recompute_dirty(tree, failure);
    auto const hidden = !tree.root();
    auto const retry = trees::recompute_dirty(tree, policy);
    auto const after = allocations();
    BOOST_TEST_EQ(before, after);
    BOOST_TEST(made && valid && *valid);
    BOOST_TEST(short_output.error() == error::invalid_output_size);
    BOOST_TEST(error_result.error() == error::backend_failure);
    BOOST_TEST(changed && !interrupted && hidden && retry);
}

}  // namespace

int main() {
    streaming();
    folding();
    cache_storage();
    dense_proofs();
    forest_storage();
    return boost::report_errors();
}
