// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/trees/forest.hpp>
#include <webcpp/hash/trees/frontier.hpp>

#include "support/hex.hpp"
#include "support/utreexo.hpp"

#include <array>
#include <boost/core/lightweight_test.hpp>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace webcpp::test::utreexo {
namespace {

static_assert(trees::binary_parent_hasher<profile, point>);
static_assert(!trees::binary_parent_hasher<digest, point>);
static_assert(std::same_as<trees::commitment_t<profile>, digest>);
static_assert(std::same_as<decltype(node::value), std::optional<digest>>);
static_assert(std::totally_ordered<point>);
static_assert(point{.height = 0, .offset = 3} < point{.height = 1, .offset = 0});

template <class Policy>
concept verifies =
    requires(snapshot state, Policy p) { trees::verify_forest_proof(state, {}, {}, {}, p); };
static_assert(verifies<profile> && !verifies<digest>);

struct reader {
    digest value{};
    bool fail{};

    result<digest> operator()(point /*location*/) const {
        if (fail) {
            return hash::error::backend_failure;
        }
        return value;
    }
};

// GEN-004. A carry must not select a writable pair overload.
struct read_only_profile : profile {
    using profile::parent;
    static result<digest> parent(point const&, digest&, digest&) = delete;
};

// UTR-001, UTR-002, UTR-003, UTR-009 and UTR-012
void construction() {
    snapshot empty;
    read_only_profile policy;
    BOOST_TEST(empty.leaves == 0 && !empty.peaks.front());
    policy.fail = true;
    auto valid = trees::verify_forest_proof(empty, {}, {}, {}, policy);
    BOOST_TEST(valid && *valid);
    policy.fail = false;

    auto left = fixture_leaf(0);
    auto right = fixture_leaf(1);
    if (!BOOST_TEST(left && right)) {
        return;
    }
    std::array<node, 4> added{};
    trees::forest_workspace<digest> const scratch{.added = added};
    auto first = trees::update_forest(empty, {}, {}, std::array<digest, 1>{*left}, scratch, policy);
    if (!BOOST_TEST(first && first->next.peaks[0] == *left)) {
        return;
    }
    auto second =
        trees::update_forest(first->next, {}, {}, std::array<digest, 1>{*right}, scratch, policy);
    if (!BOOST_TEST(second && second->next.peaks[1])) {
        return;
    }
    BOOST_TEST(to_hex(*second->next.peaks[1]) ==
               "02242b37d8e851f1e86f46790298c7097df06893d6226b7c1453c213e91717de");
    std::array<node, 2> both{
        node{.location = {.height = 0, .offset = 0}, .value = *left},
        node{.location = {.height = 0, .offset = 1}, .value = *right},
    };
    std::array<node, 2> pending{};
    auto count =
        trees::make_forest_proof<digest>(2, both, reader{.value = {}, .fail = true}, pending, {});
    BOOST_TEST(count && *count == 0);
    valid = trees::verify_forest_proof(second->next, both, {}, pending, policy);
    BOOST_TEST(valid && *valid);
    // Both targets fit the proof heap, but only one can be recorded for deletion.
    std::array<node, 1> removed{};
    auto const original = second->next;
    auto const short_trace = trees::update_forest(second->next, both, {}, {},
                                                  {.pending = pending, .removed = removed}, policy);
    BOOST_TEST(short_trace.error() == hash::error::invalid_output_size);
    BOOST_TEST(second->next.leaves == original.leaves && second->next.peaks == original.peaks);
}

// UTR-013, UTR-014 and UTR-020
void validation() {
    profile policy;
    digest const a{1};
    digest const b{2};
    digest const c{3};
    auto parent = policy.parent(point{.height = 1, .offset = 0}, a, b);
    if (!BOOST_TEST(parent.has_value())) {
        return;
    }
    snapshot const state{.leaves = 3, .peaks = {c, *parent}};
    std::array targets{
        node{.location = {.height = 0, .offset = 2}, .value = c},
        node{.location = {.height = 0, .offset = 1}, .value = b},
    };
    std::array<node, 2> pending{};
    std::array<node, 2> proof{};
    auto made = trees::make_forest_proof<digest>(3, targets, reader{.value = a}, pending, proof);
    if (!BOOST_TEST(made && *made == 1)) {
        return;
    }
    auto const witness = std::span(proof).first(1);
    auto valid = trees::verify_forest_proof(state, targets, witness, pending, policy);
    BOOST_TEST(valid && *valid);
    auto swap_roots = state;
    std::swap(swap_roots.peaks[0], swap_roots.peaks[1]);
    valid = trees::verify_forest_proof(swap_roots, targets, witness, pending, policy);
    BOOST_TEST(valid && !*valid);
    BOOST_TEST(!trees::verify_forest_proof(state, targets, proof, pending, policy));
    BOOST_TEST(!trees::verify_forest_proof(state, targets, {}, pending, policy));
    BOOST_TEST(!trees::verify_forest_proof(state, targets, witness, {}, policy));
    BOOST_TEST(!trees::make_forest_proof<digest>(3, targets, reader{}, pending, {}));
    BOOST_TEST(
        trees::make_forest_proof<digest>(3, targets, reader{{}, true}, pending, proof).error() ==
        hash::error::backend_failure);
    proof[0].location.offset = 1;
    BOOST_TEST(!trees::verify_forest_proof(state, targets, witness, pending, policy));
    auto const original = state;
    BOOST_TEST(trees::update_forest(state, targets, witness, std::array<digest, 1>{b},
                                    {.pending = pending}, policy)
                   .error() == hash::error::invalid_parameters);
    proof[0].location.offset = 0;
    proof[0].value = c;
    auto const failed = trees::update_forest(state, targets, witness, std::array<digest, 1>{b},
                                             {.pending = pending}, policy);
    BOOST_TEST(!failed && failed.error() == hash::error::invalid_parameters);
    BOOST_TEST(state.leaves == original.leaves && state.peaks == original.peaks);
    policy.fail = true;
    BOOST_TEST(trees::verify_forest_proof(state, targets, witness, pending, policy).error() ==
               hash::error::backend_failure);
    policy.fail = false;
    targets[1] = targets[0];
    BOOST_TEST(!trees::verify_forest_proof(state, targets, {}, pending, policy));
    targets[1].location = {.height = 0, .offset = 3};
    BOOST_TEST(!trees::verify_forest_proof(state, targets, {}, pending, policy));
    targets[1].location = {.height = 64, .offset = 0};
    BOOST_TEST(!trees::verify_forest_proof(state, targets, {}, pending, policy));
    targets[0].location = {.height = 0, .offset = 1};
    targets[1].location = {.height = 1, .offset = 0};
    BOOST_TEST(!trees::verify_forest_proof(state, targets, witness, pending, policy));
}

// UTR-016, UTR-017 and UTR-019
void transitions() {
    profile policy;
    digest const a{1};
    digest const b{2};
    digest const c{3};
    digest const d{4};
    auto parent = policy.parent(point{.height = 1, .offset = 0}, a, b);
    if (!BOOST_TEST(parent.has_value())) {
        return;
    }
    snapshot const state{.leaves = 2, .peaks = {std::nullopt, *parent}};
    std::array<node, 2> pending{};
    std::array<node, 2> removed{};
    std::array<node, 2> targets{};
    std::array<node, 2> proof{};
    std::array<node, 4> added{};
    std::array<point, 1> destroyed{};
    trees::forest_workspace<digest> const scratch{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };
    std::array left{node{.location = {.height = 0, .offset = 0}, .value = a}};
    std::array right{node{.location = {.height = 0, .offset = 1}, .value = b}};
    auto first = trees::update_forest(state, left, right, {}, scratch, policy);
    if (!BOOST_TEST(first && first->next.leaves == 2 && first->next.peaks[1] == b)) {
        return;
    }
    auto refreshed =
        trees::update_forest_proof(state, right, left, *first, {}, pending, targets, proof, policy);
    if (!BOOST_TEST(refreshed && refreshed->targets == 1 && refreshed->siblings == 0)) {
        return;
    }
    BOOST_TEST(targets[0].location.height == 1 && targets[0].value == b);
    auto const survivor = std::span(targets).first(1);
    auto vacant = trees::update_forest(first->next, survivor, {}, {}, scratch, policy);
    BOOST_TEST(vacant && vacant->next.leaves == 2 && !vacant->next.peaks[1]);
    auto mixed = trees::update_forest(first->next, survivor, {}, std::array{c, d}, scratch, policy);
    if (!BOOST_TEST(mixed && mixed->next.leaves == 4 && mixed->destroyed.size() == 1)) {
        return;
    }
    auto new_root = policy.parent(point{.height = 2, .offset = 0}, c, d);
    BOOST_TEST(new_root && mixed->next.peaks[2] == *new_root);
    std::array<node, 2> output{};
    refreshed =
        trees::update_forest_proof(first->next, survivor, {}, *mixed, std::array<std::size_t, 1>{1},
                                   pending, output, proof, policy);
    BOOST_TEST(refreshed && refreshed->targets == 1 && refreshed->siblings == 1 &&
               output[0].value == d && proof[0].value == c);
}

void bounds() {
    auto limits = trees::forest_requirements(2, 4);
    BOOST_TEST(limits && limits->pending == 2 && limits->proof >= 124 && limits->removed >= 126 &&
               limits->added >= 7 && limits->destroyed >= 1);
    auto const maximum = std::numeric_limits<std::size_t>::max();
    BOOST_TEST(!trees::forest_requirements(maximum, 1));
    BOOST_TEST(!trees::forest_requirements(1, maximum));
    snapshot state{.leaves = (std::uint64_t{1} << 63U) - 1};
    profile policy;
    std::array values{digest{1}, digest{2}};
    BOOST_TEST(trees::update_forest(state, {}, {}, values, {}, policy).error() ==
               hash::error::input_too_long);
    BOOST_TEST(trees::update_forest({}, {}, {}, values, {}, policy).error() ==
               hash::error::invalid_output_size);
    ++state.leaves;
    BOOST_TEST(trees::update_forest(state, {}, {}, {}, {}, policy).error() ==
               hash::error::input_too_long);
    BOOST_TEST(trees::verify_forest_proof(state, {}, {}, {}, policy).error() ==
               hash::error::invalid_parameters);
    BOOST_TEST(trees::make_forest_proof<digest>(state.leaves, {}, reader{}, {}, {}).error() ==
               hash::error::input_too_long);
    state.leaves = 0;
    state.peaks[0] = digest{};
    BOOST_TEST(!trees::verify_forest_proof(state, {}, {}, {}, policy));
}

void check_peaks(trees::basic_frontier<digest, 4> const& frontier, snapshot const& state,
                 std::uint8_t index) {
    for (std::size_t h = 0; h < 4; ++h) {
        BOOST_TEST(frontier.peak(h) == state.peaks[h]);
    }
    BOOST_TEST(state.leaves == index + 1U);
    for (std::size_t h = state.peaks.size(); h > 0; --h) {
        BOOST_TEST(state.peaks[h - 1].has_value() == (((state.leaves >> (h - 1)) & 1U) != 0));
    }
    if (index == 7 && BOOST_TEST(state.peaks[3].has_value())) {
        BOOST_TEST(to_hex(*state.peaks[3]) ==
                   "b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42");
    }
}

// A cleared peak cannot promote nodes from a distinct, incomplete tree.
// Regression from UTR-019 differential case 70, seed 0xC0FFEE.
void vacant_peak() {
    profile policy;
    digest const value{1};
    digest const survivor{2};
    snapshot const state{.leaves = 3, .peaks = {survivor, value}};
    std::array erase{node{.location = {.height = 1, .offset = 0}, .value = value}};
    std::array keep{node{.location = {.height = 0, .offset = 2}, .value = survivor}};
    std::array<node, 1> pending{};
    std::array<node, 1> removed{};
    std::array<node, 1> output{};
    auto change = trees::update_forest(state, erase, {}, {},
                                       {.pending = pending, .removed = removed}, policy);
    if (!BOOST_TEST(change.has_value())) {
        return;
    }
    auto size =
        trees::update_forest_proof(state, keep, {}, *change, {}, pending, output, {}, policy);
    BOOST_TEST(size && size->targets == 1 && output[0].location == keep[0].location);
}

// UTR-004, UTR-005, UTR-006 and UTR-007
void prefixes() {
    trees::basic_frontier<digest, 4> frontier;
    profile policy;
    snapshot state;
    std::array<node, 10> added{};
    for (std::uint8_t index = 0; index < 15; ++index) {
        auto value = fixture_leaf(index);
        if (!BOOST_TEST(value.has_value())) {
            return;
        }
        auto updated = trees::update_forest(state, {}, {}, std::array<digest, 1>{*value},
                                            {.added = added}, policy);
        if (!BOOST_TEST(updated.has_value())) {
            return;
        }
        state = updated->next;
        if (!BOOST_TEST(frontier.append(*value, policy).has_value())) {
            return;
        }
        check_peaks(frontier, state, index);
    }
}

// The mixed-row examples from libutreexo's test/state_tests.cpp.
void canonical_positions() {
    reader const lookup{};
    std::array<node, 7> targets{};
    std::array<node, 7> pending{};
    std::array<node, 7> output{};
    std::array<std::uint64_t, 7> const positions{0, 2, 3, 6, 8, 10, 11};
    for (std::size_t i = 0; i < positions.size(); ++i) {
        targets[i] = {.location = {.height = 0, .offset = positions[i]}, .value = digest{1}};
    }
    auto count =
        trees::make_forest_proof<digest>(15, std::span(targets).first(1), lookup, pending, output);
    if (!BOOST_TEST(count && *count == 3)) {
        return;
    }
    BOOST_TEST((output[0].location == point{0, 1}));
    BOOST_TEST((output[1].location == point{1, 1}));
    BOOST_TEST((output[2].location == point{2, 1}));
    count = trees::make_forest_proof<digest>(15, targets, lookup, pending, output);
    if (!BOOST_TEST(count && *count == 4)) {
        return;
    }
    BOOST_TEST((output[0].location == point{0, 1}));
    BOOST_TEST((output[1].location == point{0, 7}));
    BOOST_TEST((output[2].location == point{0, 9}));
    BOOST_TEST((output[3].location == point{1, 2}));
}

void short_carries(snapshot const& state, std::span<digest const> input, std::span<node> added,
                   profile& policy) {
    auto const original = state;
    // The carry records the new leaf, the previous peak and their parent.
    for (std::size_t const capacity : {1U, 2U}) {
        auto const short_trace =
            trees::update_forest(state, {}, {}, input, {.added = added.first(capacity)}, policy);
        BOOST_TEST(short_trace.error() == hash::error::invalid_output_size);
        BOOST_TEST(state.leaves == original.leaves && state.peaks == original.peaks);
    }
}

// UTR-014, UTR-019, UTR-020. A failed refresh must leave the old proof reusable.
void rejection() {
    profile policy;
    digest const a{1};
    digest const b{2};
    std::array<node, 2> pending{};
    std::array<node, 2> proof{};
    std::array<node, 2> targets{};
    std::array<node, 2> removed{};
    std::array<node, 4> added{};
    std::array<point, 1> destroyed{};
    trees::forest_workspace<digest> const scratch{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };
    std::array left{node{.location = {.height = 0, .offset = 0}, .value = a}};
    snapshot state{.leaves = 1, .peaks = {a}};
    auto const original = state;
    auto input = std::array<digest, 1>{b};
    short_carries(state, input, added, policy);
    auto failed = trees::update_forest(state, left, {}, input, {.pending = pending}, policy);
    BOOST_TEST(!failed && failed.error() == hash::error::invalid_output_size);
    failed = trees::update_forest(
        state, left, {}, input,
        {.pending = pending, .removed = removed, .added = added, .destroyed = {}}, policy);
    BOOST_TEST(!failed && failed.error() == hash::error::invalid_output_size);
    auto changed = trees::update_forest(state, {}, {}, input, scratch, policy);
    if (!BOOST_TEST(changed.has_value())) {
        return;
    }
    std::array<std::size_t, 1> const remember{0};
    auto invalid = left;
    invalid.front().location.offset = 1;
    BOOST_TEST(trees::update_forest_proof(state, invalid, {}, *changed, {}, pending, targets, proof,
                                          policy)
                   .error() == hash::error::invalid_parameters);
    // UTR-018, UTR-019. Reject a trace for a different history or malformed peak set.
    // Each transition owns 63 peak slots. Reuse one copy on the wasm debug stack.
    auto transition = *changed;
    auto const reject = [&] {
        BOOST_TEST(trees::update_forest_proof(state, left, {}, transition, {}, pending, targets,
                                              proof, policy)
                       .error() == hash::error::invalid_parameters);
    };
    ++transition.previous_leaves;
    reject();
    transition = *changed;
    transition.next.leaves = 0;
    transition.next.peaks[1].reset();
    reject();
    transition = *changed;
    transition.next.peaks[0] = a;
    reject();
    transition = *changed;
    transition.added = {};
    BOOST_TEST(
        trees::update_forest_proof(state, left, {}, transition, {}, pending, targets, proof, policy)
            .error() == hash::error::invalid_parameters);
    BOOST_TEST(trees::update_forest_proof(state, {}, {}, transition, remember, pending, targets,
                                          proof, policy)
                   .error() == hash::error::invalid_parameters);
    BOOST_TEST(
        trees::update_forest_proof(state, {}, {}, *changed, remember, pending, {}, proof, policy)
            .error() == hash::error::invalid_output_size);
    policy.fail = true;
    BOOST_TEST(
        trees::update_forest_proof(state, left, {}, *changed, {}, pending, targets, proof, policy)
            .error() == hash::error::backend_failure);
    policy.fail = false;
    auto const retry = trees::update_forest_proof(state, left, {}, *changed, remember, pending,
                                                  targets, proof, policy);
    BOOST_TEST(retry && retry->targets == 2 && retry->siblings == 0 && targets[0].value == a &&
               targets[1].value == b);
    std::array<std::size_t, 1> bad_index{1};
    BOOST_TEST(!trees::update_forest_proof(state, left, {}, *changed, bad_index, pending, targets,
                                           proof, policy));
    BOOST_TEST(
        !trees::update_forest_proof(state, left, {}, *changed, {}, pending, {}, proof, policy));
    BOOST_TEST(
        !trees::update_forest_proof(state, left, {}, *changed, {}, pending, targets, {}, policy));
    auto stale = state;
    stale.peaks[0] = b;
    BOOST_TEST(!trees::update_forest_proof(stale, left, {}, *changed, {}, pending, targets, proof,
                                           policy));
    changed->next.peaks[1] = a;
    BOOST_TEST(!trees::update_forest_proof(state, left, {}, *changed, {}, pending, targets, proof,
                                           policy));
    policy.fail = true;
    failed = trees::update_forest(state, {}, {}, input, scratch, policy);
    BOOST_TEST(!failed && failed.error() == hash::error::backend_failure);
    BOOST_TEST(state.leaves == original.leaves && state.peaks == original.peaks);
}

}  // namespace
}  // namespace webcpp::test::utreexo

int main() {
    using namespace webcpp::test::utreexo;
    construction();
    validation();
    transitions();
    vacant_peak();
    bounds();
    rejection();
    prefixes();
    canonical_positions();
    return boost::report_errors();
}
