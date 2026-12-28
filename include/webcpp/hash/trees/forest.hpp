// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Bounded updates of a forest of perfect binary trees. */
#ifndef WEBCPP_HASH_TREES_FOREST_HPP
#define WEBCPP_HASH_TREES_FOREST_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::hash::trees {

/** Coordinates on one row of a binary forest, including promoted commitments. */
struct forest_position {
    /** Zero at the leaves, at most 62. */
    std::size_t height{};
    /** Zero-based column from the left edge of the entire row. */
    std::uint64_t offset{};

    /**
     Orders positions by height and then by column.
     @param other_position The position to compare.
     @return The ordering of the coordinates.
    */
    constexpr auto operator<=>(forest_position const& other_position) const = default;
};

/**
 A commitment at a known forest position.
 @tparam Commitment Copyable value including any authenticated metadata.
*/
template <class Commitment>
struct forest_node {
    /** Row and column. */
    forest_position location{};
    /** Empty for an erased subtree, independent of the digest bytes. */
    std::optional<Commitment> value{};
};

/**
 A collection of trusted roots indexed by height.
 @tparam Commitment The value of an occupied root.
*/
template <class Commitment>
struct forest_snapshot {
    /** Historical additions, less than two to the power 63. */
    std::uint64_t leaves{};
    /** Slots at set bits, read from high to low, including vacant roots. */
    std::array<std::optional<Commitment>, 63> peaks{};
};

/** Bounds on caller-owned forest buffers in elements. */
struct forest_limits {
    /** Pending node slots for the reduction heap. */
    std::size_t pending{};
    /** Sibling nodes needed by the multiproof. */
    std::size_t proof{};
    /** Nodes recomputed during removal, including targets. */
    std::size_t removed{};
    /** Nodes inserted or consumed in carries. */
    std::size_t added{};
    /** Positions of empty peaks consumed by carries. */
    std::size_t destroyed{};
};

/** Lengths of the output prefixes of a refreshed forest proof. */
struct forest_proof_size {
    /** Target nodes after deletions and additions. */
    std::size_t targets{};
    /** Canonical auxiliary nodes. */
    std::size_t siblings{};
};

/**
 Disjoint spans supplied for an authenticated batch update.
 @tparam Commitment The values stored in each buffer.
*/
template <class Commitment>
struct forest_workspace {
    /** Heap storage, one slot per target. */
    std::span<forest_node<Commitment>> pending{};
    /** Storage for the removal trace. */
    std::span<forest_node<Commitment>> removed{};
    /** Storage for the insertion trace. */
    std::span<forest_node<Commitment>> added{};
    /** Storage for consumed empty peak positions. */
    std::span<forest_position> destroyed{};
};

/**
 A candidate snapshot and the trace needed by holders of cached proofs.

 The spans expire upon reuse or release of the original workspace.
 @tparam Commitment The values committed by this forest.
*/
template <class Commitment>
struct forest_update {
    /** Candidate state owned by this object. */
    forest_snapshot<Commitment> next{};
    /** Historical count before this transition. */
    std::uint64_t previous_leaves{};
    /** Updated commitments at their former positions. */
    std::span<forest_node<Commitment> const> removed{};
    /** Added commitments and carry participants at their final positions. */
    std::span<forest_node<Commitment> const> added{};
    /** Empty peak positions consumed in carry order. */
    std::span<forest_position const> destroyed{};
};

namespace detail {

/** Upper bound shared by local and fixed-height forest layouts. */
inline constexpr auto forest_limit = std::uint64_t{1} << 63U;

/** Checks the peak slots independently of which roots the proof covers. */
template <class Commitment>
[[nodiscard]] constexpr bool valid_snapshot(forest_snapshot<Commitment> const& trusted_state) {
    if (trusted_state.leaves >= forest_limit) {
        return false;
    }
    for (std::size_t row_index = 0; row_index < trusted_state.peaks.size(); ++row_index) {
        if (trusted_state.peaks[row_index] && ((trusted_state.leaves >> row_index) & 1U) == 0) {
            return false;
        }
    }
    return true;
}

/** Pops the first node in row-major order. */
template <class Commitment>
[[nodiscard]] forest_node<Commitment> pop_forest_node(
    std::span<forest_node<Commitment>>& active_nodes) {
    std::ranges::pop_heap(active_nodes, std::ranges::greater{}, &forest_node<Commitment>::location);
    auto first_node = std::move(active_nodes.back());
    active_nodes = active_nodes.first(active_nodes.size() - 1);
    return first_node;
}

/** Validates targets before the walk and builds a disjoint work heap. */
template <class Commitment>
[[nodiscard]] boost::system::result<void> prepare_forest(
    std::uint64_t leaf_count, std::span<forest_node<Commitment> const> target_nodes,
    std::span<forest_node<Commitment>> pending_nodes, bool erase_targets) {
    if (leaf_count >= forest_limit) {
        return error::input_too_long;
    }
    if (pending_nodes.size() < target_nodes.size()) {
        return error::invalid_output_size;
    }
    auto const active_nodes = pending_nodes.first(target_nodes.size());
    for (std::size_t node_index = 0; node_index < target_nodes.size(); ++node_index) {
        auto const& target_node = target_nodes[node_index];
        auto const node_position = target_node.location;
        if (!target_node.value || node_position.height >= 63 ||
            node_position.offset >= (leaf_count >> node_position.height)) {
            return error::invalid_parameters;
        }
        active_nodes[node_index] = target_node;
        if (erase_targets) {
            active_nodes[node_index].value.reset();
        }
    }
    std::ranges::make_heap(active_nodes, std::ranges::greater{},
                           &forest_node<Commitment>::location);
    return {};
}

/** Walks the union of paths, consuming a helper only when a sibling is missing. */
template <class Commitment, class Read, class Combine, class Visit>
[[nodiscard]] boost::system::result<void> reduce_forest(
    std::uint64_t leaf_count, std::span<forest_node<Commitment> const> target_nodes,
    std::span<forest_node<Commitment>> pending_nodes, bool erase_targets, Read read_sibling,
    Combine combine_nodes, Visit visit_node) {
    auto const prepared_result =
        prepare_forest(leaf_count, target_nodes, pending_nodes, erase_targets);
    if (!prepared_result) {
        return prepared_result.error();
    }
    auto active_nodes = pending_nodes.first(target_nodes.size());
    std::optional<forest_position> last_position;
    while (!active_nodes.empty()) {
        auto first_node = pop_forest_node(active_nodes);
        auto const node_position = first_node.location;
        if (last_position && *last_position >= node_position) {
            return error::invalid_parameters;
        }
        last_position = node_position;
        auto const row_width = leaf_count >> node_position.height;
        bool const is_peak = (row_width & 1U) != 0 && node_position.offset == row_width - 1;
        if (!visit_node(first_node, is_peak)) {
            return error::invalid_output_size;
        }
        if (is_peak) {
            continue;
        }
        forest_position const sibling_position{node_position.height, node_position.offset ^ 1U};
        forest_node<Commitment> other_node{sibling_position};
        if (!active_nodes.empty() && active_nodes.front().location == sibling_position) {
            other_node = pop_forest_node(active_nodes);
            last_position = sibling_position;
            if (!visit_node(other_node, false)) {
                return error::invalid_output_size;
            }
        } else {
            auto input_value = read_sibling(sibling_position);
            if (!input_value) {
                return input_value.error();
            }
            other_node.value = std::move(*input_value);
        }
        if ((node_position.offset & 1U) != 0) {
            std::swap(first_node, other_node);
        }
        forest_position const parent_position{node_position.height + 1, node_position.offset / 2};
        auto parent_result = combine_nodes(parent_position, first_node.value, other_node.value);
        if (!parent_result) {
            return parent_result.error();
        }
        active_nodes = pending_nodes.first(active_nodes.size() + 1);
        active_nodes.back() = {parent_position, std::move(*parent_result)};
        std::ranges::push_heap(active_nodes, std::ranges::greater{},
                               &forest_node<Commitment>::location);
    }
    return {};
}

/** Reduces a positioned proof with target values or with tombstones. */
template <class Policy, class Visit>
[[nodiscard]] boost::system::result<void> reduce_witness(
    std::uint64_t leaf_count, std::span<forest_node<commitment_t<Policy>> const> target_nodes,
    std::span<forest_node<commitment_t<Policy>> const> proof_nodes,
    std::span<forest_node<commitment_t<Policy>>> pending_nodes, Policy& tree_policy,
    bool erase_targets, Visit visit_node) {
    using value_type = commitment_t<Policy>;
    auto const read_sibling =
        [&](forest_position node_position) -> boost::system::result<value_type> {
        if (proof_nodes.empty() || proof_nodes.front().location != node_position ||
            !proof_nodes.front().value) {
            return error::invalid_parameters;
        }
        auto next_value = *proof_nodes.front().value;
        proof_nodes = proof_nodes.subspan(1);
        return next_value;
    };
    auto const combine_nodes = [&](forest_position parent_position,
                                   std::optional<value_type> const& left_value,
                                   std::optional<value_type> const& right_value)
        -> boost::system::result<std::optional<value_type>> {
        if (!left_value || !right_value) {
            return left_value ? left_value : right_value;
        }
        auto parent_result =
            detail::combine_pair(tree_policy, parent_position, *left_value, *right_value);
        if (!parent_result) {
            return parent_result.error();
        }
        return std::optional<value_type>{std::move(*parent_result)};
    };
    auto const traversal_result =
        reduce_forest(leaf_count, target_nodes, pending_nodes, erase_targets, read_sibling,
                      combine_nodes, visit_node);
    if (!traversal_result) {
        return traversal_result.error();
    }
    if (!proof_nodes.empty()) {
        return error::invalid_parameters;
    }
    return {};
}

/** Drops the bit of an erased sibling from the path of a surviving node. */
[[nodiscard]] constexpr forest_position promote_node(forest_position node_position,
                                                     forest_position empty_position) {
    if (empty_position.height >= 63 || node_position.height > empty_position.height) {
        return node_position;
    }
    auto const levels_below = empty_position.height - node_position.height;
    if ((node_position.offset >> levels_below) != (empty_position.offset ^ 1U)) {
        return node_position;
    }
    auto const suffix_mask = (std::uint64_t{1} << levels_below) - 1;
    return {
        .height = node_position.height + 1,
        .offset =
            ((node_position.offset >> 1U) & ~suffix_mask) | (node_position.offset & suffix_mask),
    };
}

/** Maps a previous position through deletions and through consumed peaks. */
template <class Commitment>
[[nodiscard]] forest_position remap_position(forest_position node_position,
                                             forest_update<Commitment> const& state_change,
                                             bool new_leaf = false) {
    if (!new_leaf) {
        for (auto const& node_change : state_change.removed) {
            // An erased peak cannot move a different tree until a later carry.
            auto const erased_node = node_change.location;
            if (!node_change.value && erased_node.height < 63 &&
                (erased_node.offset ^ 1U) < (state_change.previous_leaves >> erased_node.height)) {
                node_position = promote_node(node_position, erased_node);
            }
        }
    }
    for (auto const empty_position : state_change.destroyed) {
        node_position = promote_node(node_position, empty_position);
    }
    return node_position;
}

/** Looks up an exact position in a sorted trace. */
template <class Commitment>
[[nodiscard]] forest_node<Commitment> const* forest_find(
    std::span<forest_node<Commitment> const> node_span, forest_position node_position) {
    auto const node_iterator =
        std::ranges::lower_bound(node_span, node_position, {}, &forest_node<Commitment>::location);
    return node_iterator == node_span.end() || node_iterator->location != node_position
               ? nullptr
               : std::addressof(*node_iterator);
}

/** Moves the surviving right subtree up one row, recording the vacant peak. */
template <class Commitment>
[[nodiscard]] bool promote_subtree(forest_workspace<Commitment> work_space, std::size_t added_count,
                                   std::size_t& destroyed_count, forest_position left_position) {
    if (destroyed_count == work_space.destroyed.size()) {
        return false;
    }
    work_space.destroyed[destroyed_count++] = left_position;
    for (auto& added_node : work_space.added.first(added_count)) {
        added_node.location = promote_node(added_node.location, left_position);
    }
    return true;
}

/** Inserts a batch while logging each created node and each old peak used. */
template <class Policy>
[[nodiscard]] boost::system::result<void> insert_forest(
    forest_update<commitment_t<Policy>>& state_change,
    std::span<commitment_t<Policy> const> new_values,
    forest_workspace<commitment_t<Policy>> work_space, Policy& tree_policy) {
    auto& next_state = state_change.next;
    std::size_t added_count = 0;
    std::size_t destroyed_count = 0;
    for (auto const& leaf_value : new_values) {
        if (added_count == work_space.added.size()) {
            return error::invalid_output_size;
        }
        auto current_value = leaf_value;
        forest_position current_position{0, next_state.leaves};
        work_space.added[added_count++] = {current_position, current_value};
        while (((next_state.leaves >> current_position.height) & 1U) != 0) {
            auto& previous_peak = next_state.peaks[current_position.height];
            forest_position const left_position{
                .height = current_position.height,
                .offset = current_position.offset - 1,
            };
            current_position = {
                .height = current_position.height + 1,
                .offset = current_position.offset / 2,
            };
            if (!previous_peak) {
                if (!promote_subtree(work_space, added_count, destroyed_count, left_position)) {
                    return error::invalid_output_size;
                }
                continue;
            }
            // An earlier carry in this batch already logged its own peak.
            if (left_position.offset < (state_change.previous_leaves >> left_position.height)) {
                if (added_count == work_space.added.size()) {
                    return error::invalid_output_size;
                }
                work_space.added[added_count++] = {left_position, previous_peak};
            }
            if (added_count == work_space.added.size()) {
                return error::invalid_output_size;
            }
            auto parent_result =
                detail::combine_pair(tree_policy, current_position, *previous_peak, current_value);
            if (!parent_result) {
                return parent_result.error();
            }
            previous_peak.reset();
            current_value = std::move(*parent_result);
            work_space.added[added_count++] = {current_position, current_value};
        }
        next_state.peaks[current_position.height] = std::move(current_value);
        ++next_state.leaves;
    }
    auto const added_nodes = work_space.added.first(added_count);
    std::ranges::sort(added_nodes, {}, &forest_node<commitment_t<Policy>>::location);
    state_change.added = added_nodes;
    state_change.destroyed = work_space.destroyed.first(destroyed_count);
    return {};
}

/** Finds a sibling among the new nodes, affected parents and surviving old proof. */
template <class Commitment>
[[nodiscard]] boost::system::result<Commitment> refreshed_sibling(
    forest_position node_position, forest_update<Commitment> const& state_change,
    std::span<forest_node<Commitment> const> proof_nodes) {
    auto const* added_node = forest_find(state_change.added, node_position);
    if (added_node && added_node->value) {
        return *added_node->value;
    }
    for (auto const& removed_node : state_change.removed) {
        if (removed_node.value &&
            remap_position(removed_node.location, state_change) == node_position) {
            return *removed_node.value;
        }
    }
    for (auto const& old_node : proof_nodes) {
        if (old_node.value && !forest_find(state_change.removed, old_node.location) &&
            remap_position(old_node.location, state_change) == node_position) {
            return *old_node.value;
        }
    }
    return error::invalid_parameters;
}
}  // namespace detail

/**
 Computes conservative upper bounds on the forest buffers in constant time.
 @param target_count Number of targets.
 @param addition_count Number of new commitments.
 @return Buffer lengths or input_too_long on overflow.
*/
[[nodiscard]] inline boost::system::result<forest_limits> forest_requirements(
    std::size_t target_count, std::size_t addition_count) {
    constexpr auto size_limit = std::numeric_limits<std::size_t>::max();
    if (target_count > size_limit / 64 || addition_count > (size_limit - 126) / 2) {
        return error::input_too_long;
    }
    return forest_limits{
        .pending = target_count,
        .proof = target_count * 63,
        .removed = target_count * 64,
        .added = addition_count == 0 ? 0 : (2 * addition_count) + 126,
        .destroyed = addition_count == 0 ? std::size_t{0} : std::size_t{63},
    };
}

/**
 Emits the minimum ordered set of siblings for a batch of disjoint targets.

 Targets may be unsorted and include promoted positions. With t targets,
 the heap uses t slots and at most 63 t lookups and O(t log(t + 2)) comparisons
 per row. Output and scratch are unspecified on failure.
 @tparam Commitment Copyable node value, specified explicitly.
 @tparam Lookup Returns result of Commitment for the requested position.
 @param leaf_count Historical additions.
 @param target_nodes Occupied positions and their values.
 @param node_lookup Reader called once per missing sibling.
 @param pending_nodes Scratch slots, disjoint from all other spans.
 @param proof_output Destination disjoint from the inputs.
 @return Sibling count or a geometry, capacity or lookup error.
*/
template <class Commitment, class Lookup>
    requires std::same_as<std::invoke_result_t<Lookup&, forest_position>,
                          boost::system::result<Commitment>>
[[nodiscard]] boost::system::result<std::size_t> make_forest_proof(
    std::uint64_t leaf_count, std::span<forest_node<Commitment> const> target_nodes,
    Lookup&& node_lookup, std::span<forest_node<Commitment>> pending_nodes,
    std::span<forest_node<Commitment>> proof_output) {
    std::size_t output_count = 0;
    auto const read_sibling =
        [&](forest_position node_position) -> boost::system::result<Commitment> {
        if (output_count == proof_output.size()) {
            return error::invalid_output_size;
        }
        auto input_value = std::invoke(node_lookup, node_position);
        if (!input_value) {
            return input_value.error();
        }
        proof_output[output_count++] = {node_position, *input_value};
        return input_value;
    };
    // Proof generation needs geometry alone, so no parent hash is computed.
    auto const omit_parent = [](forest_position, auto const&,
                                auto const&) -> boost::system::result<std::optional<Commitment>> {
        return std::optional<Commitment>{};
    };
    auto const traversal_result =
        detail::reduce_forest(leaf_count, target_nodes, pending_nodes, false, read_sibling,
                              omit_parent, [](auto const&, bool) { return true; });
    if (!traversal_result) {
        return traversal_result.error();
    }
    return output_count;
}

/**
 Verifies a forest multiproof against the trusted root for each covered slot.

 A batch of t targets needs at most 63 t hashes and O(t log(t + 2)) comparisons per row.
 @tparam Policy Ordered, position-independent parent policy with comparable values.
 @param trusted_state Root slots and historical count.
 @param target_nodes Occupied target positions with their claimed commitments.
 @param proof_nodes Occupied siblings in ascending position order.
 @param pending_nodes Disjoint scratch with one slot per target.
 @param tree_policy Combines two present children.
 @return True on agreement, false on mismatch, or an error for an invalid
 shape, short workspace, malformed proof or backend failure.
*/
template <class Policy>
    requires binary_parent_hasher<Policy, forest_position>
[[nodiscard]] boost::system::result<bool> verify_forest_proof(
    forest_snapshot<commitment_t<Policy>> const& trusted_state,
    std::span<forest_node<commitment_t<Policy>> const> target_nodes,
    std::span<forest_node<commitment_t<Policy>> const> proof_nodes,
    std::span<forest_node<commitment_t<Policy>>> pending_nodes, Policy& tree_policy) {
    if (!detail::valid_snapshot(trusted_state)) {
        return error::invalid_parameters;
    }
    bool all_match = true;
    auto const visit_node = [&](auto const& current_node, bool is_peak) {
        if (is_peak && current_node.value != trusted_state.peaks[current_node.location.height]) {
            all_match = false;
        }
        return true;
    };
    auto const verified_result =
        detail::reduce_witness(trusted_state.leaves, target_nodes, proof_nodes, pending_nodes,
                               tree_policy, false, visit_node);
    if (!verified_result) {
        return verified_result.error();
    }
    return all_match;
}

/**
 Authenticates and removes a batch before appending new commitments.

 The input snapshot remains unchanged. The workspace contents are unspecified on failure.
 The update costs two proof reductions, amortized constant carries per addition
 and sorting of the insertion trace. Each empty peak may move a subtree once.
 @tparam Policy Ordered, position-independent parent policy with comparable values.
 @param trusted_state State to authenticate before deleting.
 @param target_nodes Occupied deletion targets, with their values.
 @param proof_nodes Canonical siblings of the deletion targets.
 @param new_values Prehashed additions in insertion order.
 @param work_space Disjoint scratch and trace buffers, separate from the inputs.
 @param tree_policy Combines two present children.
 @return Candidate snapshot and borrowed trace, or a proof, capacity, size or backend error.
*/
template <class Policy>
    requires binary_parent_hasher<Policy, forest_position>
[[nodiscard]] boost::system::result<forest_update<commitment_t<Policy>>> update_forest(
    forest_snapshot<commitment_t<Policy>> const& trusted_state,
    std::span<forest_node<commitment_t<Policy>> const> target_nodes,
    std::span<forest_node<commitment_t<Policy>> const> proof_nodes,
    std::span<commitment_t<Policy> const> new_values,
    forest_workspace<commitment_t<Policy>> work_space, Policy& tree_policy) {
    if (trusted_state.leaves >= detail::forest_limit ||
        new_values.size() >= detail::forest_limit - trusted_state.leaves) {
        return error::input_too_long;
    }
    auto proof_result = verify_forest_proof(trusted_state, target_nodes, proof_nodes,
                                            work_space.pending, tree_policy);
    if (!proof_result) {
        return proof_result.error();
    }
    if (!*proof_result) {
        return error::invalid_parameters;
    }
    forest_update<commitment_t<Policy>> state_change{trusted_state, trusted_state.leaves};
    std::size_t removed_count = 0;
    auto const visit_node = [&](auto const& current_node, bool is_peak) {
        if (removed_count == work_space.removed.size()) {
            return false;
        }
        work_space.removed[removed_count++] = current_node;
        if (is_peak) {
            state_change.next.peaks[current_node.location.height] = current_node.value;
        }
        return true;
    };
    auto const removal_result =
        detail::reduce_witness(trusted_state.leaves, target_nodes, proof_nodes, work_space.pending,
                               tree_policy, true, visit_node);
    if (!removal_result) {
        return removal_result.error();
    }
    state_change.removed = work_space.removed.first(removed_count);
    auto const insertion_result =
        detail::insert_forest(state_change, new_values, work_space, tree_policy);
    if (!insertion_result) {
        return insertion_result.error();
    }
    return state_change;
}

/**
 Rebuilds a retained proof from a trusted transition and checks both anchors.

 The operation drops deleted targets and adds the requested new members.
 It may scan the prior proof and change trace per sibling to avoid an index.
 Output prefixes are usable only on success. All writable spans must be
 disjoint from one another, the inputs and the trace.
 @tparam Policy Ordered, position-independent parent policy with comparable values.
 @param trusted_state The previous trusted snapshot.
 @param target_nodes Previously retained targets.
 @param proof_nodes Their canonical siblings.
 @param state_change The successful transition from trusted_state with live trace.
 @param remember_indices Distinct zero-based indices into this batch of additions.
 @param pending_nodes Scratch sufficient for either set of targets.
 @param target_output Destination for surviving and remembered targets.
 @param proof_output Destination for canonical siblings.
 @param tree_policy Combines two present children.
 @return Target and proof lengths or an input, capacity or backend error.
*/
template <class Policy>
    requires binary_parent_hasher<Policy, forest_position>
[[nodiscard]] boost::system::result<forest_proof_size> update_forest_proof(
    forest_snapshot<commitment_t<Policy>> const& trusted_state,
    std::span<forest_node<commitment_t<Policy>> const> target_nodes,
    std::span<forest_node<commitment_t<Policy>> const> proof_nodes,
    forest_update<commitment_t<Policy>> const& state_change,
    std::span<std::size_t const> remember_indices,
    std::span<forest_node<commitment_t<Policy>>> pending_nodes,
    std::span<forest_node<commitment_t<Policy>>> target_output,
    std::span<forest_node<commitment_t<Policy>>> proof_output, Policy& tree_policy) {
    if (state_change.previous_leaves != trusted_state.leaves ||
        state_change.next.leaves < trusted_state.leaves ||
        !detail::valid_snapshot(state_change.next)) {
        return error::invalid_parameters;
    }
    auto old_result =
        verify_forest_proof(trusted_state, target_nodes, proof_nodes, pending_nodes, tree_policy);
    if (!old_result) {
        return old_result.error();
    }
    if (!*old_result) {
        return error::invalid_parameters;
    }
    std::size_t target_count = 0;
    for (auto const& target_node : target_nodes) {
        if (detail::forest_find(state_change.removed, target_node.location)) {
            continue;
        }
        if (target_count == target_output.size()) {
            return error::invalid_output_size;
        }
        target_output[target_count++] = {
            detail::remap_position(target_node.location, state_change),
            target_node.value,
        };
    }
    for (auto const input_index : remember_indices) {
        if (input_index >= state_change.next.leaves - trusted_state.leaves) {
            return error::invalid_parameters;
        }
        auto const leaf_position =
            detail::remap_position({0, trusted_state.leaves + input_index}, state_change, true);
        auto const* added_node = detail::forest_find(state_change.added, leaf_position);
        if (!added_node) {
            return error::invalid_parameters;
        }
        if (target_count == target_output.size()) {
            return error::invalid_output_size;
        }
        target_output[target_count++] = *added_node;
    }
    auto const next_targets = target_output.first(target_count);
    std::ranges::sort(next_targets, {}, &forest_node<commitment_t<Policy>>::location);
    auto read_sibling = [&](forest_position node_position) {
        return detail::refreshed_sibling(node_position, state_change, proof_nodes);
    };
    auto made_result = make_forest_proof<commitment_t<Policy>>(
        state_change.next.leaves, next_targets, read_sibling, pending_nodes, proof_output);
    if (!made_result) {
        return made_result.error();
    }
    auto new_result =
        verify_forest_proof(state_change.next, next_targets, proof_output.first(*made_result),
                            pending_nodes, tree_policy);
    if (!new_result) {
        return new_result.error();
    }
    if (!*new_result) {
        return error::invalid_parameters;
    }
    return forest_proof_size{target_count, *made_result};
}

}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_FOREST_HPP
