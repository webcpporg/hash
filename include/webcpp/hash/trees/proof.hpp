// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Ordered authentication paths and canonical multi-target proofs. */
#ifndef WEBCPP_HASH_TREES_PROOF_HPP
#define WEBCPP_HASH_TREES_PROOF_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>
#include <webcpp/hash/trees/topology.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::hash::trees {
/** One positioned witness.
 @tparam Commitment Complete value. */
template <class Commitment>
struct proof_node {
    /** Address authenticated by this witness. */
    position location;
    /** Authenticated sibling. */
    Commitment value;
    /** Tests structural and value equality.
    @param other_node Second witness.
    @return True when both fields agree. */
    constexpr bool operator==(proof_node const& other_node) const = default;
};
/** Read-only witness sequence.
 @tparam Commitment One sibling value. */
template <class Commitment>
using proof_view = std::span<proof_node<Commitment> const>;
/** Read-only canonical sequence for several targets.
 @tparam Commitment One sibling value. */
template <class Commitment>
using multiproof_view = proof_view<Commitment>;

/** Array-backed proof buffer.

    For other storage use the output iterator overload.
 @tparam Commitment Default-initializable slot type.
 @tparam Capacity Upper bound in witnesses. */
template <class Commitment, std::size_t Capacity>
class basic_proof {
    std::array<proof_node<Commitment>, Capacity> nodes_{};
    std::size_t count_ = 0;

public:
    /** Reads the occupied prefix.
    @return A span valid until mutation or destruction. */
    [[nodiscard]] constexpr proof_view<Commitment> view() const& { return {nodes_.data(), count_}; }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto view() const&& = delete;

    /** Begins iteration.
    @return Iterator to the first witness. */
    [[nodiscard]] constexpr auto begin() const& { return view().begin(); }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto begin() const&& = delete;

    /** Ends iteration.
    @return Iterator one past the last witness. */
    [[nodiscard]] constexpr auto end() const& { return view().end(); }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto end() const&& = delete;

    /** Counts witnesses.
    @return Number of used slots. */
    [[nodiscard]] constexpr std::size_t size() const { return count_; }

    /** Inspects the storage bound.
    @return Total slots. */
    [[nodiscard]] static constexpr std::size_t capacity() { return Capacity; }

    /** Drops all witnesses. */
    constexpr void clear() { count_ = 0; }

    /** Appends a witness if space remains.
    @param node_value The next sibling.
    @return Success or insufficient capacity. */
    [[nodiscard]] boost::system::result<void> push(proof_node<Commitment> node_value) {
        if (count_ == Capacity) {
            return error::invalid_output_size;
        }
        nodes_[count_] = std::move(node_value);
        ++count_;
        return {};
    }
};

namespace detail {
/** Emits existing siblings from a coordinate to the root. */
template <class View, class Emit>
[[nodiscard]] boost::system::result<void> emit_path(View tree_view, position node_position,
                                                    Emit emit_node) {
    if (!tree_view.contains(node_position)) {
        return error::invalid_parameters;
    }
    for (auto const path_value : tree_view.shape().path_steps(node_position)) {
        if (!tree_view.contains(path_value.sibling)) {
            continue;
        }
        auto sibling_value = tree_view.at(path_value.sibling);
        if (!sibling_value) {
            return sibling_value.error();
        }
        auto const write_result = emit_node(
            proof_node<typename View::commitment_type>{path_value.sibling, *sibling_value});
        if (!write_result) {
            return write_result.error();
        }
    }
    return {};
}

/** Checks an explicit position or reads a bare value. */
template <class Commitment, class Witness>
[[nodiscard]] boost::system::result<Commitment> witness_value(Witness const& node_value,
                                                              position node_position) {
    if constexpr (std::same_as<std::remove_cvref_t<Witness>, Commitment>) {
        return node_value;
    } else {
        if (node_value.location != node_position) {
            return error::invalid_parameters;
        }
        return node_value.value;
    }
}

/** Consumes one witness, reporting a truncated path before dereferencing. */
template <class Commitment, class Iterator, class Sentinel>
[[nodiscard]] boost::system::result<Commitment> read_witness(Iterator& proof_iter,
                                                             Sentinel const& proof_end,
                                                             position node_position) {
    if (proof_iter == proof_end) {
        return error::invalid_parameters;
    }
    auto witness_result = witness_value<Commitment>(*proof_iter, node_position);
    ++proof_iter;
    return witness_result;
}

/** Reconstructs an ordered path starting at any height. */
template <class Policy, class Range>
[[nodiscard]] boost::system::result<bool> verify_path(commitment_t<Policy> const& root_value,
                                                      commitment_t<Policy> current_value,
                                                      position node_position, std::size_t row_size,
                                                      Range&& proof_range, Policy& tree_policy) {
    if (node_position.offset >= row_size) {
        return error::invalid_parameters;
    }
    auto proof_iter = std::ranges::begin(proof_range);
    auto const proof_end = std::ranges::end(proof_range);
    while (row_size > 1) {
        auto sibling_position =
            position{.height = node_position.height, .offset = node_position.offset ^ 1U};
        auto parent_position = up(node_position);
        auto const combine_node = [&] -> boost::system::result<commitment_t<Policy>> {
            if (sibling_position.offset >= row_size) {
                return detail::combine_single(tree_policy, parent_position, current_value);
            }
            if (proof_iter == proof_end) {
                return error::invalid_parameters;
            }
            auto sibling_value = witness_value<commitment_t<Policy>>(*proof_iter, sibling_position);
            if (!sibling_value) {
                return sibling_value.error();
            }
            ++proof_iter;
            return node_position.offset % 2 ? detail::combine_pair(tree_policy, parent_position,
                                                                   *sibling_value, current_value)
                                            : detail::combine_pair(tree_policy, parent_position,
                                                                   current_value, *sibling_value);
        };
        auto next_value = combine_node();
        if (!next_value) {
            return next_value.error();
        }
        current_value = std::move(*next_value);
        node_position = parent_position;
        row_size = (row_size / 2) + (row_size % 2);
    }
    if (proof_iter != proof_end) {
        return error::invalid_parameters;
    }
    return current_value == root_value;
}
}  // namespace detail

/** Writes real siblings in increasing height order.
 @tparam View Readable positional tree.
 @tparam Output Writable iterator.
 @tparam Sentinel Output bound.
 @param tree_view Source of clean nodes.
 @param leaf_index Zero-based leaf position.
 @param output_first First free witness slot.
 @param output_last End of output storage.
 @return Past the written prefix or an error. */
template <class View, class Output, std::sentinel_for<Output> Sentinel>
[[nodiscard]] boost::system::result<Output> make_inclusion_proof(View tree_view,
                                                                 std::size_t leaf_index,
                                                                 Output output_first,
                                                                 Sentinel output_last) {
    auto const write_result = detail::emit_path(
        tree_view, {0, leaf_index}, [&](auto node_value) -> boost::system::result<void> {
            if (output_first == output_last) {
                return error::invalid_output_size;
            }
            *output_first = std::move(node_value);
            ++output_first;
            return {};
        });
    if (!write_result) {
        return write_result.error();
    }
    return output_first;
}

/** Fills a bounded witness buffer, dropping its previous contents.
 @tparam View Readable positional tree.
 @tparam Proof Bounded destination.
 @param tree_view Snapshot.
 @param leaf_index Zero-based address.
 @param proof_output Destination, scratch on failure.
 @return Success or the first lookup or output error. */
template <class View, class Proof>
[[nodiscard]] boost::system::result<void> make_inclusion_proof(View tree_view,
                                                               std::size_t leaf_index,
                                                               Proof& proof_output) {
    proof_output.clear();
    return detail::emit_path(tree_view, {0, leaf_index}, [&](auto node_value) {
        return proof_output.push(std::move(node_value));
    });
}

/** Authenticates a committed leaf against a trusted root and exact extent.
 @tparam Policy Ordered operations.
 @tparam Range Single-pass positioned witnesses or bare commitments.
 @param root_value Trusted anchor.
 @param leaf_value Already committed leaf.
 @param leaf_index Zero-based target.
 @param leaf_count Authenticated logical extent.
 @param proof_range Bottom-up real siblings.
 @param tree_policy Original policy.
 @return True on equality, false on mismatch or an error for invalid structure. */
template <ordered_policy Policy, std::ranges::input_range Range>
[[nodiscard]] boost::system::result<bool> verify_inclusion(
    commitment_t<Policy> const& root_value, commitment_t<Policy> const& leaf_value,
    std::size_t leaf_index, std::size_t leaf_count, Range&& proof_range, Policy& tree_policy) {
    return detail::verify_path(root_value, leaf_value, {0, leaf_index}, leaf_count, proof_range,
                               tree_policy);
}

namespace detail {
/** Checks target bounds and uniqueness before hashing. */
template <class Indices>
[[nodiscard]] boost::system::result<void> targets_valid(Indices const& target_indices,
                                                        std::size_t leaf_count) {
    if (target_indices.empty() || !leaf_count) {
        return error::invalid_parameters;
    }
    for (std::size_t first_index = 0; first_index < target_indices.size(); ++first_index) {
        if (!std::in_range<std::size_t>(target_indices[first_index]) ||
            static_cast<std::size_t>(target_indices[first_index]) >= leaf_count) {
            return error::invalid_parameters;
        }
        for (std::size_t next_index = 0; next_index < first_index; ++next_index) {
            if (target_indices[first_index] == target_indices[next_index]) {
                return error::invalid_parameters;
            }
        }
    }
    return {};
}

/** Locates a target in the current subtree. */
template <class Indices>
std::size_t target_at(Indices const& target_indices, position node_position) {
    for (std::size_t target_index = 0; target_index < target_indices.size(); ++target_index) {
        if ((static_cast<std::size_t>(target_indices[target_index]) >> node_position.height) ==
            node_position.offset) {
            return target_index;
        }
    }
    return target_indices.size();
}

/** Reduces a nonempty ordered subtree. Stop at a leaf or a supplied witness.
    A descent never passes height zero. Only left children with a real right
    sibling occupy a slot, indexed by the child height. */
template <ordered_policy Policy, class Terminal, class Read>
[[nodiscard]] boost::system::result<commitment_t<Policy>> reduce_subtree(position root_position,
                                                                         std::size_t last_leaf,
                                                                         Policy& tree_policy,
                                                                         Terminal is_terminal,
                                                                         Read read_value) {
    std::array<std::optional<commitment_t<Policy>>, std::numeric_limits<std::size_t>::digits>
        left_values{};
    auto current_node = root_position;
    for (;;) {
        while (current_node.height && !is_terminal(current_node)) {
            current_node = down(current_node, 0);
        }
        auto current_value = read_value(current_node);
        while (current_value && current_node != root_position) {
            auto& left_slot = left_values[current_node.height];
            if (current_node.offset % 2 != 0) {
                if (!left_slot) {
                    return error::invalid_state;
                }
                current_value =
                    detail::combine_pair(tree_policy, up(current_node), *left_slot, *current_value);
                left_slot.reset();
            } else if (current_node.offset < (last_leaf >> current_node.height)) {
                left_slot.emplace(std::move(*current_value));
                ++current_node.offset;
                break;
            } else {
                current_value =
                    detail::combine_single(tree_policy, up(current_node), *current_value);
            }
            current_node = up(current_node);
        }
        if (!current_value || current_node == root_position) {
            return current_value;
        }
    }
}
}  // namespace detail

/** Collects maximal target-free subtrees in left-to-right depth-first order.
 @tparam View Readable positional tree.
 @tparam Indices Indexable sequence of unique size_t targets.
 @tparam Proof Bounded output.
 @param tree_view Source snapshot.
 @param target_indices Targets in any order.
 @param proof_output Destination, disjoint from inputs.
 @return Success or the first error. */
template <class View, class Indices, class Proof>
[[nodiscard]] boost::system::result<void> make_multiproof(View tree_view,
                                                          Indices const& target_indices,
                                                          Proof& proof_output) {
    proof_output.clear();
    if (!tree_view.valid()) {
        return error::invalid_parameters;
    }
    auto const check_result = detail::targets_valid(target_indices, tree_view.leaf_count());
    if (!check_result) {
        return check_result.error();
    }
    topology const tree_shape = tree_view.shape();
    auto const tree_walk = tree_shape.preorder();
    for (auto node_iter = tree_walk.begin(); node_iter != tree_walk.end(); ++node_iter) {
        auto const node_position = *node_iter;
        if (!tree_view.contains(node_position)) {
            node_iter.skip_descendants();
            continue;
        }
        if (detail::target_at(target_indices, node_position) != target_indices.size()) {
            continue;
        }
        auto const node_value = tree_view.at(node_position);
        if (!node_value) {
            return node_value.error();
        }
        auto const emitted_node = proof_output.push({node_position, *node_value});
        if (!emitted_node) {
            return emitted_node.error();
        }
        node_iter.skip_descendants();
    }
    return {};
}

/** Checks every requested commitment using exactly one canonical witness set.
 @tparam Indices Unique indices.
 @tparam Values Commitments corresponding to those indices.
 @tparam Range Witness sequence.
 @tparam Policy Original ordered policy.
 @param root_value Trusted anchor.
 @param target_indices Leaf offsets.
 @param target_values Committed leaves in the same order.
 @param leaf_count Logical extent.
 @param proof_range Canonical witnesses.
 @param tree_policy Parent operations.
 @return Whether the root agrees, or a structural or execution error. */
template <class Indices, class Values, std::ranges::input_range Range, ordered_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_multiproof(
    commitment_t<Policy> const& root_value, Indices const& target_indices,
    Values const& target_values, std::size_t leaf_count, Range&& proof_range, Policy& tree_policy) {
    if (target_indices.size() != target_values.size() ||
        std::bit_width(leaf_count ? leaf_count - 1 : 0) >=
            std::numeric_limits<std::size_t>::digits) {
        return error::invalid_parameters;
    }
    auto const check_result = detail::targets_valid(target_indices, leaf_count);
    if (!check_result) {
        return check_result.error();
    }
    auto proof_iter = std::ranges::begin(proof_range);
    auto const proof_end = std::ranges::end(proof_range);
    auto const terminal_node = [&](position node_position) {
        return detail::target_at(target_indices, node_position) == target_indices.size();
    };
    auto const read_node =
        [&](position node_position) -> boost::system::result<commitment_t<Policy>> {
        auto const target_index = detail::target_at(target_indices, node_position);
        if (target_index == target_indices.size()) {
            return detail::read_witness<commitment_t<Policy>>(proof_iter, proof_end, node_position);
        }
        return target_values[target_index];
    };
    position const root_position{
        .height = static_cast<std::size_t>(std::bit_width(leaf_count - 1)),
        .offset = 0,
    };
    auto computed_root = detail::reduce_subtree(root_position, leaf_count - 1, tree_policy,
                                                terminal_node, read_node);
    if (!computed_root) {
        return computed_root.error();
    }
    if (proof_iter != proof_end) {
        return error::invalid_parameters;
    }
    return *computed_root == root_value;
}

namespace detail {
/** Rejects conflicting values at one address. */
template <class Proof, class Node>
[[nodiscard]] boost::system::result<void> add_unique(Proof& proof_output, Node const& new_node) {
    for (auto const& stored_node : proof_output) {
        if (stored_node.location == new_node.location) {
            if (stored_node.value != new_node.value) {
                return error::invalid_parameters;
            }
            return {};
        }
    }
    return proof_output.push(new_node);
}
}  // namespace detail

/** Preserves first occurrence order and deduplicates a proof in place, refusing conflicts.
 @tparam Commitment Value in each slot.
 @tparam Capacity Maximum number of witnesses.
 @param proof_buffer Scratch on failure.
 @return Success or a conflicting-values error. */
template <class Commitment, std::size_t Capacity>
[[nodiscard]] boost::system::result<void> normalize_proof(
    basic_proof<Commitment, Capacity>& proof_buffer) {
    auto const input_view = proof_buffer.view();
    proof_buffer.clear();
    for (auto const& input_node : input_view) {
        auto const write_result = detail::add_unique(proof_buffer, input_node);
        if (!write_result) {
            return write_result.error();
        }
    }
    return {};
}

/** Merges paths by position.

    Inputs must share a snapshot.
 @tparam Commitment Witness value.
 @tparam Proof Bounded output.
 @param first_path First set of witnesses.
 @param second_path Second set of witnesses.
 @param proof_output Disjoint destination.
 @return Success or a conflict or capacity error. */
template <class Commitment, class Proof>
[[nodiscard]] boost::system::result<void> merge_proofs(proof_view<Commitment> first_path,
                                                       proof_view<Commitment> second_path,
                                                       Proof& proof_output) {
    proof_output.clear();
    for (auto const path_view : {first_path, second_path}) {
        for (auto const& path_node : path_view) {
            auto const step_result = detail::add_unique(proof_output, path_node);
            if (!step_result) {
                return step_result.error();
            }
        }
    }
    return {};
}

/** Extracts a complete path from a union of witnesses.
 @tparam Commitment Witness value.
 @tparam Proof Bounded output.
 @param leaf_index Target offset.
 @param leaf_count Trusted extent.
 @param witness_set Positioned input nodes.
 @param proof_output Disjoint destination.
 @return Success, or an error for absent or conflicting information. */
template <class Commitment, class Proof>
[[nodiscard]] boost::system::result<void> extract_proof(std::size_t leaf_index,
                                                        std::size_t leaf_count,
                                                        proof_view<Commitment> witness_set,
                                                        Proof& proof_output) {
    if (leaf_index >= leaf_count) {
        return error::invalid_parameters;
    }
    proof_output.clear();
    for (std::size_t row_index = 0; leaf_count > 1; ++row_index) {
        position const sibling_node{.height = row_index, .offset = leaf_index ^ 1U};
        if (sibling_node.offset < leaf_count) {
            auto const prior_size = proof_output.size();
            for (auto const& input_node : witness_set) {
                if (input_node.location == sibling_node) {
                    auto const step_result = detail::add_unique(proof_output, input_node);
                    if (!step_result) {
                        return step_result.error();
                    }
                }
            }
            if (prior_size == proof_output.size()) {
                return error::invalid_parameters;
            }
        }
        leaf_index /= 2;
        leaf_count = (leaf_count / 2) + (leaf_count % 2);
    }
    return {};
}

namespace detail {
/** Checks length, alignment and bounds without adding offsets. */
inline bool valid_range(std::size_t row_size, std::size_t start_index, std::size_t range_length) {
    return range_length >= 2 && std::has_single_bit(range_length) &&
           start_index % range_length == 0 && range_length <= row_size &&
           start_index <= row_size - range_length;
}
}  // namespace detail

/** Emits the uncles above an aligned power-of-two run.
 @tparam View Materialized tree including requested padded positions.
 @tparam Proof Bounded output.
 @param tree_view Source snapshot.
 @param base_height Row of requested commitments.
 @param start_index First index in that row.
 @param range_length Number of consecutive entries.
 @param proof_output Disjoint witness buffer.
 @return Success or an error for geometry, capacity or lookup. */
template <class View, class Proof>
[[nodiscard]] boost::system::result<void> make_range_proof(View tree_view, std::size_t base_height,
                                                           std::size_t start_index,
                                                           std::size_t range_length,
                                                           Proof& proof_output) {
    if (!tree_view.valid() || !std::has_single_bit(tree_view.leaf_count()) ||
        base_height >= std::numeric_limits<std::size_t>::digits ||
        base_height > tree_view.shape().height() ||
        !detail::valid_range(tree_view.leaf_count() >> base_height, start_index, range_length)) {
        return error::invalid_parameters;
    }
    proof_output.clear();
    return detail::emit_path(
        tree_view,
        {
            base_height + static_cast<std::size_t>(std::countr_zero(range_length)),
            start_index / range_length,
        },
        [&](auto node_value) { return proof_output.push(node_value); });
}

/** Authenticates all entries of an aligned range and its uncles.
 @tparam Values Indexable commitments at the requested row.
 @tparam Range Sequence of witnesses.
 @tparam Policy Ordered operations.
 @param root_value Trusted root.
 @param base_height Height above leaves.
 @param start_index Index within the base row.
 @param leaf_count Full envelope size.
 @param base_values Requested commitments.
 @param proof_range Remaining ordered uncles.
 @param tree_policy Original policy.
 @return True on a match, false on mismatch or a structural or policy error. */
template <class Values, std::ranges::input_range Range, ordered_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_range_proof(
    commitment_t<Policy> const& root_value, std::size_t base_height, std::size_t start_index,
    std::size_t leaf_count, Values const& base_values, Range&& proof_range, Policy& tree_policy) {
    if (!std::has_single_bit(leaf_count) ||
        base_height >= std::numeric_limits<std::size_t>::digits ||
        !detail::valid_range(leaf_count >> base_height, start_index, base_values.size())) {
        return error::invalid_parameters;
    }
    position const start_node{
        .height = base_height + std::size_t(std::countr_zero(base_values.size())),
        .offset = start_index / base_values.size(),
    };
    auto const base_node = [base_height](position node_position) {
        return node_position.height == base_height;
    };
    auto const read_node =
        [&](position node_position) -> boost::system::result<commitment_t<Policy>> {
        return base_values[node_position.offset - start_index];
    };
    auto subtree_value =
        detail::reduce_subtree(start_node, leaf_count - 1, tree_policy, base_node, read_node);
    if (!subtree_value) {
        return subtree_value.error();
    }
    return detail::verify_path(root_value, *subtree_value, start_node,
                               leaf_count >> start_node.height, proof_range, tree_policy);
}
}  // namespace webcpp::hash::trees
#endif
