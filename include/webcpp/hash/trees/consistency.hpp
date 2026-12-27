// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Prefix proofs for append-only logs with promotion of an unpaired child. */
#ifndef WEBCPP_HASH_TREES_CONSISTENCY_HPP
#define WEBCPP_HASH_TREES_CONSISTENCY_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>
#include <webcpp/hash/trees/proof.hpp>
#include <webcpp/hash/trees/topology.hpp>

#include <boost/system/result.hpp>

#include <bit>
#include <cstddef>
#include <ranges>
#include <utility>

namespace webcpp::hash::trees {
/** Emits the RFC 9162 subproof for a prefix of committed leaves.
 @tparam Values Indexable leaf commitments.
 @tparam Proof Bounded witness output.
 @tparam Policy Append-only ordered policy.
 @param leaf_values Entire new log in order.
 @param prefix_size Old count.
 @param proof_output Disjoint destination, scratch after errors.
 @param tree_policy Log parent function.
 @return Success or an extent, capacity or policy error. */
template <class Values, class Proof, append_only_policy Policy>
[[nodiscard]] boost::system::result<void> make_consistency_proof(Values const& leaf_values,
                                                                 std::size_t prefix_size,
                                                                 Proof& proof_output,
                                                                 Policy& tree_policy) {
    std::size_t row_size = leaf_values.size();
    if (prefix_size > row_size) {
        return error::invalid_parameters;
    }
    proof_output.clear();
    if (prefix_size == row_size || prefix_size == 0) {
        return {};
    }
    // An intersecting subtree begins below the log extent. Descend only
    // into occupied children, so no index exceeds the last real leaf.
    auto subtree_hash = [&](auto const& self_call,
                            position node_position) -> boost::system::result<commitment_t<Policy>> {
        if (node_position.height == 0) {
            return leaf_values[node_position.offset];
        }
        auto left_value = self_call(self_call, detail::down(node_position, 0));
        if (!left_value) {
            return left_value.error();
        }
        auto const right_child = detail::down(node_position, 1);
        if (right_child.offset > ((leaf_values.size() - 1) >> right_child.height)) {
            return *left_value;
        }
        auto right_value = self_call(self_call, right_child);
        if (!right_value) {
            return right_value.error();
        }
        return tree_policy.parent(node_position, *left_value, *right_value);
    };
    auto const emit_node = [&](position node_position) -> boost::system::result<void> {
        auto node_value = subtree_hash(subtree_hash, node_position);
        if (!node_value) {
            return node_value.error();
        }
        return proof_output.push({node_position, *node_value});
    };
    std::size_t row_height = std::countr_zero(prefix_size);
    auto row_index = (prefix_size >> row_height) - 1;
    if (row_index) {
        auto const initial_result = emit_node({row_height, row_index});
        if (!initial_result) {
            return initial_result.error();
        }
    }
    row_size = 1 + ((row_size - 1) >> row_height);
    while (row_size > 1) {
        if ((row_index ^ 1U) < row_size) {
            auto const write_result = emit_node({row_height, row_index ^ 1U});
            if (!write_result) {
                return write_result.error();
            }
        }
        ++row_height;
        row_index /= 2;
        row_size = 1 + ((row_size - 1) / 2);
    }
    return {};
}

namespace detail {
/** A left sibling extends both log roots. A right sibling extends only the new one. */
template <append_only_policy Policy>
[[nodiscard]] boost::system::result<void> extend_log_roots(
    position node_position, commitment_t<Policy> const& sibling_value,
    commitment_t<Policy>& old_value, commitment_t<Policy>& new_value, Policy& tree_policy) {
    auto const parent_position = up(node_position);
    bool const on_right = node_position.offset % 2 != 0;
    if (on_right) {
        auto prefix_value = tree_policy.parent(parent_position, sibling_value, old_value);
        if (!prefix_value) {
            return prefix_value.error();
        }
        old_value = std::move(*prefix_value);
    }
    auto next_value = on_right ? tree_policy.parent(parent_position, sibling_value, new_value)
                               : tree_policy.parent(parent_position, new_value, sibling_value);
    if (!next_value) {
        return next_value.error();
    }
    new_value = std::move(*next_value);
    return {};
}
}  // namespace detail

/** Authenticates a prefix against two external anchors.

    For an empty prefix the old anchor must be the policy's empty root
    and the path must be empty.
 @tparam Range Positioned or bare commitments in subproof order.
 @tparam Policy Append-only log policy.
 @param old_root Trusted prefix root.
 @param new_root Trusted current root.
 @param prefix_size Old count.
 @param leaf_count Current count.
 @param proof_range Exact subproof.
 @param tree_policy Original log policy.
 @return Whether both anchors agree or a structural or policy error. */
template <std::ranges::input_range Range, append_only_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_consistency(
    commitment_t<Policy> const& old_root, commitment_t<Policy> const& new_root,
    std::size_t prefix_size, std::size_t leaf_count, Range&& proof_range, Policy& tree_policy) {
    if (prefix_size > leaf_count) {
        return error::invalid_parameters;
    }
    auto proof_iter = std::ranges::begin(proof_range);
    auto proof_end = std::ranges::end(proof_range);
    if (prefix_size == 0 || prefix_size == leaf_count) {
        if (proof_iter != proof_end) {
            return error::invalid_parameters;
        }
        if (prefix_size != 0) {
            return old_root == new_root;
        }
        auto empty_value = tree_policy.empty_root();
        if (!empty_value) {
            return empty_value.error();
        }
        return *empty_value == old_root && (leaf_count != 0 || old_root == new_root);
    }
    std::size_t row_height = std::countr_zero(prefix_size);
    auto row_index = (prefix_size >> row_height) - 1;
    auto row_size = 1 + ((leaf_count - 1) >> row_height);
    auto old_value = old_root;
    if (row_index) {
        auto first_value = detail::read_witness<commitment_t<Policy>>(proof_iter, proof_end,
                                                                      {row_height, row_index});
        if (!first_value) {
            return first_value.error();
        }
        old_value = std::move(*first_value);
    }
    auto new_value = old_value;
    while (row_size > 1) {
        if ((row_index ^ 1U) < row_size) {
            auto sibling_value = detail::read_witness<commitment_t<Policy>>(
                proof_iter, proof_end, {row_height, row_index ^ 1U});
            if (!sibling_value) {
                return sibling_value.error();
            }
            auto const step_result = detail::extend_log_roots(
                {row_height, row_index}, *sibling_value, old_value, new_value, tree_policy);
            if (!step_result) {
                return step_result.error();
            }
        }
        ++row_height;
        row_index /= 2;
        row_size = 1 + ((row_size - 1) / 2);
    }
    if (proof_iter != proof_end) {
        return error::invalid_parameters;
    }
    return old_value == old_root && new_value == new_root;
}
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_CONSISTENCY_HPP
