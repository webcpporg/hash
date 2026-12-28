// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Position and policy contracts for ordered commitments. */
#ifndef WEBCPP_HASH_TREES_CONCEPTS_HPP
#define WEBCPP_HASH_TREES_CONCEPTS_HPP

#include <webcpp/hash/config.hpp>

#include <boost/system/result.hpp>

#include <concepts>
#include <cstddef>
#include <utility>

namespace webcpp::hash::trees {
/** Identifies a subtree by row and horizontal index, starting at zero. */
struct position {
    /** Distance above the leaves. */
    std::size_t height;
    /** Index within this row. */
    std::size_t offset;
    /** Compares both coordinates.
        @param other_position The second position.
        @return True for the same row and index. */
    constexpr bool operator==(position const& other_position) const = default;
};

/** The complete value a policy authenticates, including metadata.
    @tparam Policy A policy with a commitment_type. */
template <class Policy>
using commitment_t = Policy::commitment_type;

/** Combines two present children in order.
    @tparam Policy The owner of the parent operation.
    @tparam Position The parent's address type. */
template <class Policy, class Position = position>
concept binary_parent_hasher = requires(Policy& tree_policy, Position const& node_position,
                                        commitment_t<Policy> const& child_value) {
    {
        tree_policy.parent(node_position, child_value, child_value)
    } -> std::same_as<boost::system::result<commitment_t<Policy>>>;
};

/** Authenticates one projected input at its position.
    @tparam Policy The owner of the leaf operation.
    @tparam Position The address of the leaf.
    @tparam Reference The projected input type. */
template <class Policy, class Position, class Reference>
concept leaf_hasher =
    requires(Policy& tree_policy, Position const& node_position, Reference&& leaf_input) {
        {
            tree_policy.leaf(node_position, std::forward<Reference>(leaf_input))
        } -> std::same_as<boost::system::result<commitment_t<Policy>>>;
    };

/** Reduces a sequence even when the rightmost child is missing.
    @tparam Policy A binary policy defining unpaired parents and the empty root. */
template <class Policy>
concept ordered_policy =
    binary_parent_hasher<Policy> && std::copyable<commitment_t<Policy>> &&
    requires(Policy& tree_policy, position node_position, commitment_t<Policy> const& child_value) {
        {
            tree_policy.unpaired(node_position, child_value)
        } -> std::same_as<boost::system::result<commitment_t<Policy>>>;
        { tree_policy.empty_root() } -> std::same_as<boost::system::result<commitment_t<Policy>>>;
    };

/** A log policy whose unpaired child is promoted unchanged.
    @tparam Policy An ordered policy explicitly supporting prefix proofs. */
template <class Policy>
concept append_only_policy = ordered_policy<Policy> && Policy::append_only;

namespace detail {
/** Match binary_parent_hasher even when an intermediate or its address is writable. */
template <class Policy, class Position>
[[nodiscard]] boost::system::result<commitment_t<Policy>> combine_pair(
    Policy& tree_policy, Position const& node_position, commitment_t<Policy> const& left_value,
    commitment_t<Policy> const& right_value) {
    return tree_policy.parent(node_position, left_value, right_value);
}

/** Lend the policy its own position without exposing the traversal cursor. */
template <class Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> combine_single(
    Policy& tree_policy, position node_position, commitment_t<Policy> const& child_value) {
    return tree_policy.unpaired(node_position, child_value);
}
}  // namespace detail
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_CONCEPTS_HPP
