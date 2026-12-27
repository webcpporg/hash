// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 An ordered, iterative fold over positions in an external tree.
*/
#ifndef WEBCPP_HASH_TREES_FOLD_HPP
#define WEBCPP_HASH_TREES_FOLD_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <functional>
#include <optional>
#include <ranges>
#include <span>
#include <utility>

namespace webcpp::hash::trees {

/**
 An ordered lookup of a node's children.

 The first child has ordinal zero. Return an empty optional at the end, or an error for a
 required child that cannot be read. The order and the shape stay fixed throughout the fold.
 Each call retrieves at most one position.

 @tparam Lookup A callable accepting a const position and a child ordinal.
 @tparam Position A movable node address comparable for equality.
*/
template <class Lookup, class Position>
concept tree_child_lookup = std::movable<Position> && std::equality_comparable<Position> &&
                            requires(Lookup& child_lookup, Position const& node_position) {
                                {
                                    std::invoke(child_lookup, node_position, std::size_t{})
                                } -> std::same_as<boost::system::result<std::optional<Position>>>;
                            };

/**
 Storage for one active node of @ref fold_hashes.

 Reserve one frame per level, including the root and the leaves. A frame needs no initial
 position or commitment. Treat its fields as scratch during and after the fold.

 @tparam Position The type of a node address.
 @tparam Commitment The movable value produced by the combiner.
 @tparam MaxArity The maximum number of children of any node.
*/
template <class Position, class Commitment, std::size_t MaxArity = 2>
struct fold_frame {
    /** The commitment stored for each completed child. */
    using commitment_type = Commitment;

    /** The bound on the number of children. */
    static constexpr std::size_t max_arity = MaxArity;

    /** The address of the active node. */
    std::optional<Position> node_position{};

    /** The children completed so far, in traversal order. */
    std::array<std::optional<Commitment>, MaxArity> child_values{};

    /** The size of the initialized prefix of child values. */
    std::size_t child_count{};
};

namespace detail {

/** The value stored in a workspace's child slots. */
template <class Workspace>
using fold_value = std::ranges::range_value_t<Workspace>::commitment_type;

/** Projects a filled slot to a reference without copying the commitment. */
template <class Commitment>
struct read_child {
    /** Reads a slot in the initialized prefix. */
    [[nodiscard]] Commitment const& operator()(std::optional<Commitment> const& child_slot) const {
        assert(child_slot.has_value());
        return *child_slot;
    }
};

/** A view borrowing the ordered sequence of completed children. */
template <class Commitment>
using fold_children =
    std::ranges::transform_view<std::span<std::optional<Commitment> const>, read_child<Commitment>>;

/** Checks depth on descent, scanning ancestors only when no frame is left. */
template <class Frame, class Position>
[[nodiscard]] boost::system::result<void> descend(std::span<Frame> frame_stack,
                                                  std::size_t node_depth,
                                                  Position&& next_position) {
    if (frame_stack[node_depth].child_count == Frame::max_arity) {
        return error::invalid_output_size;
    }
    if (node_depth + 1 == frame_stack.size()) {
        for (auto const& stack_entry : frame_stack) {
            if (stack_entry.node_position == next_position) {
                return error::invalid_parameters;
            }
        }
        return error::invalid_output_size;
    }
    auto& next_frame = frame_stack[node_depth + 1];
    next_frame.node_position.emplace(std::forward<Position>(next_position));
    next_frame.child_count = 0;
    return {};
}

}  // namespace detail

/**
 Computes commitments in postorder using caller storage.

 A lookup returning no children can represent a leaf, a virtual node or a cached subtree.
 The combiner obtains the payload by position and receives a sized random-access view of
 const child commitments. The view and references are valid only during the callback.
 The sink receives each completed node, including the root. To commit changes atomically,
 write to a candidate and publish it only on success.

 For n node occurrences and m edges, there are n + m lookups, n combinations and n sink
 calls. A tree of height h in edges takes h + 1 frames and constant additional space.
 The algorithm allocates nothing. Callback and value operation costs are additional.

 @tparam Position The type of a node address.
 @tparam Lookup An ordered child lookup.
 @tparam Combine A callable returning a result with the commitment.
 @tparam Sink A callable returning a void result.
 @tparam Workspace A mutable contiguous sized range of matching frames.
 @param root_position The address at which to start.
 @param child_lookup Gets the child at each ordinal.
 @param combine_node Combines a position and its completed children.
 @param node_output Observes a position and its computed commitment.
 @param work_space Exclusive scratch storage disjoint from input and output.
 @return The root commitment, the first callback error, invalid_output_size for insufficient
 frame count or arity, or invalid_parameters for a cycle detected at the depth limit.
 Earlier sink writes remain visible on failure. The workspace can be reused.
*/
template <class Position, class Lookup, class Combine, class Sink,
          std::ranges::contiguous_range Workspace>
    requires tree_child_lookup<Lookup, Position> && std::ranges::sized_range<Workspace> &&
             std::move_constructible<detail::fold_value<Workspace>> &&
             std::same_as<std::ranges::range_reference_t<Workspace>,
                          fold_frame<Position, detail::fold_value<Workspace>,
                                     std::ranges::range_value_t<Workspace>::max_arity>&> &&
             requires(Combine& combine_node, Sink& node_output, Position const& node_position,
                      detail::fold_children<detail::fold_value<Workspace>> const child_view,
                      detail::fold_value<Workspace> const& node_value) {
                 {
                     std::invoke(combine_node, node_position, child_view)
                 } -> std::same_as<boost::system::result<detail::fold_value<Workspace>>>;
                 {
                     std::invoke(node_output, node_position, node_value)
                 } -> std::same_as<boost::system::result<void>>;
             }
[[nodiscard]] boost::system::result<detail::fold_value<Workspace>> fold_hashes(
    Position root_position, Lookup&& child_lookup, Combine&& combine_node, Sink&& node_output,
    Workspace& work_space) {
    using frame_type = std::ranges::range_value_t<Workspace>;
    using value_type = detail::fold_value<Workspace>;
    std::span<frame_type> const frame_stack{work_space};
    if (frame_stack.empty()) {
        return error::invalid_output_size;
    }
    std::size_t node_depth = 0;
    frame_stack[0].node_position.emplace(std::move(root_position));
    frame_stack[0].child_count = 0;
    for (;;) {
        auto& node_frame = frame_stack[node_depth];
        assert(node_frame.node_position.has_value());
        auto const& node_position = *node_frame.node_position;
        auto next_position =
            std::invoke(child_lookup, node_position, std::size_t{node_frame.child_count});
        if (!next_position) {
            return next_position.error();
        }
        if (auto& child_position = *next_position; child_position) {
            auto const step_result =
                detail::descend(frame_stack, node_depth, std::move(*child_position));
            if (!step_result) {
                return step_result.error();
            }
            ++node_depth;
            continue;
        }
        auto const child_view = detail::fold_children<value_type>(
            {node_frame.child_values.data(), node_frame.child_count}, {});
        auto node_value = std::invoke(combine_node, node_position, child_view);
        if (!node_value) {
            return node_value.error();
        }
        auto const write_result =
            std::invoke(node_output, node_position, std::as_const(*node_value));
        if (!write_result) {
            return write_result.error();
        }
        if (node_depth == 0) {
            return node_value;
        }
        auto& parent_frame = frame_stack[--node_depth];
        parent_frame.child_values[parent_frame.child_count].emplace(std::move(*node_value));
        ++parent_frame.child_count;
    }
}

}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_FOLD_HPP
