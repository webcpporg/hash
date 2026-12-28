// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Perfect binary geometry, independent of node storage and hashing. */
#ifndef WEBCPP_HASH_TREES_TOPOLOGY_HPP
#define WEBCPP_HASH_TREES_TOPOLOGY_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>

#include <boost/system/result.hpp>

#include <bit>
#include <cstddef>
#include <iterator>
#include <limits>
#include <ranges>

namespace webcpp::hash::trees {
/** Measures a fully materialized perfect binary envelope.
 @param leaf_count Number of leaves, a nonzero power of two.
 @return The node count, or an error for invalid geometry. */
[[nodiscard]] inline boost::system::result<std::size_t> storage_size(std::size_t leaf_count) {
    if (!std::has_single_bit(leaf_count)) {
        return error::invalid_parameters;
    }
    return leaf_count + (leaf_count - 1);
}

/** A parent and the opposite branch below it. */
struct path_step {
    /** Next node on the direct path. */
    position ancestor;
    /** Root of the subtree off the path. */
    position sibling;
};
/** Physical slot order. */
enum class layout {
    /** Root first, then successive rows. */
    breadth_first,
    /** Left subtree, parent, right subtree. */
    inorder,
};

namespace detail {
/** Returns the parent of a non-root node. */
constexpr position up(position node_position) {
    return {.height = node_position.height + 1, .offset = node_position.offset / 2};
}

/** Returns a child of an internal node. */
constexpr position down(position node_position, std::size_t child_index) {
    return {.height = node_position.height - 1, .offset = (2 * node_position.offset) + child_index};
}

// The three visits occur on entry, between children and on exit.
/** Independent cursor over the three visits to each position. */
struct walk_iterator {
    /** A coordinate returned by value. */
    using value_type = position;
    /** Signed distance between iterators. */
    using difference_type = std::ptrdiff_t;
    /** The traversal can be repeated. */
    using iterator_category = std::forward_iterator_tag;
    /** Dereferencing produces a coordinate. */
    using reference = position;
    /** There is no pointer into a node array. */
    using pointer = void;
    /** The traversal boundary. */
    position root_position{};
    /** Coordinates of the next visit. */
    position current_position{};
    /** Selects entry, middle or exit. */
    std::size_t visit_order{};
    /** The current stage, three at the end. */
    std::size_t visit_stage{};
    /** Compares traversal state. */
    constexpr bool operator==(walk_iterator const&) const = default;

    /** Returns the current coordinate. */
    constexpr position operator*() const { return current_position; }

    /** Moves between entry, middle and exit stages. */
    constexpr void advance() {
        if (visit_stage < 2) {
            if (current_position.height != 0) {
                current_position = down(current_position, visit_stage);
                visit_stage = 0;
            } else {
                ++visit_stage;
            }
        } else if (current_position == root_position) {
            visit_stage = 3;
        } else {
            visit_stage = 1 + (current_position.offset % 2);
            current_position = up(current_position);
        }
    }

    /** On entry, finish the current subtree without visiting its children. */
    constexpr void skip_descendants() { visit_stage = 2; }

    /** Moves to the next selected stage. */
    constexpr walk_iterator& operator++() {
        do {
            advance();
        } while (visit_stage != visit_order && visit_stage != 3);
        return *this;
    }

    /** Saves the cursor and advances. */
    constexpr walk_iterator operator++(int) {
        auto old_value = *this;
        ++*this;
        return old_value;
    }
};

/** Makes a bounded depth-first range. */
constexpr auto walk(position root_position, std::size_t visit_order, bool valid_shape) {
    walk_iterator const last_value{
        .root_position = root_position,
        .current_position = root_position,
        .visit_order = visit_order,
        .visit_stage = 3,
    };
    auto first_value = last_value;
    if (valid_shape) {
        first_value.visit_stage = 0;
        if (visit_order != 0) {
            ++first_value;
        }
    }
    return std::ranges::subrange(first_value, last_value);
}
}  // namespace detail

/** Describes a perfect binary tree.

    Invalid extents yield empty traversals.
    Geometry views own their coordinates and remain valid after destruction. */
class topology {
    std::size_t leaves_;

public:
    /** Constructs geometry without allocating.
     @param leaf_count A power of two for a usable shape. */
    explicit constexpr topology(std::size_t leaf_count)
        : leaves_(std::has_single_bit(leaf_count) ? leaf_count : 0) {}

    /** Counts positions at the bottom.
     @return Zero for invalid geometry. */
    [[nodiscard]] constexpr std::size_t leaf_count() const { return leaves_; }

    /** Measures the longest path.
     @return Number of edges to a leaf. */
    [[nodiscard]] constexpr std::size_t height() const {
        return (leaves_ != 0u) ? static_cast<std::size_t>(std::countr_zero(leaves_)) : 0;
    }

    /** Identifies the top position.
     @return The root coordinate. */
    [[nodiscard]] constexpr position root() const { return {.height = height(), .offset = 0}; }

    /** Checks both coordinates.
     @param node_position Candidate address.
     @return True within this shape. */
    [[nodiscard]] constexpr bool contains(position node_position) const {
        return node_position.height <= height() &&
               node_position.offset < (leaves_ >> node_position.height);
    }

    /** Computes a slot for a valid position.
     @param node_position Coordinate within the tree.
     @return Zero-based in-order index. */
    [[nodiscard]] constexpr std::size_t in_order(position node_position) const {
        return contains(node_position)
                   ? ((((2 * node_position.offset) + 1) << node_position.height) - 1)
                   : 0;
    }

    /** Maps a valid coordinate into storage.
     @param node_position Coordinate within the tree.
     @param slot_order Layout used for the entire store.
     @return The slot index. */
    [[nodiscard]] constexpr std::size_t index(position node_position, layout slot_order) const {
        if (slot_order == layout::inorder) {
            return in_order(node_position);
        }
        return contains(node_position)
                   ? (leaves_ >> node_position.height) - 1 + node_position.offset
                   : 0;
    }

    /** Walks a subtree in parent-first order.
     @param node_position Starting coordinate.
     @return A forward range, empty for invalid coordinates. */
    [[nodiscard]] constexpr auto subtree(position node_position) const {
        return detail::walk(node_position, 0, contains(node_position));
    }

    /** Visits each parent first.
     @return Depth-first preorder. */
    [[nodiscard]] constexpr auto preorder() const { return subtree(root()); }

    /** Visits a parent between its children.
     @return Depth-first inorder. */
    [[nodiscard]] constexpr auto inorder() const { return detail::walk(root(), 1, leaves_ != 0); }

    /** Visits each parent last.
     @return Depth-first postorder. */
    [[nodiscard]] constexpr auto postorder() const { return detail::walk(root(), 2, leaves_ != 0); }

    /** Enumerates a single row.
     @param row_height Distance above the leaves.
     @return Left-to-right positions. */
    [[nodiscard]] constexpr auto level(std::size_t row_height) const {
        return std::views::iota(std::size_t{}, row_height > height() ? 0 : leaves_ >> row_height) |
               std::views::transform(
                   [row_height](auto row_index) { return position{row_height, row_index}; });
    }

    /** Enumerates leaf positions.
     @return Row zero. */
    [[nodiscard]] constexpr auto leaves() const { return level(0); }

    /** Enumerates entire rows.
     @return Rows from the leaves up. */
    [[nodiscard]] constexpr auto levels() const {
        return std::views::iota(std::size_t{}, (leaves_ != 0u) ? height() + 1 : 0) |
               std::views::transform(
                   [tree_shape = *this](auto row_height) { return tree_shape.level(row_height); });
    }

    /** Visits shallower nodes first.
     @return All rows starting at the root. */
    [[nodiscard]] constexpr auto breadth_first() const {
        return std::views::iota(std::size_t{}, (leaves_ != 0u) ? leaves_ + (leaves_ - 1) : 0) |
               std::views::transform([tree_height = height()](std::size_t slot_index) {
                   auto const heap_index = slot_index + 1;
                   return position{
                       .height =
                           tree_height - static_cast<std::size_t>(std::bit_width(heap_index) - 1),
                       .offset = heap_index - std::bit_floor(heap_index),
                   };
               });
    }

    /** Selects the parents.
     @return Internal positions in preorder. */
    [[nodiscard]] constexpr auto internal_nodes() const {
        return preorder() |
               std::views::filter([](position node_position) { return node_position.height != 0; });
    }

    /** Finds immediate descendants.
     @param node_position Parent coordinate.
     @return Zero or two child positions. */
    [[nodiscard]] constexpr auto children(position node_position) const {
        return std::views::iota(
                   std::size_t{},
                   static_cast<std::size_t>(
                       contains(node_position) && (node_position.height != 0u) ? 2 : 0)) |
               std::views::transform([node_position](auto child_index) {
                   return detail::down(node_position, child_index);
               });
    }

    /** Pairs each ancestor with its off-path child before filtering.
     @param node_position Starting coordinate.
     @return Steps from the node toward the root. */
    [[nodiscard]] constexpr auto path_steps(position node_position) const {
        return std::views::iota(std::size_t{},
                                contains(node_position) ? height() - node_position.height : 0) |
               std::views::transform([node_position](auto step_index) {
                   position const path_node{
                       node_position.height + step_index,
                       node_position.offset >> step_index,
                   };
                   return path_step{
                       .ancestor = detail::up(path_node),
                       .sibling = {.height = path_node.height, .offset = path_node.offset ^ 1U},
                   };
               });
    }

    /** Enumerates the direct path.
     @param node_position Starting node.
     @return Parents, nearest first. */
    [[nodiscard]] constexpr auto ancestors(position node_position) const {
        return path_steps(node_position) |
               std::views::transform([](path_step step_value) { return step_value.ancestor; });
    }

    /** Enumerates the copath.
     @param node_position Starting node.
     @return Siblings, nearest first. */
    [[nodiscard]] constexpr auto siblings(position node_position) const {
        return path_steps(node_position) |
               std::views::transform([](path_step step_value) { return step_value.sibling; });
    }
};

/** Checks a perfect envelope.
 @param tree_shape Shape under inspection.
 @return True for a positive power-of-two extent. */
[[nodiscard]] constexpr bool validate_shape(topology tree_shape) {
    return tree_shape.leaf_count() != 0;
}
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_TOPOLOGY_HPP
