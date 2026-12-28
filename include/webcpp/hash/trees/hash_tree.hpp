// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Materialized commitments, selective recomputation and snapshot comparison. */
#ifndef WEBCPP_HASH_TREES_HASH_TREE_HPP
#define WEBCPP_HASH_TREES_HASH_TREE_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>
#include <webcpp/hash/trees/topology.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <ranges>
#include <span>
#include <utility>

namespace webcpp::hash::trees {
/** One storage slot.

    Dirty values are unavailable until recomputed.
 @tparam Commitment Complete authenticated value. */
template <class Commitment>
struct node_slot {
    /** Last value, disengaged for an absent node. */
    std::optional<Commitment> value;
    /** True after an edit to this subtree. */
    bool dirty = false;
};

/** Borrows a positional store.

    Its owner must outlive all derived views.
 @tparam Commitment The value in each cell. */
template <class Commitment>
class hash_tree_view {
    topology shape_;
    std::span<node_slot<Commitment> const> slots_;
    layout order_;
    std::size_t count_;

public:
    /** Complete node value. */
    using commitment_type = Commitment;

    /** Adapts either physical order.
    @param tree_shape Perfect envelope.
    @param slot_range Contiguous slots.
    @param slot_order Physical order.
    @param logical_count Actual leaves, or zero for a full envelope. */
    constexpr hash_tree_view(topology tree_shape, std::span<node_slot<Commitment> const> slot_range,
                             layout slot_order = layout::breadth_first,
                             std::size_t logical_count = 0)
        : shape_(tree_shape),
          slots_(slot_range),
          order_(slot_order),
          count_((logical_count != 0u) ? logical_count : tree_shape.leaf_count()) {}

    /** Inspects the physical layout.
    @return Geometry by value. */
    [[nodiscard]] constexpr topology shape() const { return shape_; }

    /** Measures the bottom row.
    @return Number of real leaves. */
    [[nodiscard]] constexpr std::size_t leaf_count() const { return count_; }

    /** Checks envelope and capacity.
    @return True for a minimal envelope with sufficient storage. */
    [[nodiscard]] constexpr bool valid() const {
        auto const envelope_size = shape_.leaf_count();
        return (envelope_size != 0u) && count_ <= envelope_size && count_ > envelope_size / 2 &&
               slots_.size() >= envelope_size + (envelope_size - 1);
    }

    /** Checks for a logical node.
    @param node_position Address to inspect.
    @return False for virtual or out-of-bounds positions. */
    [[nodiscard]] constexpr bool contains(position node_position) const {
        return valid() && shape_.contains(node_position) &&
               node_position.offset <= ((count_ - 1) >> node_position.height);
    }

    /** Reads one clean commitment.
    @param node_position Address in the logical tree.
    @return The value, or an error for an invalid or unavailable node. */
    [[nodiscard]] boost::system::result<Commitment> at(position node_position) const {
        if (!contains(node_position)) {
            return error::invalid_parameters;
        }
        auto const& stored_node = slots_[shape_.index(node_position, order_)];
        if (!stored_node.value || stored_node.dirty) {
            return error::invalid_parameters;
        }
        return *stored_node.value;
    }

    /** Reads the authenticated top.
    @return Root value or an unavailable-node error. */
    [[nodiscard]] boost::system::result<Commitment> root() const { return at(shape_.root()); }

    /** Iterates over the physical buffer.
    @return A span borrowing the caller's storage. */
    [[nodiscard]] constexpr auto nodes() const { return slots_; }

    /** Selects real leaf slots.
    @return A read-only random-access view in leaf order. */
    [[nodiscard]] auto leaves() const {
        return std::views::iota(std::size_t{}, valid() ? count_ : 0) |
               std::views::transform(
                   [tree_view = *this](std::size_t leaf_index) -> node_slot<Commitment> const& {
                       return tree_view
                           .slots_[tree_view.shape_.index({0, leaf_index}, tree_view.order_)];
                   });
    }
};

/** Owns an array or adapts a writable span.

    Start with empty slots.
 @tparam Commitment Authenticated value.
 @tparam Storage Sized contiguous range of node slots. */
template <class Commitment, class Storage>
class basic_hash_tree {
    topology shape_;
    Storage slots_;
    layout order_;
    std::size_t count_;

public:
    /** Complete node value. */
    using commitment_type = Commitment;

    /** Creates an envelope over supplied slots.
    @param leaf_capacity Physical leaf capacity, a power of two.
    @param node_storage Preallocated slots, moved into this object.
    @param slot_order Layout for this lifetime.
    @param logical_count Number of real leaves, zero for full. */
    explicit basic_hash_tree(std::size_t leaf_capacity, Storage node_storage = Storage(),
                             layout slot_order = layout::breadth_first,
                             std::size_t logical_count = 0)
        : shape_(leaf_capacity),
          slots_(std::move(node_storage)),
          order_(slot_order),
          count_((logical_count != 0u) ? logical_count : leaf_capacity) {}

    /** Adapts the slots without copying.
    @return A read-only view valid until destruction or storage replacement. */
    [[nodiscard]] hash_tree_view<Commitment> view() const& {
        return {shape_, slots_, order_, count_};
    }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto view() const&& = delete;

    /** Counts engaged slots, including dirty values, in linear time.
    @return Physical occupancy. */
    [[nodiscard]] std::size_t size() const {
        return std::ranges::count_if(
            slots_, [](auto const& stored_value) { return stored_value.value.has_value(); });
    }

    /** Checks occupancy.
    @return True for no stored values. */
    [[nodiscard]] bool empty() const { return size() == 0; }

    /** Inspects storage.
    @return The total number of slots. */
    [[nodiscard]] std::size_t capacity() const { return slots_.size(); }

    /** Reads the root.
    @return A clean value or an error. */
    [[nodiscard]] auto root() const { return view().root(); }

    /** Borrows ordered leaves.
    @return Slots for real leaves. */
    [[nodiscard]] auto leaves() const& { return view().leaves(); }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto leaves() const&& = delete;

    /** Borrows all slots.
    @return Read-only physical storage. */
    [[nodiscard]] auto nodes() const& { return view().nodes(); }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto nodes() const&& = delete;

    /** Selects invalidated slots.
    @return Dirty nodes in storage order. */
    [[nodiscard]] auto dirty_nodes() const& {
        return nodes() | std::views::filter(&node_slot<Commitment>::dirty);
    }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto dirty_nodes() const&& = delete;

    /** Clears all commitments, retaining capacity. */
    void clear() {
        for (auto& node_value : slots_) {
            node_value = {};
        }
    }

    /** Marks the ancestor chain dirty.
    @param node_position Address of the changed node. */
    void invalidate_path(position node_position) {
        if (view().contains(node_position)) {
            for (auto const parent_position : shape_.ancestors(node_position)) {
                slots_[shape_.index(parent_position, order_)].dirty = true;
            }
        }
    }

    /** Discards descendants while retaining a clean subtree commitment.

        Restoring a discarded branch requires supplying its missing values.
        Work is linear in the subtree size.
        @param node_position Root to keep.
        @return Success, or a lookup error before any change. */
    [[nodiscard]] boost::system::result<void> prune(position node_position) {
        auto const root_result = view().at(node_position);
        if (!root_result) {
            return root_result.error();
        }
        for (auto const child_position : shape_.subtree(node_position)) {
            if (child_position != node_position && view().contains(child_position)) {
                slots_[shape_.index(child_position, order_)] = {};
            }
        }
        return {};
    }

    /** Invalidates internal commitments below and above a node.

        Leaf commitments are preserved. Work is linear in subtree size plus height.
        @param node_position Root of the affected subtree.
        @return Success or an invalid position error. */
    [[nodiscard]] boost::system::result<void> invalidate_subtree(position node_position) {
        if (!view().contains(node_position)) {
            return error::invalid_parameters;
        }
        invalidate_path(node_position);
        for (auto const child_position : shape_.subtree(node_position)) {
            if (child_position.height && view().contains(child_position)) {
                slots_[shape_.index(child_position, order_)].dirty = true;
            }
        }
        return {};
    }

    /** Changes a known commitment, invalidating its ancestors.
    @param node_position Address to write.
    @param node_value Replacement commitment.
    @return Success or a position or capacity error. */
    [[nodiscard]] boost::system::result<void> replace(position node_position,
                                                      Commitment node_value) {
        if (!view().valid()) {
            return error::invalid_output_size;
        }
        if (!view().contains(node_position)) {
            return error::invalid_parameters;
        }
        invalidate_path(node_position);
        slots_[shape_.index(node_position, order_)] = {std::move(node_value), false};
        return {};
    }

private:
    /** Combines children already visited by the postorder cursor. */
    template <ordered_policy Policy>
    [[nodiscard]] boost::system::result<Commitment> combine_children(position node_position,
                                                                     Policy& tree_policy) const {
        auto const left_value = view().at(detail::down(node_position, 0));
        if (!left_value) {
            return left_value.error();
        }
        auto const right_position = detail::down(node_position, 1);
        if (!view().contains(right_position)) {
            return detail::combine_single(tree_policy, node_position, *left_value);
        }
        auto const right_value = view().at(right_position);
        if (!right_value) {
            return right_value.error();
        }
        return detail::combine_pair(tree_policy, node_position, *left_value, *right_value);
    }

public:
    /** Rebuilds the dirty part in postorder.

        Clean descendants are skipped.
    @tparam Policy Ordered policy shared with the existing nodes.
    @param node_position Subtree to visit.
    @param tree_policy Parent operations.
    @return A clean value or the first error. */
    template <ordered_policy Policy>
    [[nodiscard]] boost::system::result<Commitment> recompute(position node_position,
                                                              Policy& tree_policy) {
        if (!view().contains(node_position)) {
            return error::invalid_parameters;
        }
        detail::walk_iterator tree_cursor{
            .root_position = node_position,
            .current_position = node_position,
        };
        for (; tree_cursor.visit_stage != 3; tree_cursor.advance()) {
            auto const current_node = *tree_cursor;
            if (!view().contains(current_node)) {
                tree_cursor.skip_descendants();
                continue;
            }
            auto& stored_value = slots_[shape_.index(current_node, order_)];
            if (tree_cursor.visit_stage == 0 && (!stored_value.dirty || !current_node.height)) {
                if (stored_value.dirty || !stored_value.value) {
                    return error::invalid_parameters;
                }
                tree_cursor.skip_descendants();
            } else if (tree_cursor.visit_stage == 2) {
                auto parent_value = combine_children(current_node, tree_policy);
                if (!parent_value) {
                    return parent_value.error();
                }
                stored_value = {std::move(*parent_value), false};
            }
        }
        return view().at(node_position);
    }
};

/** Hashes a replacement before changing a leaf.
 @tparam Tree Writable store.
 @tparam Input Projected leaf value.
 @tparam Policy Leaf operations.
 @param tree_store Destination.
 @param leaf_index Zero-based address.
 @param leaf_input Input for the policy.
 @param tree_policy Policy associated with this tree.
 @return Success or a position, capacity or hashing error. */
template <class Tree, class Input, class Policy>
    requires leaf_hasher<Policy, position, Input>
[[nodiscard]] boost::system::result<void> update_leaf(Tree& tree_store, std::size_t leaf_index,
                                                      Input&& leaf_input, Policy& tree_policy) {
    position const leaf_position{.height = 0, .offset = leaf_index};
    if (!tree_store.view().contains(leaf_position)) {
        return error::invalid_parameters;
    }
    auto leaf_value = tree_policy.leaf(leaf_position, std::forward<Input>(leaf_input));
    if (!leaf_value) {
        return leaf_value.error();
    }
    return tree_store.replace(leaf_position, std::move(*leaf_value));
}

/** Recomputes the union of changed paths, once per dirty parent.
 @tparam Tree Materialized tree.
 @tparam Policy Ordered commitment operations.
 @param tree_store Candidate store.
 @param tree_policy Original policy.
 @return The clean root or an error, leaving completed subtrees reusable. */
template <class Tree, ordered_policy Policy>
[[nodiscard]] auto recompute_dirty(Tree& tree_store, Policy& tree_policy) {
    return tree_store.recompute(tree_store.view().shape().root(), tree_policy);
}

/** Invalidates a path and recomputes all pending paths to the root.
 @tparam Tree Materialized tree.
 @tparam Policy Parent operations.
 @param tree_store Candidate store.
 @param node_position Changed address.
 @param tree_policy Policy in use.
 @return A new root or an error. */
template <class Tree, ordered_policy Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> recompute_path(Tree& tree_store,
                                                                         position node_position,
                                                                         Policy& tree_policy) {
    if (!tree_store.view().contains(node_position)) {
        return error::invalid_parameters;
    }
    tree_store.invalidate_path(node_position);
    return recompute_dirty(tree_store, tree_policy);
}

/** Checks the reported root against its slot and each parent against its children.

    Validation stops at the first failed lookup. A single leaf is its own root.
 @tparam View Readable tree.
 @tparam Policy Ordered operations.
 @param tree_view Snapshot under review.
 @param tree_policy Original policy.
 @return False for an incorrect hash, or an error for missing data. */
template <class View, ordered_policy Policy>
[[nodiscard]] boost::system::result<bool> validate_hashes(View tree_view, Policy& tree_policy) {
    if (!tree_view.valid()) {
        return error::invalid_parameters;
    }
    auto const root_position = tree_view.shape().root();
    auto const stored_root = tree_view.at(root_position);
    if (!stored_root) {
        return stored_root.error();
    }
    for (auto const node_position : tree_view.shape().internal_nodes()) {
        if (!tree_view.contains(node_position)) {
            continue;
        }
        auto const parent_value =
            node_position == root_position ? stored_root : tree_view.at(node_position);
        if (!parent_value) {
            return parent_value.error();
        }
        auto left_value = tree_view.at(detail::down(node_position, 0));
        if (!left_value) {
            return left_value.error();
        }
        auto const right_position = detail::down(node_position, 1);
        auto expected_value = [&] -> boost::system::result<commitment_t<Policy>> {
            if (!tree_view.contains(right_position)) {
                return detail::combine_single(tree_policy, node_position, *left_value);
            }
            auto right_value = tree_view.at(right_position);
            if (!right_value) {
                return right_value.error();
            }
            return detail::combine_pair(tree_policy, node_position, *left_value, *right_value);
        }();
        if (!expected_value) {
            return expected_value.error();
        }
        if (*expected_value != *parent_value) {
            return false;
        }
    }
    auto const root_value = tree_view.root();
    if (!root_value) {
        return root_value.error();
    }
    return *root_value == *stored_root;
}

namespace detail {
/** Compares once and lends the source value to the mismatch handler. */
template <class Left, class Right, class Visitor>
[[nodiscard]] boost::system::result<bool> compare_at(Left& first_tree, Right& second_tree,
                                                     position node_position, Visitor&& on_change) {
    if (first_tree.leaf_count() != second_tree.leaf_count()) {
        return error::invalid_parameters;
    }
    auto first_value = first_tree.at(node_position);
    if (!first_value) {
        return first_value.error();
    }
    auto second_value = second_tree.at(node_position);
    if (!second_value) {
        return second_value.error();
    }
    if (*first_value == *second_value) {
        return true;
    }
    return std::forward<Visitor>(on_change)(node_position, *second_value);
}
}  // namespace detail

/** Compares commitments in the same policy and context.
 @tparam Left First readable tree.
 @tparam Right Second readable tree.
 @param first_tree First snapshot.
 @param second_tree Second snapshot.
 @param node_position Matching coordinate.
 @return Commitment equality or an error. */
template <class Left, class Right>
[[nodiscard]] boost::system::result<bool> equal_subtrees(Left first_tree, Right second_tree,
                                                         position node_position) {
    return detail::compare_at(
        first_tree, second_tree, node_position,
        [](position /*node_position*/, auto const& /*node_value*/) { return false; });
}

/** Compares two compatible snapshots.
 @tparam Left First readable tree.
 @tparam Right Second readable tree.
 @param first_tree First snapshot.
 @param second_tree Second snapshot.
 @return Root equality or an error. */
template <class Left, class Right>
[[nodiscard]] auto compare_roots(Left first_tree, Right second_tree) {
    return equal_subtrees(first_tree, second_tree, first_tree.shape().root());
}

namespace detail {
/** Visits changed leaves with both the position and the value already read. */
template <class Left, class Right, class Visitor>
[[nodiscard]] boost::system::result<bool> visit_changes(Left& first_tree, Right& second_tree,
                                                        Visitor leaf_visitor) {
    topology const tree_shape = first_tree.shape();
    auto const tree_walk = walk(tree_shape.root(), 0, true);
    for (auto node_iter = tree_walk.begin(); node_iter != tree_walk.end(); ++node_iter) {
        auto const node_position = *node_iter;
        if (node_position != tree_shape.root() && !first_tree.contains(node_position)) {
            node_iter.skip_descendants();
            continue;
        }
        if (!node_position.height) {
            auto const next_step = compare_at(first_tree, second_tree, node_position, leaf_visitor);
            if (!next_step || !*next_step) {
                return next_step;
            }
            continue;
        }
        auto const same_value = equal_subtrees(first_tree, second_tree, node_position);
        if (!same_value) {
            return same_value.error();
        }
        if (*same_value) {
            node_iter.skip_descendants();
        }
    }
    return true;
}
}  // namespace detail

/** Skips equal subtrees and visits changed leaves in order.
 @tparam Left First readable tree.
 @tparam Right Second readable tree.
 @tparam Visitor Receives a position and returns result<bool> to continue.
 @param first_tree First snapshot.
 @param second_tree Second snapshot under the same policy.
 @param leaf_visitor Receives each differing leaf.
 @return True for a full walk, false for early stop, or an error. */
template <class Left, class Right, class Visitor>
[[nodiscard]] boost::system::result<bool> diff(Left first_tree, Right second_tree,
                                               Visitor leaf_visitor) {
    return detail::visit_changes(first_tree, second_tree,
                                 [&](position leaf_position, auto const& /*leaf_value*/) {
                                     return leaf_visitor(leaf_position);
                                 });
}

/** Locates the earliest difference.
 @tparam Left First readable tree.
 @tparam Right Second readable tree.
 @param first_tree First snapshot.
 @param second_tree Compatible second snapshot.
 @return A position, an empty optional for equality or an error. */
template <class Left, class Right>
[[nodiscard]] boost::system::result<std::optional<position>> find_first_difference(
    Left first_tree, Right second_tree) {
    std::optional<position> first_change;
    auto const walk_result =
        diff(first_tree, second_tree, [&](position node_position) -> boost::system::result<bool> {
            first_change = node_position;
            return false;
        });
    if (!walk_result) {
        return walk_result.error();
    }
    return first_change;
}

/** Copies changed leaves and rebuilds their common ancestors.

    Reads each visited source position once. On a read or write error,
    discard the candidate. Earlier leaf writes may have invalidated its root.
 @tparam Tree Writable destination.
 @tparam View Disjoint source.
 @tparam Policy Same policy on both stores.
 @param tree_store Destination, a candidate until the return succeeds.
 @param other_view Source snapshot.
 @param tree_policy Parent operation.
 @return Rebuilt root or an error. */
template <class Tree, class View, ordered_policy Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> copy_changed_nodes(Tree& tree_store,
                                                                             View other_view,
                                                                             Policy& tree_policy) {
    auto target_view = tree_store.view();
    auto const walk_result = detail::visit_changes(
        target_view, other_view,
        [&](position node_position, auto const& source_value) -> boost::system::result<bool> {
            auto const copied_node = tree_store.replace(node_position, source_value);
            if (!copied_node) {
                return copied_node.error();
            }
            return true;
        });
    if (!walk_result) {
        return walk_result.error();
    }
    return recompute_dirty(tree_store, tree_policy);
}
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_HASH_TREE_HPP
