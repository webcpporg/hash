// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Sparse binary paths over bounded external storage. */
#ifndef WEBCPP_HASH_TREES_SPARSE_HPP
#define WEBCPP_HASH_TREES_SPARSE_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>

namespace webcpp::hash::trees {

/**
 A binary policy that maps each key to a unique path of fixed depth.

 The first direction is bit zero, taken at the root. The bit function is total and stable.
 The policy authenticates the full commitment, including any metadata. An empty leaf has a
 reserved commitment. Combining two canonical empty siblings must give the canonical empty
 parent of the next height. A policy for sequences alone cannot prove absence at a key.

 @tparam Policy A policy with key_type, commitment_type and a positive constant size_t depth.
*/
template <class Policy>
concept sparse_policy =
    binary_parent_hasher<Policy const, std::size_t> &&
    std::equality_comparable<commitment_t<Policy>> &&
    std::is_nothrow_copy_constructible_v<commitment_t<Policy>> &&
    std::is_nothrow_copy_assignable_v<commitment_t<Policy>> &&
    requires(Policy const& tree_policy, Policy::key_type const& leaf_key, std::size_t node_height) {
        requires std::same_as<decltype(Policy::depth), std::size_t const>;
        requires(Policy::depth > 0 && Policy::depth < std::numeric_limits<std::size_t>::max());
        { tree_policy.bit(leaf_key, node_height) } noexcept -> std::same_as<bool>;
        {
            tree_policy.empty_at(node_height)
        } -> std::same_as<boost::system::result<commitment_t<Policy>>>;
    };

/**
 One slot of external storage for a sparse tree.

 @tparam Commitment A complete authenticated value, possibly without a default constructor.
*/
template <class Commitment>
struct sparse_node {
    /** The stored prefix commitment while occupied. */
    std::optional<Commitment> value{};
    /** Child slot numbers or a free list link while vacant. */
    std::array<std::size_t, 2> children{};
};

/**
 Bounds the number of slots needed by a sparse tree.

 @tparam Policy The key mapping and maximum depth.
 @param leaf_count The maximum number of simultaneous occupied leaves.
 @return Zero for no leaves, otherwise one plus the leaf count times depth, or input_too_long.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<std::size_t> sparse_storage_size(std::size_t leaf_count) {
    if (leaf_count == 0) {
        return std::size_t{0};
    }
    constexpr auto size_limit = std::numeric_limits<std::size_t>::max();
    if (leaf_count > (size_limit - 1) / Policy::depth) {
        return error::input_too_long;
    }
    return 1 + (leaf_count * Policy::depth);
}

namespace detail {
/** Pass the bit ordinal by value so the policy cannot advance a path cursor. */
template <sparse_policy Policy>
[[nodiscard]] bool path_bit(Policy const& tree_policy, typename Policy::key_type const& leaf_key,
                            std::size_t bit_index) noexcept {
    return tree_policy.bit(leaf_key, bit_index);
}

/** Give empty_at a writable height isolated from the caller's proof index. */
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> empty_node(Policy const& tree_policy,
                                                                     std::size_t node_height) {
    return tree_policy.empty_at(node_height);
}

/** Consumes siblings bottom up, optionally replacing consumed inputs with staged descendants. */
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> sparse_fold(
    Policy const& tree_policy, typename Policy::key_type const& leaf_key,
    commitment_t<Policy> const& leaf_value, std::span<commitment_t<Policy> const> proof_nodes,
    std::span<commitment_t<Policy>> staged_path = {}) {
    if (proof_nodes.size() != Policy::depth) {
        return error::invalid_parameters;
    }
    auto current_value = leaf_value;
    for (std::size_t child_height = 0; child_height < Policy::depth; ++child_height) {
        auto const& sibling_value = proof_nodes[child_height];
        auto const right_side =
            detail::path_bit(tree_policy, leaf_key, Policy::depth - 1 - child_height);
        auto const next_value =
            right_side
                ? detail::combine_pair(tree_policy, child_height + 1, sibling_value, current_value)
                : detail::combine_pair(tree_policy, child_height + 1, current_value, sibling_value);
        if (!next_value) {
            return next_value.error();
        }
        if (!staged_path.empty()) {
            staged_path[child_height] = current_value;
        }
        current_value = *next_value;
    }
    return current_value;
}
}  // namespace detail

/**
 A sparse tree that stores one slot per distinct occupied prefix.

 The caller supplies exclusive storage for the lifetime of the tree. The tree copies the policy.
 Any inputs it references must remain stable and live. Readers may share an immutable tree when
 its policy supports concurrent reads. A writer requires exclusive access. No iterators escape.

 @tparam Policy The policy binding the key mapping, empties and commitment calculation.
*/
template <sparse_policy Policy>
class basic_sparse_tree {
public:
    /** The key passed to the policy's bit function. */
    using key_type = Policy::key_type;
    /** The value in an occupied slot. */
    using commitment_type = commitment_t<Policy>;

    /**
     Starts an empty tree without visiting the slots.

     @param tree_policy The policy to copy.
     @param node_slots Exclusive storage, initially available in full.
    */
    basic_sparse_tree(Policy const& tree_policy, std::span<sparse_node<commitment_type>> node_slots)
        : policy(tree_policy), slots_(node_slots) {}

    /** Prevents sharing mutable storage. */
    basic_sparse_tree(basic_sparse_tree const&) = delete;

    /** Prevents rebinding mutable storage. */
    basic_sparse_tree& operator=(basic_sparse_tree const&) = delete;

    /** Counts occupied leaves in constant time. @return The leaf count. */
    [[nodiscard]] std::size_t size() const noexcept { return leaves_; }

    /** Counts occupied prefixes in constant time. @return The number of live slots. */
    [[nodiscard]] std::size_t node_count() const noexcept { return count_; }

    /** Reports the slot budget in constant time. @return The number of supplied slots. */
    [[nodiscard]] std::size_t capacity() const noexcept { return slots_.size(); }

    /**
     Reads the root in constant time plus at most one policy call.
     @return The full root, or an error computing the empty root.
    */
    [[nodiscard]] boost::system::result<commitment_type> root() const {
        return read(root_, Policy::depth);
    }

    /**
     Looks up a leaf in at most depth steps.

     @param leaf_key The key to locate.
     @return The stored commitment, the canonical empty leaf, or a policy error.
    */
    [[nodiscard]] boost::system::result<commitment_type> at(key_type const& leaf_key) const {
        auto slot_index = root_;
        for (std::size_t bit_index = 0; bit_index < Policy::depth && slot_index != absent;
             ++bit_index) {
            slot_index = slots_[slot_index].children[detail::path_bit(policy, leaf_key, bit_index)];
        }
        return read(slot_index, 0);
    }

    /**
     Collects siblings in order from the leaf to the root.

     @param leaf_key The key whose position to visit.
     @param proof_output Space for depth commitments, disjoint from the tree.
     @return Whether the key is occupied, or an error leaving partial output.
    */
    [[nodiscard]] boost::system::result<bool> siblings(
        key_type const& leaf_key, std::span<commitment_type> proof_output) const {
        auto const path_info = inspect(leaf_key, proof_output);
        if (!path_info) {
            return path_info.error();
        }
        return path_info->existing == Policy::depth + 1;
    }

    /**
     Inserts or replaces an occupied leaf, or removes it for the canonical empty leaf.

     At most depth parent computations and two walks suffice. A failure leaves the tree
     unchanged. A removed path immediately returns its unshared slots for reuse.

     @param leaf_key The position to update.
     @param leaf_value The new leaf commitment.
     @param work_space Scratch for depth commitments, disjoint from the tree and inputs.
     @return The new root, invalid_output_size for short storage or scratch, or a policy error.
    */
    [[nodiscard]] boost::system::result<commitment_type> replace(
        key_type const& leaf_key, commitment_type const& leaf_value,
        std::span<commitment_type> work_space) {
        auto const path_info = inspect(leaf_key, work_space);
        if (!path_info) {
            return path_info.error();
        }
        auto const empty_leaf = detail::empty_node(policy, 0);
        if (!empty_leaf) {
            return empty_leaf.error();
        }
        bool const had_leaf = path_info->existing == Policy::depth + 1;
        bool const remove_leaf = leaf_value == *empty_leaf;
        if (remove_leaf && !had_leaf) {
            return root();
        }
        if (Policy::depth + 1 - path_info->existing > capacity() - count_) {
            return error::invalid_output_size;
        }

        // Stage the child on each level in the space vacated by its sibling.
        auto const path_nodes = work_space.first(Policy::depth);
        auto const next_root =
            detail::sparse_fold(policy, leaf_key, leaf_value, path_nodes, path_nodes);
        if (!next_root) {
            return next_root.error();
        }
        publish(leaf_key, *next_root, path_nodes,
                remove_leaf ? path_info->shared : Policy::depth + 1);
        if (remove_leaf) {
            --leaves_;
        } else if (!had_leaf) {
            ++leaves_;
        }
        return *next_root;
    }

private:
    static constexpr std::size_t absent = std::numeric_limits<std::size_t>::max();
    Policy const policy;
    std::span<sparse_node<commitment_type>> slots_;
    std::size_t root_ = absent;
    std::size_t free_ = absent;
    std::size_t count_{};
    std::size_t leaves_{};

    struct prefix_counts {
        std::size_t existing{};
        std::size_t shared{};
    };

    [[nodiscard]] boost::system::result<commitment_type> read(std::size_t slot_index,
                                                              std::size_t node_height) const {
        if (slot_index == absent) {
            return detail::empty_node(policy, node_height);
        }
        auto const& slot_value = slots_[slot_index].value;
        if (!slot_value) {
            return error::invalid_parameters;
        }
        return *slot_value;
    }

    // The deepest occupied sibling determines which ancestors survive an erase.
    [[nodiscard]] boost::system::result<prefix_counts> inspect(
        key_type const& leaf_key, std::span<commitment_type> proof_output) const {
        if (proof_output.size() < Policy::depth) {
            return error::invalid_output_size;
        }
        prefix_counts path_info;
        auto slot_index = root_;
        for (std::size_t bit_index = 0; bit_index < Policy::depth; ++bit_index) {
            auto sibling_index = absent;
            if (slot_index != absent) {
                ++path_info.existing;
                auto const right_side = detail::path_bit(policy, leaf_key, bit_index);
                auto const& child_slots = slots_[slot_index].children;
                sibling_index = child_slots[!right_side];
                slot_index = child_slots[right_side];
                if (sibling_index != absent) {
                    path_info.shared = bit_index + 1;
                }
            }
            auto const node_height = Policy::depth - 1 - bit_index;
            auto const sibling_value = read(sibling_index, node_height);
            if (!sibling_value) {
                return sibling_value.error();
            }
            proof_output[node_height] = *sibling_value;
        }
        if (slot_index != absent) {
            ++path_info.existing;
        }
        return path_info;
    }

    // With the free list drained the first count_ slots are all live.
    [[nodiscard]] std::size_t acquire() noexcept {
        auto const slot_index = free_ == absent ? count_ : free_;
        auto& node_slot = slots_[slot_index];
        if (free_ != absent) {
            free_ = node_slot.children[0];
        }
        node_slot.children = {absent, absent};
        ++count_;
        return slot_index;
    }

    // Only unshared prefixes are linked below the retained parent.
    void release(std::size_t slot_index, key_type const& leaf_key,
                 std::size_t node_depth) noexcept {
        while (slot_index != absent) {
            auto& node_slot = slots_[slot_index];
            auto const next_index =
                node_depth == Policy::depth
                    ? absent
                    : node_slot.children[detail::path_bit(policy, leaf_key, node_depth)];
            node_slot.value.reset();
            node_slot.children[0] = free_;
            free_ = slot_index;
            --count_;
            ++node_depth;
            slot_index = next_index;
        }
    }

    void publish(key_type const& leaf_key, commitment_type const& next_root,
                 std::span<commitment_type const> path_nodes, std::size_t retained_count) noexcept {
        auto* slot_link = &root_;
        for (std::size_t node_depth = 0; node_depth < retained_count; ++node_depth) {
            if (*slot_link == absent) {
                *slot_link = acquire();
            }
            auto& node_slot = slots_[*slot_link];
            node_slot.value.emplace(node_depth == 0 ? next_root
                                                    : path_nodes[Policy::depth - node_depth]);
            if (node_depth == Policy::depth) {
                return;
            }
            slot_link = &node_slot.children[detail::path_bit(policy, leaf_key, node_depth)];
        }
        auto const removed_slot = *slot_link;
        *slot_link = absent;
        release(removed_slot, leaf_key, retained_count);
    }
};

/**
 Makes a transition witness for an occupied or vacant key in linear time in depth.

 @tparam Policy The sparse tree policy.
 @param tree_view The source tree.
 @param leaf_key The key whose leaf may change.
 @param proof_output Space for depth commitments, disjoint from the tree.
 @return The prior leaf commitment, or an error leaving possible partial output.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<commitment_t<Policy>> make_update_proof(
    basic_sparse_tree<Policy> const& tree_view, typename Policy::key_type const& leaf_key,
    std::span<commitment_t<Policy>> proof_output) {
    auto const path_result = tree_view.siblings(leaf_key, proof_output);
    if (!path_result) {
        return path_result.error();
    }
    return tree_view.at(leaf_key);
}

/**
 Collects siblings for an occupied key in linear time in depth.

 @tparam Policy The sparse tree policy.
 @param tree_view The source tree.
 @param leaf_key The occupied key.
 @param proof_output Space for depth commitments, disjoint from the tree.
 @return Success, invalid_parameters for absence, or another error leaving possible partial output.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<void> make_inclusion_proof(
    basic_sparse_tree<Policy> const& tree_view, typename Policy::key_type const& leaf_key,
    std::span<commitment_t<Policy>> proof_output) {
    auto const path_result = tree_view.siblings(leaf_key, proof_output);
    if (!path_result) {
        return path_result.error();
    }
    if (!*path_result) {
        return error::invalid_parameters;
    }
    return {};
}

/**
 Collects siblings for a vacant key in linear time in depth.

 @tparam Policy The sparse tree policy.
 @param tree_view The source tree.
 @param leaf_key The vacant key.
 @param proof_output Space for depth commitments, disjoint from the tree.
 @return Success, invalid_parameters for occupancy, or another error leaving possible partial
 output.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<void> make_non_inclusion_proof(
    basic_sparse_tree<Policy> const& tree_view, typename Policy::key_type const& leaf_key,
    std::span<commitment_t<Policy>> proof_output) {
    auto const path_result = tree_view.siblings(leaf_key, proof_output);
    if (!path_result) {
        return path_result.error();
    }
    if (*path_result) {
        return error::invalid_parameters;
    }
    return {};
}

/**
 Verifies an occupied leaf in exactly depth parent calls on success.

 @tparam Policy The sparse tree policy.
 @param expected_root The independently trusted root.
 @param leaf_key The claimed key.
 @param leaf_value The claimed occupied leaf commitment.
 @param proof_nodes Exactly depth siblings, leaf first.
 @param tree_policy The trusted policy.
 @return Whether the root agrees, invalid_parameters for an empty claim or wrong length,
         or a policy error.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_inclusion(
    commitment_t<Policy> const& expected_root, typename Policy::key_type const& leaf_key,
    commitment_t<Policy> const& leaf_value, std::span<commitment_t<Policy> const> proof_nodes,
    Policy const& tree_policy) {
    if (proof_nodes.size() != Policy::depth) {
        return error::invalid_parameters;
    }
    auto const empty_leaf = detail::empty_node(tree_policy, 0);
    if (!empty_leaf) {
        return empty_leaf.error();
    }
    if (leaf_value == *empty_leaf) {
        return error::invalid_parameters;
    }
    auto const root_value = detail::sparse_fold(tree_policy, leaf_key, leaf_value, proof_nodes);
    if (!root_value) {
        return root_value.error();
    }
    return *root_value == expected_root;
}

/**
 Verifies the canonical empty leaf in exactly depth parent calls on success.

 @tparam Policy The sparse tree policy.
 @param expected_root The independently trusted root.
 @param leaf_key The claimed vacant key.
 @param proof_nodes Exactly depth siblings, leaf first.
 @param tree_policy The trusted policy.
 @return Whether the root agrees, invalid_parameters for wrong length, or a policy error.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_non_inclusion(
    commitment_t<Policy> const& expected_root, typename Policy::key_type const& leaf_key,
    std::span<commitment_t<Policy> const> proof_nodes, Policy const& tree_policy) {
    if (proof_nodes.size() != Policy::depth) {
        return error::invalid_parameters;
    }
    auto const empty_leaf = detail::empty_node(tree_policy, 0);
    if (!empty_leaf) {
        return empty_leaf.error();
    }

    auto const root_value = detail::sparse_fold(tree_policy, leaf_key, *empty_leaf, proof_nodes);
    if (!root_value) {
        return root_value.error();
    }
    return *root_value == expected_root;
}

/**
 Checks a single key change against two independent roots in at most twice depth parent calls.

 @tparam Policy The sparse tree policy.
 @param old_root The trusted previous root.
 @param new_root The expected resulting root.
 @param leaf_key The changed key.
 @param old_leaf The prior commitment, possibly empty.
 @param new_leaf The replacement commitment, possibly empty.
 @param proof_nodes Exactly depth unchanged siblings, leaf first.
 @param tree_policy The trusted policy.
 @return Whether both roots agree, invalid_parameters for wrong length, or a policy error.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<bool> verify_update(
    commitment_t<Policy> const& old_root, commitment_t<Policy> const& new_root,
    typename Policy::key_type const& leaf_key, commitment_t<Policy> const& old_leaf,
    commitment_t<Policy> const& new_leaf, std::span<commitment_t<Policy> const> proof_nodes,
    Policy const& tree_policy) {
    auto const old_value = detail::sparse_fold(tree_policy, leaf_key, old_leaf, proof_nodes);
    if (!old_value) {
        return old_value.error();
    }
    if (*old_value != old_root) {
        return false;
    }
    auto const new_value = detail::sparse_fold(tree_policy, leaf_key, new_leaf, proof_nodes);
    if (!new_value) {
        return new_value.error();
    }
    return *new_value == new_root;
}

/**
 Removes canonical empty siblings in linear time in depth.

 @tparam Policy The sparse tree policy.
 @param proof_nodes Exactly depth siblings, leaf first.
 @param explicit_nodes Output for each retained commitment, at most depth.
 @param empty_bits Exactly ceil(depth / 8) bytes, low bit first, one for each empty sibling.
 @param tree_policy The source of canonical empty commitments.
 @pre All buffers are disjoint.
 @return The retained count or an error leaving possible partial output.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<std::size_t> compress_proof(
    std::span<commitment_t<Policy> const> proof_nodes,
    std::span<commitment_t<Policy>> explicit_nodes, std::span<std::uint8_t> empty_bits,
    Policy const& tree_policy) {
    if (proof_nodes.size() != Policy::depth) {
        return error::invalid_parameters;
    }
    if (empty_bits.size() != 1 + ((Policy::depth - 1) / 8)) {
        return error::invalid_output_size;
    }
    std::ranges::fill(empty_bits, std::uint8_t{0});
    std::size_t output_count = 0;
    for (std::size_t node_height = 0; node_height < Policy::depth; ++node_height) {
        auto const empty_value = detail::empty_node(tree_policy, node_height);
        if (!empty_value) {
            return empty_value.error();
        }
        if (proof_nodes[node_height] == *empty_value) {
            empty_bits[node_height / 8] |= static_cast<std::uint8_t>(1U << (node_height % 8));
        } else {
            if (output_count == explicit_nodes.size()) {
                return error::invalid_output_size;
            }
            explicit_nodes[output_count++] = proof_nodes[node_height];
        }
    }
    return output_count;
}

/**
 Restores omitted siblings in linear time in depth and rejects redundant encodings.

 @tparam Policy The sparse tree policy.
 @param explicit_nodes The retained nonempty siblings, leaf first.
 @param empty_bits Exactly ceil(depth / 8) bytes with zero unused bits, one for each omitted
 sibling.
 @param proof_output Space for depth commitments.
 @param tree_policy The source of canonical empty commitments.
 @pre All buffers are disjoint.
 @return Success or an error leaving possible partial output.
*/
template <sparse_policy Policy>
[[nodiscard]] boost::system::result<void> expand_proof(
    std::span<commitment_t<Policy> const> explicit_nodes, std::span<std::uint8_t const> empty_bits,
    std::span<commitment_t<Policy>> proof_output, Policy const& tree_policy) {
    if (proof_output.size() < Policy::depth) {
        return error::invalid_output_size;
    }
    if (empty_bits.size() != 1 + ((Policy::depth - 1) / 8) ||
        explicit_nodes.size() > Policy::depth) {
        return error::invalid_parameters;
    }
    if constexpr (Policy::depth % 8 != 0) {
        if ((empty_bits.back() >> (Policy::depth % 8)) != 0) {
            return error::invalid_parameters;
        }
    }
    std::size_t input_index = 0;
    for (std::size_t node_height = 0; node_height < Policy::depth; ++node_height) {
        auto const empty_value = detail::empty_node(tree_policy, node_height);
        if (!empty_value) {
            return empty_value.error();
        }
        if ((empty_bits[node_height / 8] & (1U << (node_height % 8))) != 0) {
            proof_output[node_height] = *empty_value;
        } else {
            if (input_index == explicit_nodes.size() ||
                explicit_nodes[input_index] == *empty_value) {
                return error::invalid_parameters;
            }
            proof_output[node_height] = explicit_nodes[input_index++];
        }
    }
    if (input_index != explicit_nodes.size()) {
        return error::invalid_parameters;
    }
    return {};
}

}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_SPARSE_HPP
