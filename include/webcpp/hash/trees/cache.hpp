// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Bounded cache keyed by snapshot context and position. */
#ifndef WEBCPP_HASH_TREES_CACHE_HPP
#define WEBCPP_HASH_TREES_CACHE_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace webcpp::hash::trees {
/** Fixed capacity cache.

    Use distinct context IDs for every tree, policy, generation, extent
    and layout. Lookup and change take linear time in Capacity.
 @tparam Commitment Value type.
 @tparam Capacity Number of entries. */
template <class Commitment, std::size_t Capacity>
class basic_hash_cache {
    struct entry {
        std::uint64_t context_id{};
        position node_position{};
        Commitment node_value;
        bool invalidated = false;
    };

    std::array<std::optional<entry>, Capacity> entries_{};
    std::size_t count_ = 0;

    [[nodiscard]] constexpr std::size_t locate(std::uint64_t context_id,
                                               position node_position) const {
        for (std::size_t slot_index = 0; slot_index < Capacity; ++slot_index) {
            auto const& cache_slot = entries_[slot_index];
            if (cache_slot && cache_slot->context_id == context_id &&
                cache_slot->node_position == node_position) {
                return slot_index;
            }
        }
        return Capacity;
    }

public:
    /** Reads an exact match until the next mutation.
    @param context_id Caller-assigned snapshot identity.
    @param node_position Logical coordinate.
    @return A borrowed value, or null for a miss. */
    [[nodiscard]] constexpr Commitment const* find(std::uint64_t context_id,
                                                   position node_position) const& {
        auto const slot_index = locate(context_id, node_position);
        if (slot_index == Capacity) {
            return nullptr;
        }
        auto const& cache_slot = entries_[slot_index];
        if (!cache_slot || cache_slot->invalidated) {
            return nullptr;
        }
        return std::addressof(cache_slot->node_value);
    }

    /** Prevents borrowing a value from a temporary cache. */
    [[nodiscard]] auto find(std::uint64_t, position) const&& = delete;

    /** Stores or replaces a commitment.

        If constructing the stored commitment throws, the slot is free.
        Other entries are unchanged.
    @param context_id Snapshot identity.
    @param node_position Logical coordinate.
    @param node_value New commitment.
    @return Success or insufficient capacity. */
    [[nodiscard]] boost::system::result<void> insert_or_assign(std::uint64_t context_id,
                                                               position node_position,
                                                               Commitment node_value) {
        auto slot_index = locate(context_id, node_position);
        if (slot_index == Capacity) {
            slot_index = 0;
            while (slot_index < Capacity && entries_[slot_index]) {
                ++slot_index;
            }
            if (slot_index == Capacity) {
                return error::invalid_output_size;
            }
        } else {
            --count_;
        }
        entries_[slot_index].emplace(context_id, node_position, std::move(node_value));
        ++count_;
        return {};
    }

    /** Retains a reserved slot while preventing stale reads.
    @param context_id Snapshot identity.
    @param node_position Logical coordinate. */
    void invalidate(std::uint64_t context_id, position node_position) {
        auto const slot_index = locate(context_id, node_position);
        if (slot_index != Capacity) {
            if (auto& cache_slot = entries_[slot_index]) {
                cache_slot->invalidated = true;
            }
        }
    }

    /** Releases a slot.
    @param context_id Snapshot identity.
    @param node_position Logical coordinate. */
    void erase(std::uint64_t context_id, position node_position) {
        auto const slot_index = locate(context_id, node_position);
        if (slot_index != Capacity) {
            entries_[slot_index].reset();
            --count_;
        }
    }

    /** Releases every slot. */
    void clear() {
        for (auto& cache_slot : entries_) {
            cache_slot.reset();
        }
        count_ = 0;
    }

    /** Counts reserved slots.
    @return Occupancy including invalidated entries. */
    [[nodiscard]] constexpr std::size_t size() const { return count_; }

    /** Checks for available contents.
    @return True if no slots are reserved. */
    [[nodiscard]] constexpr bool empty() const { return count_ == 0; }
};
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_CACHE_HPP
