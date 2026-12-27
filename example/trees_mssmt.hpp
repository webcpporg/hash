// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Taproot Assets' MS-SMT commitment formats and wire encoding. See mssmt/{node,proof,encoding}.go
// at lightninglabs/taproot-assets commit 3472f9e31d2b5d3c3007b8580582fa7a805c9075.

#ifndef WEBCPP_HASH_EXAMPLE_TREES_MSSMT_HPP
#define WEBCPP_HASH_EXAMPLE_TREES_MSSMT_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/byte_pieces.hpp>
#include <webcpp/hash/error.hpp>
#include <webcpp/hash/kdf.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#include <boost/endian/conversion.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace example::mssmt {
namespace trees = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;
using key = std::array<std::uint8_t, 32>;

// tag::commitment[]
struct commitment {
    std::array<std::uint8_t, 32> hash_value{};
    std::uint64_t total_sum{};
    bool operator==(commitment const&) const = default;
};

enum class version { v0, v1 };
using empties = std::array<commitment, 257>;
using proof = std::array<commitment, 256>;
using wire = std::array<std::uint8_t, 34 + (40 * 256)>;
// end::commitment[]

[[nodiscard]] inline std::array<std::uint8_t, 8> amount(std::uint64_t total_sum) {
    std::array<std::uint8_t, 8> sum_bytes{};
    boost::endian::store_big_u64(sum_bytes.data(), total_sum);
    return sum_bytes;
}

[[nodiscard]] inline result<commitment> commit(webcpp::hash::byte_pieces input_parts,
                                               std::uint64_t total_sum) {
    auto const digest = trees::hash_pieces<webcpp::hash::digests::sha2_256, 32>(input_parts);
    if (!digest) {
        return digest.error();
    }
    return commitment{.hash_value = *digest, .total_sum = total_sum};
}

[[nodiscard]] inline result<commitment> leaf(std::span<std::uint8_t const> input_bytes,
                                             std::uint64_t total_sum) {
    return commit({input_bytes, amount(total_sum)}, total_sum);
}

// tag::policy[]
struct policy {
    using commitment_type = commitment;
    using key_type = key;
    static constexpr std::size_t depth = 256;
    version branch_version;
    empties const& empty_table;

    [[nodiscard]] static constexpr bool bit(key const& leaf_key, std::size_t bit_index) noexcept {
        return ((static_cast<std::uint32_t>(leaf_key[bit_index / 8]) >> (bit_index % 8)) & 1U) != 0;
    }

    [[nodiscard]] result<commitment> empty_at(std::size_t node_height) const {
        if (node_height > depth) {
            return error::invalid_parameters;
        }
        return empty_table[node_height];
    }

    [[nodiscard]] result<commitment> parent(std::size_t node_height, commitment const& left_value,
                                            commitment const& right_value) const {
        if (node_height == 0 || node_height > depth) {
            return error::invalid_parameters;
        }
        if (left_value.total_sum >
            std::numeric_limits<std::uint64_t>::max() - right_value.total_sum) {
            return error::input_too_long;
        }
        auto const total_sum = left_value.total_sum + right_value.total_sum;
        if (branch_version == version::v0) {
            return commit({left_value.hash_value, right_value.hash_value, amount(total_sum)},
                          total_sum);
        }

        // Only equal canonical empty children retain the original chain.
        if (total_sum == 0 && left_value == empty_table[node_height - 1] &&
            right_value == left_value) {
            return empty_table[node_height];
        }
        return commit(
            {
                left_value.hash_value,
                amount(left_value.total_sum),
                right_value.hash_value,
                amount(right_value.total_sum),
            },
            total_sum);
    }
};

// end::policy[]

// Height zero is the empty leaf. Both versions use this same table.
[[nodiscard]] inline result<void> initialize(empties& empty_table) {
    auto const empty_leaf = leaf({}, 0);
    if (!empty_leaf) {
        return empty_leaf.error();
    }
    empty_table.front() = *empty_leaf;
    policy const original{.branch_version = version::v0, .empty_table = empty_table};
    for (std::size_t parent_height = 1; parent_height < empty_table.size(); ++parent_height) {
        auto const& child_value = empty_table[parent_height - 1];
        auto const parent_value = original.parent(parent_height, child_value, child_value);
        if (!parent_value) {
            return parent_value.error();
        }
        empty_table[parent_height] = *parent_value;
    }
    return {};
}

// Two-byte count, 40 bytes per retained sibling, then the 32-byte bitmap.
[[nodiscard]] inline result<std::size_t> encode(proof const& siblings,
                                                std::span<std::uint8_t> output_bytes,
                                                policy const& tree_policy) {
    proof retained{};
    std::array<std::uint8_t, 32> bitmap{};
    auto const count = trees::compress_proof(siblings, retained, bitmap, tree_policy);
    if (!count) {
        return count.error();
    }
    auto const byte_count = 34 + (*count * 40);
    if (output_bytes.size() < byte_count) {
        return error::invalid_output_size;
    }
    boost::endian::store_big_u16(output_bytes.data(), static_cast<std::uint16_t>(*count));
    auto cursor = output_bytes.subspan(2);
    for (auto const& node_value : std::span(retained).first(*count)) {
        std::ranges::copy(node_value.hash_value, cursor.begin());
        boost::endian::store_big_u64(cursor.data() + 32, node_value.total_sum);
        cursor = cursor.subspan(40);
    }
    std::ranges::copy(bitmap, cursor.begin());
    return byte_count;
}

// Accept exactly one canonical proof, including its bitmap.
[[nodiscard]] inline result<void> decode(std::span<std::uint8_t const> input_bytes, proof& siblings,
                                         policy const& tree_policy) {
    if (input_bytes.size() < 34) {
        return error::invalid_parameters;
    }
    std::size_t const count = boost::endian::load_big_u16(input_bytes.data());
    if (count > policy::depth || input_bytes.size() != 34 + (count * 40)) {
        return error::invalid_parameters;
    }
    proof retained{};
    auto cursor = input_bytes.subspan(2);
    for (auto& node_value : std::span(retained).first(count)) {
        std::ranges::copy(cursor.first(32), node_value.hash_value.begin());
        node_value.total_sum = boost::endian::load_big_u64(cursor.data() + 32);
        cursor = cursor.subspan(40);
    }
    return trees::expand_proof(std::span(retained).first(count), cursor, siblings, tree_policy);
}

}  // namespace example::mssmt

#endif  // WEBCPP_HASH_EXAMPLE_TREES_MSSMT_HPP
