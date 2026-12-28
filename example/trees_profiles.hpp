// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_HASH_EXAMPLE_TREES_PROFILES_HPP
#define WEBCPP_HASH_EXAMPLE_TREES_PROFILES_HPP

#include <webcpp/hash/algorithms.hpp>
#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/policies.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

namespace example {
namespace ht = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;
using tag_type = webcpp::hash::digests::sha2_256;
using hash_bytes = std::array<std::uint8_t, 32>;

[[nodiscard]] inline result<hash_bytes> twice(std::span<std::uint8_t const> bytes) {
    auto first = ht::hash_pieces<tag_type, 32>({bytes});
    if (!first) {
        return first.error();
    }
    return ht::hash_pieces<tag_type, 32>({*first});
}

struct bitcoin_node {
    hash_bytes bytes;
    bool mutated = false;
    bool operator==(bitcoin_node const&) const = default;
};

struct bitcoin {
    using commitment_type = bitcoin_node;

    [[nodiscard]] static result<bitcoin_node> leaf(ht::position /*position*/,
                                                   hash_bytes const& input) {
        return bitcoin_node{.bytes = input};
    }

    [[nodiscard]] static result<bitcoin_node> empty_root() { return bitcoin_node{}; }

    [[nodiscard]] static result<bitcoin_node> combine(bitcoin_node const& a, bitcoin_node const& b,
                                                      bool real) {
        auto first = ht::hash_pieces<tag_type, 32>({a.bytes, b.bytes});
        if (!first) {
            return first.error();
        }
        auto second = ht::hash_pieces<tag_type, 32>({*first});
        if (!second) {
            return second.error();
        }
        return bitcoin_node{
            .bytes = *second,
            .mutated = a.mutated || b.mutated || (real && a.bytes == b.bytes),
        };
    }

    [[nodiscard]] static result<bitcoin_node> parent(ht::position /*position*/,
                                                     bitcoin_node const& a, bitcoin_node const& b) {
        return combine(a, b, true);
    }

    [[nodiscard]] static result<bitcoin_node> unpaired(ht::position /*position*/,
                                                       bitcoin_node const& a) {
        return combine(a, a, false);
    }
};

struct torrent {
    using commitment_type = hash_bytes;
    std::size_t base = 0;

    [[nodiscard]] static result<hash_bytes> leaf(ht::position /*position*/,
                                                 hash_bytes const& input) {
        return input;
    }

    [[nodiscard]] static result<hash_bytes> empty_root() { return error::invalid_parameters; }

    [[nodiscard]] static result<hash_bytes> parent(ht::position /*position*/, hash_bytes const& a,
                                                   hash_bytes const& b) {
        return ht::hash_pieces<tag_type, 32>({a, b});
    }

    [[nodiscard]] static result<hash_bytes> empty_at(std::size_t height) {
        hash_bytes zero{};
        for (std::size_t i = 0; i < height; ++i) {
            auto next = parent({}, zero, zero);
            if (!next) {
                return next.error();
            }
            zero = *next;
        }
        return zero;
    }

    [[nodiscard]] result<hash_bytes> unpaired(ht::position pos, hash_bytes const& left) const {
        auto right = empty_at(base + pos.height - 1);
        if (!right) {
            return right.error();
        }
        return parent(pos, left, *right);
    }
};

struct file_summary {
    std::optional<hash_bytes> root;
    std::size_t count = 0;
};

[[nodiscard]] inline result<file_summary> file_root(std::span<std::uint8_t const> bytes,
                                                    std::size_t length,
                                                    std::span<hash_bytes> output) {
    constexpr std::size_t block = 16384;
    if (length < block || !std::has_single_bit(length)) {
        return error::invalid_parameters;
    }
    if (bytes.empty()) {
        return file_summary{};
    }
    auto const pieces = 1 + ((bytes.size() - 1) / length);
    if (pieces > 1 && output.size() < pieces) {
        return error::invalid_output_size;
    }
    auto const height = static_cast<std::size_t>(std::countr_zero(length / block));
    torrent policy;
    ht::basic_frontier<hash_bytes, std::numeric_limits<std::size_t>::digits> work;
    for (std::size_t i = 0; i < pieces; ++i) {
        auto chunk = bytes.first(std::min(length, bytes.size()));
        bytes = bytes.subspan(chunk.size());
        work.clear();
        while (!chunk.empty()) {
            auto const data = chunk.first(std::min(block, chunk.size()));
            auto digest = ht::hash_pieces<tag_type, 32>({data});
            if (!digest) {
                return digest.error();
            }
            if (auto const added = work.append(*digest, policy); !added) {
                return added.error();
            }
            chunk = chunk.subspan(data.size());
        }
        auto piece = work.root(policy);
        if (!piece) {
            return piece.error();
        }
        if (pieces == 1) {
            return file_summary{.root = *piece, .count = 0};
        }
        for (std::size_t row = std::bit_width(work.size() - 1); row < height; ++row) {
            piece = policy.unpaired({.height = row + 1, .offset = 0}, *piece);
            if (!piece) {
                return piece.error();
            }
        }
        output[i] = *piece;
    }
    policy.base = height;
    auto root = ht::compute_root(output.first(pieces), policy, work);
    if (!root) {
        return root.error();
    }
    return file_summary{.root = *root, .count = pieces};
}
}  // namespace example
#endif  // WEBCPP_HASH_EXAMPLE_TREES_PROFILES_HPP
