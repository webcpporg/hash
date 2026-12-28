// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/algorithms.hpp>
#include <webcpp/hash/digest.hpp>
#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include <webcpp/hash/trees/proof.hpp>

#include "../example/hex.hpp"
#include "../example/trees_profiles.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace {
namespace t = webcpp::hash::trees;
using namespace example;

// Reduce the original txids level by level with the independent digest interface.
hash_bytes bitcoin_reference(std::array<hash_bytes, 65> copy, std::size_t n) {
    for (auto width = n; width > 1; width = (width + 1) / 2) {
        for (std::size_t j = 0; j < width; j += 2) {
            auto pair = webcpp::hash::sha2_256{};
            pair.update(copy[j].data(), 32);
            pair.update(copy[std::min(j + 1, width - 1)].data(), 32);
            auto first = pair.result();
            auto second = webcpp::hash::sha2_256{};
            second.update(first.data(), 32);
            auto final = second.result();
            std::copy_n(final.data(), 32, copy[j / 2].begin());
        }
    }
    return copy[0];
}

void bitcoin_prefixes(std::array<hash_bytes, 65> const& data, bitcoin& p,
                      t::basic_frontier<bitcoin_node, 8>& f) {
    // Keep one frontier alive across every query, independently of the batch workspace.
    t::basic_frontier<bitcoin_node, 8> stream;
    for (std::size_t n = 1; n <= data.size(); ++n) {
        if (!BOOST_TEST(stream.append(data[n - 1], p))) {
            return;
        }
        auto const expected = bitcoin_reference(data, n);
        auto const batch = t::compute_root(std::span(data).first(n), p, f);
        auto const prefix = stream.root(p);
        BOOST_TEST(batch && batch->bytes == expected);
        BOOST_TEST(prefix && prefix->bytes == expected && !prefix->mutated);
        BOOST_TEST_EQ(stream.size(), n);
        BOOST_TEST(t::validate_frontier(stream));
    }
}

void bitcoin_test() {
    bitcoin p;
    t::basic_frontier<bitcoin_node, 8> f;
    std::array<hash_bytes, 65> data{};
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i][0] = static_cast<std::uint8_t>(i + 1);
    }
    auto const root = [&](std::size_t n) {
        return t::compute_root(std::span(data).first(n), p, f);
    };
    auto const empty = root(0);
    if (!BOOST_TEST(empty)) {
        return;
    }
    BOOST_TEST(empty->bytes == hash_bytes{});
    BOOST_TEST(!empty->mutated);
    BOOST_TEST(root(1).value().bytes == data[0]);
    BOOST_TEST(hex(root(2).value().bytes) ==
               "4bb6dd7f695e21b2665306aa4af643b21aaed64ee28baf98fc0baac77a6e8fff");
    auto const three = root(3);
    if (!BOOST_TEST(three)) {
        return;
    }
    BOOST_TEST(!three->mutated);
    BOOST_TEST(hex(three->bytes) ==
               "6a0d809efdf8c4436bc8f524f88e2dbbeed17b2588bec857f14924c684b5ffe9");
    BOOST_TEST(hex(root(5).value().bytes) ==
               "2740649f88688e32e5e55053398a26bdb9900d6c4f82f5015f80c0775d20e9e7");
    bitcoin_prefixes(data, p, f);
    data[3] = data[2];
    BOOST_TEST(root(4).value().mutated && root(4).value().bytes == three->bytes);
    data[2] = data[1];
    BOOST_TEST(!root(4).value().mutated);
    data[2] = data[0];
    data[3] = data[1];
    BOOST_TEST(root(4).value().mutated);
    std::swap(data[0], data[1]);
    BOOST_TEST(hex(root(2).value().bytes) !=
               "4bb6dd7f695e21b2665306aa4af643b21aaed64ee28baf98fc0baac77a6e8fff");
}

void torrent_padding() {
    auto const zero = torrent::empty_at(0);
    auto const one = torrent::empty_at(1);
    auto const two = torrent::empty_at(2);
    BOOST_TEST(zero && *zero == hash_bytes{});
    BOOST_TEST(one &&
               hex(*one) == "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b");
    BOOST_TEST(two &&
               hex(*two) == "db56114e00fdd4c1f85c892bf35ac9a89289aaecb1ebd0a96cde606a748b5d71");
    std::vector<std::uint8_t> const all_zero(16384);
    auto const real = file_root(all_zero, 16384, {});
    BOOST_TEST(real && real->root && zero && *real->root != *zero);
}

void torrent_fragments(std::span<std::uint8_t const> bytes, std::span<std::size_t const> lengths,
                       hash_bytes const& expected) {
    constexpr std::size_t block_size = 16384;
    torrent policy;
    t::basic_frontier<hash_bytes, 4> stream;
    std::size_t next = 0;
    std::size_t remaining = 0;
    while (!bytes.empty()) {
        auto block = bytes.first(std::min(bytes.size(), block_size));
        bytes = bytes.subspan(block.size());
        auto state = webcpp::hash::hasher<tag_type>::make();
        if (!BOOST_TEST(state)) {
            return;
        }
        while (!block.empty()) {
            // A fragment crossing a block boundary continues in the next hasher.
            if (remaining == 0) {
                remaining = lengths[next % lengths.size()];
                ++next;
            }
            auto const take = std::min(remaining, block.size());
            if (!BOOST_TEST(state->update(block.first(take)))) {
                return;
            }
            remaining -= take;
            block = block.subspan(take);
        }
        hash_bytes digest{};
        if (!BOOST_TEST(state->finish(digest)) || !BOOST_TEST(stream.append(digest, policy))) {
            return;
        }
    }
    auto const result = stream.root(policy);
    BOOST_TEST(result && *result == expected);
}

void torrent_isolation(std::span<std::uint8_t const> data) {
    auto const first_file = data.first(65537);
    auto const second_file = data.subspan(65537);
    std::array<hash_bytes, 3> shared{};
    auto const first = file_root(first_file, 32768, shared);
    if (!BOOST_TEST(first && first->root && first->count == 3)) {
        return;
    }
    auto const saved = shared;
    auto const second = file_root(second_file, 32768, shared);
    if (!BOOST_TEST(second && second->root && second->count == 2)) {
        return;
    }
    BOOST_TEST(hex(*second->root) ==
               "390cbe2d96019345cc75baba050ff61f0ab0b9eb856ae16f39f00aeeb11c95b3");
    BOOST_TEST(first->root != second->root);
    auto const again = file_root(first_file, 32768, shared);
    BOOST_TEST(again && again->root == first->root && again->count == first->count);
    BOOST_TEST(shared == saved);
}

void torrent_layer(std::span<hash_bytes const> pieces, hash_bytes const& expected) {
    t::basic_frontier<hash_bytes, 4> work;
    torrent policy{.base = 1};
    auto const reconstructed = t::compute_root(pieces, policy, work);
    BOOST_TEST(reconstructed && *reconstructed == expected);
    policy.base = 0;
    auto const wrong_height = t::compute_root(pieces, policy, work);
    BOOST_TEST(wrong_height && *wrong_height != expected);
}

void published_pieces(std::span<std::uint8_t const> file, file_summary const& summary,
                      std::span<hash_bytes const> pieces) {
    if (!BOOST_TEST(summary.root && summary.count == 3)) {
        return;
    }
    BOOST_TEST(hex(*summary.root) ==
               "27e4ccf8e3d554bfce504235da1292c2c8beb24ba5b3e1cd62f41bd692517fbe");
    BOOST_TEST(hex(pieces[0]) ==
               "d9e13d0b676ad681164ef0b7b5910d1328ea83a047cad57e619d76bbe3a08525");
    BOOST_TEST(hex(pieces[1]) ==
               "e28097eaaa55956702cf8195d1a551dbabb63e3d679b294cf33d506a6b5ef479");
    BOOST_TEST(hex(pieces[2]) ==
               "8a7cb6fc2fcf2b65859480261bf31e6756a35052ece4872bb0a7748a581e2722");
    torrent_layer(pieces.first(summary.count), *summary.root);
    torrent_fragments(file, std::array<std::size_t, 5>{16383, 2, 8191, 8197, 32771}, *summary.root);
    torrent_fragments(file, std::array<std::size_t, 6>{1, 257, 8192, 16385, 57, 4099},
                      *summary.root);
    torrent_fragments(file, std::array<std::size_t, 1>{65537}, *summary.root);
}

void check_file(std::span<std::uint8_t const> file) {
    auto const n = file.size();
    std::array<hash_bytes, 10> pieces{};
    auto a = file_root(file, 32768, pieces);
    if (!BOOST_TEST(a)) {
        return;
    }
    BOOST_TEST(a->root.has_value() == (n > 0));
    BOOST_TEST_EQ(a->count, n <= 32768 ? 0 : (n + 32767) / 32768);
    if (n == 65537) {
        published_pieces(file, *a, pieces);
    }
    for (auto const length : {16384, 32768, 65536, 131072}) {
        auto const other = file_root(file, length, pieces);
        BOOST_TEST(other && other->root == a->root);
    }
    auto const saved = pieces;
    for (auto const length : {0, 8192, 24576}) {
        BOOST_TEST(file_root(file, length, pieces).error() ==
                   webcpp::hash::error::invalid_parameters);
        BOOST_TEST(pieces == saved);
    }
}

void torrent_test() {
    std::vector<std::uint8_t> data(131073);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::uint8_t>(i % 251);
    }
    torrent_isolation(data);
    for (auto const n : {0, 1, 16383, 16384, 16385, 32768, 32769, 65537, 131073}) {
        auto const file = std::span(data).first(n);
        check_file(file);
    }
}

void implicit_siblings(bitcoin_node const& root, bitcoin_node const& leaf,
                       t::basic_proof<bitcoin_node, 5> const& path, bitcoin& p) {
    // Only the left subtree is transmitted. Duplicate-last siblings are implicit.
    if (!BOOST_TEST_EQ(path.size(), 1U)) {
        return;
    }
    std::array explicit_path{
        t::proof_node<bitcoin_node>{.location = {.height = 0, .offset = 5}, .value = leaf},
        *path.begin(),
    };
    BOOST_TEST(t::verify_inclusion(root, leaf, 4, 5, explicit_path, p).error() ==
               webcpp::hash::error::invalid_parameters);
    explicit_path[0].value.bytes[0] ^= 1U;
    BOOST_TEST(t::verify_inclusion(root, leaf, 4, 5, explicit_path, p).error() ==
               webcpp::hash::error::invalid_parameters);
}

void bitcoin_branches() {
    bitcoin p;
    using node = bitcoin_node;
    using slots = std::array<t::node_slot<node>, 15>;
    t::basic_hash_tree<node, slots> store(8, slots(), t::layout::breadth_first, 5);
    for (std::size_t i = 0; i < 5; ++i) {
        hash_bytes value{};
        value[0] = static_cast<std::uint8_t>(i + 1);
        BOOST_TEST(t::update_leaf(store, i, value, p));
    }
    auto root = t::recompute_dirty(store, p);
    if (!BOOST_TEST(root)) {
        return;
    }
    for (std::size_t i = 0; i < 5; ++i) {
        auto leaf = store.view().at({.height = 0, .offset = i}).value();
        t::basic_proof<node, 5> path;
        BOOST_TEST(t::make_inclusion_proof(store.view(), i, path));
        BOOST_TEST(t::verify_inclusion(*root, leaf, i, 5, path.view(), p) == true);
        BOOST_TEST(t::verify_inclusion(*root, leaf, 5, 5, path.view(), p).error() ==
                   webcpp::hash::error::invalid_parameters);
        if (i == 4) {
            implicit_siblings(*root, leaf, path, p);
        }
        auto reversed = leaf.bytes;
        std::ranges::reverse(reversed);
        auto display = from_hex(hex(reversed));
        std::ranges::reverse(display);
        BOOST_TEST(std::ranges::equal(display, leaf.bytes));
        leaf.bytes[2] ^= 1U;
        BOOST_TEST(t::verify_inclusion(*root, leaf, i, 5, path.view(), p) == false);
        BOOST_TEST(path.push({.location = {.height = 0, .offset = i}, .value = leaf}));
        BOOST_TEST(!t::verify_inclusion(*root, leaf, i, 5, path.view(), p));
    }
}

void hash_blocks(std::array<hash_bytes, 8>& blocks) {
    for (std::size_t i = 0; i < 5; ++i) {
        std::array<std::uint8_t, 100> data{};
        data[99] = static_cast<std::uint8_t>(i);
        blocks[i] =
            t::hash_pieces<tag_type, 32>({std::span(data).first(13), std::span(data).subspan(13)})
                .value();
        BOOST_TEST((t::hash_pieces<tag_type, 32>({data}) == blocks[i]));
    }
}

void torrent_branches() {
    torrent q;
    std::array<hash_bytes, 8> blocks{};
    t::basic_hash_tree<hash_bytes, std::array<t::node_slot<hash_bytes>, 15>> file(8);
    hash_blocks(blocks);
    for (std::size_t i = 0; i < 8; ++i) {
        BOOST_TEST(t::update_leaf(file, i, blocks[i], q));
    }
    auto anchor = t::recompute_dirty(file, q);
    if (!BOOST_TEST(anchor)) {
        return;
    }
    for (std::size_t base = 0; base < 2; ++base) {
        t::basic_proof<hash_bytes, 3> path;
        BOOST_TEST(t::make_range_proof(file.view(), base, 0, 2, path));
        std::array inputs{
            file.view().at({.height = base, .offset = 0}).value(),
            file.view().at({.height = base, .offset = 1}).value(),
        };
        BOOST_TEST(t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view(), q) == true);
        BOOST_TEST(
            t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view().first(0), q).error() ==
            webcpp::hash::error::invalid_parameters);
        BOOST_TEST(t::verify_range_proof(*anchor, base, 2, 8, inputs, path.view(), q).error() ==
                   webcpp::hash::error::invalid_parameters);
        inputs[1][0] ^= 1U;
        BOOST_TEST(t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view(), q) == false);
        for (auto const length : {0, 1, 3, 16}) {
            BOOST_TEST(!t::make_range_proof(file.view(), base, 0, length, path));
        }
        BOOST_TEST(!t::make_range_proof(file.view(), base, 1, 2, path));
    }
}

void branches() {
    bitcoin_branches();
    torrent_branches();
}

}  // namespace

int main() {
    branches();
    bitcoin_test();
    torrent_padding();
    torrent_test();
    return boost::report_errors();
}
