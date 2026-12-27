// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "../example/trees_profiles.hpp"
#include <array>
#include <bit>
#include <boost/core/lightweight_test.hpp>
#include <vector>
#include <webcpp/hash/algorithms.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/proof.hpp>
#include "../example/hex.hpp"

namespace t = webcpp::hash::trees;
using namespace example;

void bitcoin_test() {
    bitcoin p;
    t::basic_frontier<bitcoin_node, 8> f;
    std::array<hash_bytes, 65> data{};
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i][0] = static_cast<std::uint8_t>(i + 1);
    auto root = [&](std::size_t n) { return t::compute_root(std::span(data).first(n), p, f); };
    BOOST_TEST(root(0)->bytes == hash_bytes{});
    BOOST_TEST(root(1)->bytes == data[0]);
    BOOST_TEST(hex(root(2)->bytes) ==
               "4bb6dd7f695e21b2665306aa4af643b21aaed64ee28baf98fc0baac77a6e8fff");
    auto three = *root(3);
    BOOST_TEST(!three.mutated);
    BOOST_TEST(hex(three.bytes) ==
               "6a0d809efdf8c4436bc8f524f88e2dbbeed17b2588bec857f14924c684b5ffe9");
    BOOST_TEST(hex(root(5)->bytes) ==
               "2740649f88688e32e5e55053398a26bdb9900d6c4f82f5015f80c0775d20e9e7");
    for (std::size_t n = 1; n <= 65; ++n) {
        auto copy = data;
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
        BOOST_TEST(root(n)->bytes == copy[0]);
    }
    data[3] = data[2];
    BOOST_TEST(root(4)->mutated && root(4)->bytes == three.bytes);
    data[2] = data[1];
    BOOST_TEST(!root(4)->mutated);
    data[2] = data[0];
    data[3] = data[1];
    BOOST_TEST(root(4)->mutated);
    std::swap(data[0], data[1]);
    BOOST_TEST(hex(root(2)->bytes) !=
               "4bb6dd7f695e21b2665306aa4af643b21aaed64ee28baf98fc0baac77a6e8fff");
}

void torrent_test() {
    std::vector<std::uint8_t> data(131073);
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i] = static_cast<std::uint8_t>(i % 251);
    for (auto n : {0, 1, 16383, 16384, 16385, 32768, 32769, 65537, 131073}) {
        auto file = std::span(data).first(n);
        std::array<hash_bytes, 10> pieces{};
        auto a = file_root(file, 32768, pieces);
        if (!BOOST_TEST(a))
            return;
        BOOST_TEST(a->root.has_value() == (n > 0));
        BOOST_TEST_EQ(a->count, n <= 32768 ? 0 : (n + 32767) / 32768);
        if (n == 65537) {
            BOOST_TEST(hex(*a->root) ==
                       "27e4ccf8e3d554bfce504235da1292c2c8beb24ba5b3e1cd62f41bd692517fbe");
            BOOST_TEST(hex(pieces[0]) ==
                       "d9e13d0b676ad681164ef0b7b5910d1328ea83a047cad57e619d76bbe3a08525");
            BOOST_TEST(hex(pieces[1]) ==
                       "e28097eaaa55956702cf8195d1a551dbabb63e3d679b294cf33d506a6b5ef479");
            BOOST_TEST(hex(pieces[2]) ==
                       "8a7cb6fc2fcf2b65859480261bf31e6756a35052ece4872bb0a7748a581e2722");
        }
        for (auto length : {16384, 32768, 65536, 131072})
            BOOST_TEST(file_root(file, length, pieces)->root == a->root);
        BOOST_TEST(!file_root(file, 24576, pieces));
    }
}

void branches() {
    bitcoin p;
    using node = bitcoin_node;
    t::basic_hash_tree<node, std::array<t::node_slot<node>, 15>> store(8, {},
                                                                       t::layout::breadth_first, 5);
    for (std::size_t i = 0; i < 5; ++i) {
        hash_bytes value{};
        value[0] = static_cast<std::uint8_t>(i + 1);
        BOOST_TEST(t::update_leaf(store, i, value, p));
    }
    auto root = t::recompute_dirty(store, p);
    if (!BOOST_TEST(root))
        return;
    for (std::size_t i = 0; i < 5; ++i) {
        auto leaf = *store.view().at({0, i});
        t::basic_proof<node, 5> path;
        BOOST_TEST(t::make_inclusion_proof(store.view(), i, path));
        BOOST_TEST(*t::verify_inclusion(*root, leaf, i, 5, path.view(), p));
        auto reversed = leaf.bytes;
        std::ranges::reverse(reversed);
        auto display = from_hex(hex(reversed));
        std::ranges::reverse(display);
        BOOST_TEST(std::ranges::equal(display, leaf.bytes));
        leaf.bytes[2] ^= 1;
        BOOST_TEST(!*t::verify_inclusion(*root, leaf, i, 5, path.view(), p));
        BOOST_TEST(path.push({{0, i}, leaf}));
        BOOST_TEST(!t::verify_inclusion(*root, leaf, i, 5, path.view(), p));
        BOOST_TEST(!t::verify_inclusion(*root, leaf, 5, 5, path.view(), p));
    }
    torrent q;
    std::array<hash_bytes, 8> blocks{};
    t::basic_hash_tree<hash_bytes, std::array<t::node_slot<hash_bytes>, 15>> file(8);
    for (std::size_t i = 0; i < 5; ++i) {
        std::array<std::uint8_t, 100> data{};
        data[99] = static_cast<std::uint8_t>(i);
        blocks[i] =
            *t::hash_pieces<tag_type, 32>({std::span(data).first(13), std::span(data).subspan(13)});
        BOOST_TEST((blocks[i] == *t::hash_pieces<tag_type, 32>({data})));
    }
    for (std::size_t i = 0; i < 8; ++i)
        BOOST_TEST(t::update_leaf(file, i, blocks[i], q));
    auto anchor = t::recompute_dirty(file, q);
    if (!BOOST_TEST(anchor))
        return;
    for (std::size_t base = 0; base < 2; ++base) {
        t::basic_proof<hash_bytes, 3> path;
        BOOST_TEST(t::make_range_proof(file.view(), base, 0, 2, path));
        std::array inputs{*file.view().at({base, 0}), *file.view().at({base, 1})};
        BOOST_TEST(*t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view(), q));
        inputs[1][0] ^= 1;
        BOOST_TEST(!*t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view(), q));
        BOOST_TEST(!t::verify_range_proof(*anchor, base, 0, 8, inputs, path.view().first(0), q));
        for (auto length : {0, 1, 3, 16})
            BOOST_TEST(!t::make_range_proof(file.view(), base, 0, length, path));
        BOOST_TEST(!t::make_range_proof(file.view(), base, 1, 2, path));
    }
}

int main() {
    branches();
    bitcoin_test();
    torrent_test();
    return boost::report_errors();
}
