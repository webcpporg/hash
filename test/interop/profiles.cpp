// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <bit>
#include <boost/core/lightweight_test.hpp>
#include <iostream>
#include <string>
#include <vector>
#include <webcpp/hash/trees.hpp>
#include "../../example/hex.hpp"
#include "../../example/trees_profiles.hpp"
using namespace example;
namespace t = webcpp::hash::trees;
namespace h = webcpp::hash;

hash_bytes decode(std::string const& text) {
    auto data = from_hex(text);
    hash_bytes bytes{};
    if (BOOST_TEST_EQ(data.size(), 32U))
        std::copy(data.begin(), data.end(), bytes.begin());
    return bytes;
}

struct log_policy {
    using commitment_type = hash_bytes;
    static constexpr bool append_only = true;

    boost::system::result<hash_bytes> parent(t::position, hash_bytes const& a,
                                             hash_bytes const& b) {
        std::array<std::uint8_t, 1> tag{1};
        return t::hash_pieces<h::digests::sha2_256, 32>({tag, a, b});
    }

    boost::system::result<hash_bytes> unpaired(t::position, hash_bytes a) { return a; }

    boost::system::result<hash_bytes> empty_root() {
        return t::hash_pieces<h::digests::sha2_256, 32>({});
    }
};

// The Go equal-size cases use arbitrary byte strings as opaque roots.
struct opaque_log {
    using commitment_type = std::vector<std::uint8_t>;
    static constexpr bool append_only = true;

    boost::system::result<commitment_type> parent(t::position pos, commitment_type const& a,
                                                  commitment_type const& b) {
        if (a.size() != 32 || b.size() != 32)
            return h::error::invalid_parameters;
        hash_bytes left{}, right{};
        std::ranges::copy(a, left.begin());
        std::ranges::copy(b, right.begin());
        auto digest = log_policy{}.parent(pos, left, right);
        if (!digest)
            return digest.error();
        return commitment_type(digest->begin(), digest->end());
    }

    boost::system::result<commitment_type> unpaired(t::position, commitment_type a) { return a; }

    boost::system::result<commitment_type> empty_root() {
        auto digest = log_policy{}.empty_root();
        if (!digest)
            return digest.error();
        return commitment_type(digest->begin(), digest->end());
    }
};

// The bitcoinjs-lib mutation cases use repeated bytes and duplicate
// successive subtrees, including commitments above the leaf layer.
void mutation_levels() {
    bitcoin policy;
    t::basic_frontier<bitcoin_node, 6> work;
    for (auto n : {3U, 6U, 12U, 9U}) {
        std::vector<hash_bytes> leaves(n);
        for (unsigned i = 0; i < n; ++i)
            leaves[i].fill(static_cast<std::uint8_t>(i));
        auto root = t::compute_root(leaves, policy, work);
        if (!BOOST_TEST(root && !root->mutated))
            return;
        for (auto run = n == 9 ? 1U : n / 3; run <= 4; run *= 2) {
            auto previous = leaves.size();
            for (auto i = previous - run; i < previous; ++i) {
                auto item = leaves[i];
                leaves.push_back(item);
            }
            auto changed = t::compute_root(leaves, policy, work);
            BOOST_TEST(changed && changed->mutated && changed->bytes == root->bytes);
            if (n != 9)
                break;
        }
    }
}

int main() {
    mutation_levels();
    std::string mode, x, y;
    std::size_t blocks = 0, files = 0, ct = 0, bench = 0, witness = 0, metadata = 0;
    while (std::cin >> mode) {
        if (mode == "block") {
            int height = 0;
            std::size_t count = 0;
            std::string expected;
            std::cin >> height >> expected >> count;
            bitcoin p;
            t::basic_frontier<bitcoin_node, 32> a, b;
            for (std::size_t i = 0; i < count; ++i) {
                std::cin >> x >> y;
                auto first = from_hex(x), second = from_hex(y);
                if (!a.append(*twice(first), p) ||
                    !b.append(i == 0 ? hash_bytes{} : *twice(second), p))
                    return 1;
            }
            BOOST_TEST(hex(a.root(p)->bytes) == expected && !a.root(p)->mutated);
            if (height == 0)
                BOOST_TEST(count == 1);
            if (height == 926485 || height == 1263442) {
                std::cin >> x >> y;
                auto r = p.parent({}, *b.root(p), {decode(x), false});
                BOOST_TEST(hex(r->bytes) == y);
                ++witness;
            }
            ++blocks;
        } else if (mode == "bench") {
            std::cin >> x;
            auto data = from_hex(x);
            bitcoin p;
            t::basic_frontier<bitcoin_node, 16> f;
            if (data.size() != 9001 * 32)
                return 1;
            for (std::size_t i = 0; i < data.size(); i += 32) {
                hash_bytes leaf{};
                std::copy_n(data.begin() + i, 32, leaf.begin());
                if (!f.append(leaf, p))
                    return 1;
            }
            auto r = f.root(p);
            std::ranges::reverse(r->bytes);
            BOOST_TEST(hex(r->bytes) ==
                       "d8d4dfd014a533bc3941b8663fa6e7f3a8707af124f713164d75b0c3179ecb08");
            ++bench;
        } else if (mode == "file") {
            std::size_t n = 0;
            std::cin >> n >> x >> y;
            std::vector<std::uint8_t> data(n);
            for (std::size_t i = 0; i < n; ++i)
                data[i] = static_cast<std::uint8_t>(i % 251);
            std::array<hash_bytes, 10> pieces{};
            auto result = file_root(data, 32768, pieces);
            if (!result)
                return 1;
            BOOST_TEST((result->root ? hex(*result->root) : "-") == x);
            std::string layer;
            for (std::size_t i = 0; i < result->count; ++i)
                layer += hex(pieces[i]);
            BOOST_TEST((layer.empty() ? "-" : layer) == y);
            ++files;
        } else if (mode == "metadata") {
            std::string expected;
            std::size_t length = 0, count = 0;
            if (!(std::cin >> expected >> length >> count) || length < 16384 ||
                !std::has_single_bit(length))
                return 1;
            std::string outcome = "valid";
            torrent policy{std::size_t(std::countr_zero(length / 16384))};
            for (std::size_t i = 0; i < count; ++i) {
                std::size_t size = 0;
                if (!(std::cin >> size >> x >> y))
                    return 1;
                if (size == 0) {
                    if (x != "-")
                        outcome = "invalid";
                    continue;
                }
                if (x.size() != 64) {
                    outcome = "invalid";
                    continue;
                }
                if (size <= length)
                    continue;
                if (y == "-") {
                    if (outcome == "valid")
                        outcome = "incomplete";
                    continue;
                }
                auto piece_count = 1 + (size - 1) / length;
                if (y.size() % 64 || y.size() / 64 != piece_count) {
                    outcome = "invalid";
                    continue;
                }
                t::basic_frontier<hash_bytes, 32> layer;
                for (std::size_t j = 0; j < piece_count; ++j)
                    if (!layer.append(decode(y.substr(j * 64, 64)), policy))
                        return 1;
                auto actual = layer.root(policy);
                if (!actual)
                    return 1;
                if (hex(*actual) != x)
                    outcome = "invalid";
            }
            BOOST_TEST_EQ(outcome, expected);
            ++metadata;

        } else {
            bool expected = false;
            std::size_t m = 0, n = 0, count = 0;
            if (!(std::cin >> expected >> m >> n >> count) || count < 2)
                return 1;
            if (mode == "consistency" && m == n && count == 2) {
                std::cin >> x >> y;
                opaque_log p;
                auto result =
                    t::verify_consistency(from_hex(x), from_hex(y), m, n,
                                          std::array<opaque_log::commitment_type, 0>{}, p);
                BOOST_TEST((result && *result) == expected);
                ++ct;
                continue;
            }
            bool valid = true;
            std::vector<hash_bytes> bytes;
            for (std::size_t i = 0; i < count; ++i) {
                std::cin >> x;
                if (x.size() != 64)
                    valid = false;
                else
                    bytes.push_back(decode(x));
            }
            if (valid) {
                log_policy p;
                auto proof = std::span(bytes).subspan(2);
                auto result = mode == "consistency"
                                  ? t::verify_consistency(bytes[0], bytes[1], m, n, proof, p)
                                  : t::verify_inclusion(bytes[1], bytes[0], m, n, proof, p);
                valid = result && *result;
            }
            BOOST_TEST(valid == expected);
            ++ct;
        }
    }
    std::cout << blocks << " blocks, " << witness << " witness, " << bench << " benchmark, "
              << files << " files, " << metadata << " metadata, " << ct << " log cases\n";
    BOOST_TEST(blocks == 10 && witness == 2 && bench == 1 && files == 9 && ct == 196 &&
               metadata == 11);
    return boost::report_errors();
}
