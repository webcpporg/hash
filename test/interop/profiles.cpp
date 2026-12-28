// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/trees.hpp>

#include "../../example/hex.hpp"
#include "../../example/trees_profiles.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {
using example::bitcoin;
using example::bitcoin_node;
using example::file_root;
using example::from_hex;
using example::hash_bytes;
using example::hex;
using example::torrent;
using example::twice;
namespace t = webcpp::hash::trees;
namespace h = webcpp::hash;

hash_bytes decode(std::string_view text) {
    auto const data = from_hex(text);
    hash_bytes bytes{};
    if (BOOST_TEST_EQ(data.size(), 32U)) {
        std::ranges::copy(data, bytes.begin());
    }
    return bytes;
}

struct log_policy {
    using commitment_type = hash_bytes;
    static constexpr bool append_only = true;

    static boost::system::result<hash_bytes> parent(t::position /*position*/, hash_bytes const& a,
                                                    hash_bytes const& b) {
        std::array<std::uint8_t, 1> const tag{1};
        return t::hash_pieces<h::digests::sha2_256, 32>({tag, a, b});
    }

    static boost::system::result<hash_bytes> unpaired(t::position /*position*/, hash_bytes a) {
        return a;
    }

    static boost::system::result<hash_bytes> empty_root() {
        return t::hash_pieces<h::digests::sha2_256, 32>({});
    }
};

// The Go equal-size cases use arbitrary byte strings as opaque roots.
struct opaque_log {
    using commitment_type = std::vector<std::uint8_t>;
    static constexpr bool append_only = true;

    static boost::system::result<commitment_type> parent(t::position pos, commitment_type const& a,
                                                         commitment_type const& b) {
        if (a.size() != 32 || b.size() != 32) {
            return h::error::invalid_parameters;
        }
        hash_bytes left{};
        hash_bytes right{};
        std::ranges::copy(a, left.begin());
        std::ranges::copy(b, right.begin());
        auto digest = log_policy::parent(pos, left, right);
        if (!digest) {
            return digest.error();
        }
        return commitment_type(digest->begin(), digest->end());
    }

    static boost::system::result<commitment_type> unpaired(t::position /*position*/,
                                                           commitment_type a) {
        return a;
    }

    static boost::system::result<commitment_type> empty_root() {
        auto digest = log_policy::empty_root();
        if (!digest) {
            return digest.error();
        }
        return commitment_type(digest->begin(), digest->end());
    }
};

// The bitcoinjs-lib mutation cases use repeated bytes and duplicate
// successive subtrees, including commitments above the leaf layer.
void mutation_levels() {
    bitcoin policy;
    t::basic_frontier<bitcoin_node, 6> work;
    for (auto const n : {3U, 6U, 12U, 9U}) {
        std::vector<hash_bytes> leaves(n);
        for (unsigned i = 0; i < n; ++i) {
            leaves[i].fill(static_cast<std::uint8_t>(i));
        }
        auto root = t::compute_root(leaves, policy, work);
        if (!BOOST_TEST(root && !root->mutated)) {
            return;
        }
        for (auto run = n == 9 ? 1U : n / 3; run <= 4; run *= 2) {
            auto const previous = leaves.size();
            for (auto i = previous - run; i < previous; ++i) {
                auto const item = leaves[i];
                leaves.push_back(item);
            }
            auto changed = t::compute_root(leaves, policy, work);
            BOOST_TEST(changed && changed->mutated && changed->bytes == root->bytes);
            if (n != 9) {
                break;
            }
        }
    }
}

struct totals {
    std::size_t blocks{};
    std::size_t witness{};
    std::size_t bench{};
    std::size_t files{};
    std::size_t metadata{};
    std::size_t ct{};
};

using block_tree = t::basic_frontier<bitcoin_node, 32>;

bool read_transactions(std::istream& input, std::size_t count, bitcoin& policy,
                       block_tree& transactions, block_tree& witnesses) {
    for (std::size_t i = 0; i < count; ++i) {
        std::string transaction;
        std::string witness;
        if (!(input >> transaction >> witness)) {
            return false;
        }
        auto txid = twice(from_hex(transaction));
        if (!txid || !transactions.append(*txid, policy)) {
            return false;
        }
        hash_bytes wtxid{};
        if (i != 0) {
            auto digest = twice(from_hex(witness));
            if (!digest) {
                return false;
            }
            wtxid = *digest;
        }
        if (!witnesses.append(wtxid, policy)) {
            return false;
        }
    }
    return true;
}

bool read_block(std::istream& input, totals& observed) {
    int height = 0;
    std::size_t count = 0;
    std::string expected;
    if (!(input >> height >> expected >> count)) {
        return false;
    }
    bitcoin policy;
    block_tree transactions;
    block_tree witnesses;
    if (!read_transactions(input, count, policy, transactions, witnesses)) {
        return false;
    }
    auto root = transactions.root(policy);
    if (!root) {
        return false;
    }
    BOOST_TEST(hex(root->bytes) == expected && !root->mutated);
    if (height == 0) {
        BOOST_TEST(count == 1);
    }
    if (height == 926485 || height == 1263442) {
        std::string reserved;
        std::string commitment;
        auto witness = witnesses.root(policy);
        if (!(input >> reserved >> commitment) || !witness) {
            return false;
        }
        auto result = bitcoin::parent({}, *witness, {.bytes = decode(reserved), .mutated = false});
        if (!result) {
            return false;
        }
        BOOST_TEST(hex(result->bytes) == commitment);
        ++observed.witness;
    }
    ++observed.blocks;
    return true;
}

bool read_benchmark(std::istream& input) {
    std::string encoded;
    if (!(input >> encoded)) {
        return false;
    }
    auto const data = from_hex(encoded);
    bitcoin policy;
    t::basic_frontier<bitcoin_node, 16> work;
    if (data.size() != std::size_t{9001} * 32) {
        return false;
    }
    for (std::size_t i = 0; i < data.size(); i += 32) {
        hash_bytes leaf{};
        std::ranges::copy(std::span(data).subspan(i, 32), leaf.begin());
        if (!work.append(leaf, policy)) {
            return false;
        }
    }
    auto root = work.root(policy);
    if (!root) {
        return false;
    }
    std::ranges::reverse(root->bytes);
    BOOST_TEST(hex(root->bytes) ==
               "d8d4dfd014a533bc3941b8663fa6e7f3a8707af124f713164d75b0c3179ecb08");
    return true;
}

bool read_file(std::istream& input) {
    std::size_t size = 0;
    std::string expected_root;
    std::string expected_layer;
    if (!(input >> size >> expected_root >> expected_layer)) {
        return false;
    }
    std::vector<std::uint8_t> data(size);
    for (std::size_t i = 0; i < size; ++i) {
        data[i] = static_cast<std::uint8_t>(i % 251);
    }
    std::array<hash_bytes, 10> pieces{};
    auto result = file_root(data, 32768, pieces);
    if (!result) {
        return false;
    }
    BOOST_TEST((result->root ? hex(*result->root) : "-") == expected_root);
    std::string layer;
    for (std::size_t i = 0; i < result->count; ++i) {
        layer += hex(pieces[i]);
    }
    BOOST_TEST((layer.empty() ? "-" : layer) == expected_layer);
    return true;
}

bool read_layer(std::istream& input, std::size_t length, torrent& policy, std::string& outcome) {
    std::size_t size = 0;
    std::string root;
    std::string encoded;
    if (!(input >> size >> root >> encoded)) {
        return false;
    }
    if (size == 0) {
        if (root != "-") {
            outcome = "invalid";
        }
        return true;
    }
    if (root.size() != 64) {
        outcome = "invalid";
        return true;
    }
    if (size <= length) {
        return true;
    }
    if (encoded == "-") {
        if (outcome == "valid") {
            outcome = "incomplete";
        }
        return true;
    }
    auto const piece_count = 1 + ((size - 1) / length);
    if (encoded.size() % 64 != 0 || encoded.size() / 64 != piece_count) {
        outcome = "invalid";
        return true;
    }
    t::basic_frontier<hash_bytes, 32> layer;
    for (std::size_t j = 0; j < piece_count; ++j) {
        auto const text = std::string_view(encoded).substr(j * 64, 64);
        if (!layer.append(decode(text), policy)) {
            return false;
        }
    }
    auto actual = layer.root(policy);
    if (!actual) {
        return false;
    }
    if (hex(*actual) != root) {
        outcome = "invalid";
    }
    return true;
}

bool read_metadata(std::istream& input) {
    std::string expected;
    std::size_t length = 0;
    std::size_t count = 0;
    if (!(input >> expected >> length >> count) || length < 16384 || !std::has_single_bit(length)) {
        return false;
    }
    std::string outcome = "valid";
    torrent policy{.base = static_cast<std::size_t>(std::countr_zero(length / 16384))};
    for (std::size_t i = 0; i < count; ++i) {
        if (!read_layer(input, length, policy, outcome)) {
            return false;
        }
    }
    BOOST_TEST_EQ(outcome, expected);
    return true;
}

bool read_log(std::istream& input, bool consistency) {
    bool expected = false;
    std::size_t m = 0;
    std::size_t n = 0;
    std::size_t count = 0;
    if (!(input >> expected >> m >> n >> count) || count < 2) {
        return false;
    }
    if (consistency && m == n && count == 2) {
        std::string old_root;
        std::string new_root;
        if (!(input >> old_root >> new_root)) {
            return false;
        }
        opaque_log policy;
        std::array<opaque_log::commitment_type, 0> const proof{};
        auto result =
            t::verify_consistency(from_hex(old_root), from_hex(new_root), m, n, proof, policy);
        BOOST_TEST((result && *result) == expected);
        return true;
    }
    bool valid = true;
    std::vector<hash_bytes> bytes;
    for (std::size_t i = 0; i < count; ++i) {
        std::string text;
        if (!(input >> text)) {
            return false;
        }
        if (text.size() != 64) {
            valid = false;
        } else {
            bytes.push_back(decode(text));
        }
    }
    if (valid) {
        log_policy policy;
        auto const proof = std::span(bytes).subspan(2);
        auto result = consistency ? t::verify_consistency(bytes[0], bytes[1], m, n, proof, policy)
                                  : t::verify_inclusion(bytes[1], bytes[0], m, n, proof, policy);
        valid = result && *result;
    }
    BOOST_TEST(valid == expected);
    return true;
}

bool read_case(std::istream& input, std::string_view mode, totals& observed) {
    if (mode == "block") {
        return read_block(input, observed);
    }
    if (mode == "bench") {
        ++observed.bench;
        return read_benchmark(input);
    }
    if (mode == "file") {
        ++observed.files;
        return read_file(input);
    }
    if (mode == "metadata") {
        ++observed.metadata;
        return read_metadata(input);
    }
    if (mode != "inclusion" && mode != "consistency") {
        return false;
    }
    ++observed.ct;
    return read_log(input, mode == "consistency");
}

void unknown_tag() {
    // A negative inclusion case must only be consumed under its own tag.
    std::istringstream record("0 0 1 2 00 00");
    totals observed;
    BOOST_TEST(!read_case(record, "unknown", observed));
    BOOST_TEST_EQ(observed.ct, 0U);
    BOOST_TEST(read_case(record, "inclusion", observed));
    BOOST_TEST_EQ(observed.ct, 1U);
}
}  // namespace

int main() {
    mutation_levels();
    unknown_tag();
    totals observed;
    std::string mode;
    while (std::cin >> mode) {
        if (!read_case(std::cin, mode, observed)) {
            BOOST_ERROR("Could not process the profile case");
            return boost::report_errors();
        }
    }
    std::cout << observed.blocks << " blocks, " << observed.witness << " witness, "
              << observed.bench << " benchmark, " << observed.files << " files, "
              << observed.metadata << " metadata, " << observed.ct << " log cases\n";
    BOOST_TEST(observed.blocks == 10 && observed.witness == 2 && observed.bench == 1 &&
               observed.files == 9 && observed.ct == 196 && observed.metadata == 11);
    return boost::report_errors();
}
