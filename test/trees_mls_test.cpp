// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9420 public ratchet tree commitments. No credentials or signatures are verified here.
// Use trees_mls_vectors.py to run the pinned external corpora through this same executable.
#include "../example/trees_mls.hpp"
#include "support/hex.hpp"

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/kdf.hpp>
#include <webcpp/hash/trees/concepts.hpp>
#include <webcpp/hash/trees/fold.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include <webcpp/hash/trees/topology.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace webcpp::test::mls {
namespace {

using boost::system::result;
using hash::error;
using byte = std::uint8_t;
using bytes = std::vector<byte>;
using indices = std::vector<std::size_t>;
using view = std::span<byte const>;

struct node {
    bytes leaf{};
    bytes public_key{};
    bytes parent_hash{};
    indices unmerged{};
    [[nodiscard]] bool blank() const;
};

// The fixture driver owns dynamic storage. The fold itself gets bounded scratch.
struct tree {
    std::vector<node> nodes;
    std::size_t suite{};
    std::vector<bytes> hashes{};
    indices computed{};

    result<bytes> fold(std::size_t root);
    [[nodiscard]] indices resolve(std::size_t index) const;
    void invalidate(std::size_t index);
    result<void> apply(std::size_t sender, view data);
    [[nodiscard]] bytes serialize() const;
    [[nodiscard]] result<bytes> sibling_hash(std::size_t parent, std::size_t sibling) const;
    [[nodiscard]] result<bytes> parent_hash(std::size_t parent, std::size_t sibling) const;
};

using path = std::vector<std::pair<std::size_t, std::size_t>>;
using relations = std::array<std::optional<std::size_t>, 4>;

// The byte reader is deliberately limited to the WG fixtures' public basic credentials.
// Lengths and discriminants are checked independently of the outer JSON encoding.
result<std::size_t> read_length(view& input) {
    if (input.empty() || input.front() >= 0xc0U) {
        return error::invalid_parameters;
    }
    auto const width = std::size_t{1} << (static_cast<std::uint32_t>(input.front()) >> 6U);
    if (width > input.size()) {
        return error::invalid_parameters;
    }
    std::size_t length = input.front() & 63U;
    for (std::size_t i = 1; i < width; ++i) {
        length = (length << 8U) + input[i];
    }
    if ((width == 2 && length < 64) || (width == 4 && length < 16384)) {
        return error::invalid_parameters;
    }
    input = input.subspan(width);
    return length;
}

void put_integer(bytes& out, std::uint32_t value) {
    for (std::uint32_t i = 4; i > 0; --i) {
        out.push_back(static_cast<byte>(value >> (8U * (i - 1U))));
    }
}

result<bytes> length_header(std::size_t length) {
    if (length >= (1U << 30U)) {
        return error::input_too_long;
    }
    if (length < 64) {
        return bytes{static_cast<byte>(length)};
    }
    if (length < 16384) {
        return bytes{static_cast<byte>(0x40U | (length >> 8U)), static_cast<byte>(length)};
    }
    bytes out;
    put_integer(out, 0x80000000U | static_cast<std::uint32_t>(length));
    return out;
}

void append(bytes& target, view data) {
    target.insert(target.end(), data.begin(), data.end());
}

void put_vector(bytes& out, view data) {
    auto length = length_header(data.size());
    // Only already bounded test objects reach the serializer.
    if (BOOST_TEST(length.has_value())) {
        append(out, *length);
        append(out, data);
    }
}

struct reader {
    view rest;
    bool valid = true;

    view take(std::size_t count) {
        if (!valid || count > rest.size()) {
            valid = false;
            return {};
        }
        auto const block = rest.first(count);
        rest = rest.subspan(count);
        return block;
    }

    std::uint32_t integer(std::size_t count) {
        std::uint32_t value{};
        for (auto const part : take(count)) {
            value = (value << 8U) | part;
        }
        return value;
    }

    view field() {
        auto length = read_length(rest);
        if (!length) {
            valid = false;
            return {};
        }
        return take(*length);
    }

    [[nodiscard]] bool done() const { return valid && rest.empty(); }

    bytes leaf() {
        auto const initial = rest;
        field();  // encryption key
        field();  // signature key
        if (integer(2) != 1) {
            valid = false;
            return {};
        }
        field();  // basic credential
        for (std::size_t i = 0; i < 5; ++i) {
            if (field().size() % 2 != 0) {
                valid = false;
            }
        }
        switch (integer(1)) {
            case 1: take(16); break;
            case 2: break;
            case 3: field(); break;
            default: valid = false; return {};
        }
        field();  // extensions
        field();  // signature
        auto const body = initial.first(initial.size() - rest.size());
        return {body.begin(), body.end()};
    }

    node parent() {
        node output;
        append(output.public_key, field());
        append(output.parent_hash, field());
        reader list{.rest = field()};
        while (list.valid && !list.rest.empty()) {
            output.unmerged.push_back(list.integer(4));
        }
        if (output.public_key.empty() || !list.done() ||
            std::ranges::adjacent_find(output.unmerged, std::greater_equal{}) !=
                output.unmerged.end()) {
            valid = false;
        }
        return output;
    }
};

result<std::size_t> hash_size(std::size_t suite) {
    switch (suite) {
        case 1:
        case 2:
        case 3: return std::size_t{32};
        case 4:
        case 5:
        case 6: return std::size_t{64};
        case 7: return std::size_t{48};
        default: return error::invalid_parameters;
    }
}

bool node::blank() const {
    return leaf.empty() && public_key.empty();
}

result<tree> decode(view wire, std::size_t suite) {
    reader container{.rest = wire};
    reader input{.rest = container.field()};
    if (!container.done() || !hash_size(suite)) {
        return error::invalid_parameters;
    }
    tree decoded{.nodes = {}, .suite = suite};
    auto& nodes = decoded.nodes;
    while (input.valid && !input.rest.empty()) {
        if (nodes.size() >= 1023) {
            return error::input_too_long;
        }
        auto const present = input.integer(1);
        if (present == 0) {
            nodes.emplace_back();
            continue;
        }
        auto const type = input.integer(1);
        if (present != 1 || type != 1 + (nodes.size() % 2)) {
            return error::invalid_parameters;
        }
        nodes.push_back(type == 1 ? node{.leaf = input.leaf()} : input.parent());
    }
    if (!input.done() || nodes.empty() || nodes.back().blank()) {
        return error::invalid_parameters;
    }
    nodes.resize(std::bit_ceil(nodes.size() + 1) - 1);
    for (auto const& item : nodes) {
        for (auto const leaf : item.unmerged) {
            if (leaf > nodes.size() / 2 || nodes[2 * leaf].blank()) {
                return error::invalid_parameters;
            }
        }
    }
    return decoded;
}

bytes body_of(node const& current) {
    if (current.public_key.empty()) {
        return current.leaf;
    }
    bytes value;
    put_vector(value, current.public_key);
    put_vector(value, current.parent_hash);
    bytes list;
    for (auto const index : current.unmerged) {
        put_integer(list, static_cast<std::uint32_t>(index));
    }
    put_vector(value, list);
    return value;
}

bytes tree::serialize() const {
    bytes content;
    std::size_t end = nodes.size();
    while (end != 0 && nodes[end - 1].blank()) {
        --end;
    }
    for (std::size_t index = 0; index < end; ++index) {
        bool const present = !nodes[index].blank();
        content.push_back(static_cast<byte>(present));
        if (present) {
            content.push_back(static_cast<byte>(1 + (index % 2)));
            append(content, body_of(nodes[index]));
        }
    }
    bytes wire;
    put_vector(wire, content);
    return wire;
}

namespace trees = hash::trees;

trees::position coordinate(std::size_t index) {
    // Fixture trees have at most 1023 positions.
    auto const height = static_cast<std::size_t>(std::countr_one(index));
    return {.height = height, .offset = index >> (height + 1)};
}

relations navigation(std::size_t leaves, std::size_t index) {
    trees::topology const shape(leaves);
    relations links{};
    auto const here = coordinate(index);
    std::size_t ordinal{};
    for (auto const child : shape.children(here)) {
        links[ordinal++] = shape.in_order(child);
    }
    auto const steps = shape.path_steps(here);
    if (!steps.empty()) {
        links[2] = shape.in_order(steps.front().ancestor);
        links[3] = shape.in_order(steps.front().sibling);
    }
    return links;
}

path filtered_path(tree const& group, std::size_t leaf) {
    trees::topology const shape((group.nodes.size() / 2) + 1);
    path steps;
    for (auto [ancestor, sibling] : shape.path_steps({.height = 0, .offset = leaf})) {
        auto const peer = shape.in_order(sibling);
        if (!group.resolve(peer).empty()) {
            steps.emplace_back(shape.in_order(ancestor), peer);
        }
    }
    return steps;
}

indices tree::resolve(std::size_t index) const {
    indices pending{index};
    indices result;
    while (!pending.empty()) {
        auto const current = pending.back();
        pending.pop_back();
        if (!nodes[current].blank()) {
            result.push_back(current);
            for (auto const leaf : nodes[current].unmerged) {
                result.push_back(2 * leaf);
            }
        } else if ((current & 1U) != 0) {
            auto links = navigation((nodes.size() / 2) + 1, current);
            pending.push_back(*links[1]);
            pending.push_back(*links[0]);
        }
    }
    return result;
}

template <class Operation>
result<bytes> dispatch(std::size_t suite, Operation op) {
    auto const size = hash_size(suite);
    if (!size) {
        return size.error();
    }
    auto const run = [&]<class Digest, std::size_t Size> -> result<bytes> {
        auto output = op.template operator()<Digest, Size>();
        if (!output) {
            return output.error();
        }
        return bytes(output->begin(), output->end());
    };
    if (*size == 32) {
        return run.template operator()<hash::digests::sha2_256, 32>();
    }
    if (*size == 48) {
        return run.template operator()<hash::digests::sha2_384, 48>();
    }
    return run.template operator()<hash::digests::sha2_512, 64>();
}

result<bytes> tree::fold(std::size_t root) {
    if (root >= nodes.size() || nodes.size() > 1023 || !std::has_single_bit(nodes.size() + 1)) {
        return error::invalid_parameters;
    }
    computed.clear();
    hashes.resize(nodes.size());
    auto const children = [&](std::size_t index,
                              std::size_t ordinal) -> result<std::optional<std::size_t>> {
        if (!hashes[index].empty() || ordinal >= 2) {
            return std::optional<std::size_t>{};
        }
        return navigation((nodes.size() / 2) + 1, index)[ordinal];
    };
    auto const combine = [&](std::size_t index, auto children_view) -> result<bytes> {
        if (!hashes[index].empty()) {
            return hashes[index];
        }
        auto const body = body_of(nodes[index]);
        computed.push_back(index);
        return dispatch(suite, [&]<class Digest, std::size_t Size> {
            if (children_view.empty()) {
                return example::mls::leaf_hash<Digest, Size>(static_cast<std::uint32_t>(index / 2),
                                                             body);
            }
            return example::mls::parent_hash<Digest, Size>(body, children_view[0],
                                                           children_view[1]);
        });
    };
    auto const store = [&](std::size_t index, bytes const& hash) -> result<void> {
        hashes[index] = hash;
        return {};
    };
    std::array<trees::fold_frame<std::size_t, bytes>, 10> scratch{};
    return trees::fold_hashes(root, children, combine, store, scratch);
}

void tree::invalidate(std::size_t index) {
    trees::topology const shape((nodes.size() / 2) + 1);
    hashes.resize(nodes.size());
    hashes[index].clear();
    for (auto const ancestor : shape.ancestors(coordinate(index))) {
        hashes[shape.in_order(ancestor)].clear();
    }
}

result<bytes> tree::sibling_hash(std::size_t parent, std::size_t sibling) const {
    tree filtered{.nodes = nodes, .suite = suite};
    for (auto const excluded : nodes[parent].unmerged) {
        filtered.nodes[2 * excluded] = node{};
        for (auto& item : filtered.nodes) {
            std::erase(item.unmerged, excluded);
        }
    }
    return filtered.fold(sibling);
}

result<bytes> tree::parent_hash(std::size_t parent, std::size_t sibling) const {
    auto original = sibling_hash(parent, sibling);
    if (!original) {
        return original.error();
    }
    bytes input;
    put_vector(input, nodes[parent].public_key);
    put_vector(input, nodes[parent].parent_hash);
    put_vector(input, *original);
    return dispatch(suite, [&]<class Digest, std::size_t Size> {
        return trees::hash_pieces<Digest, Size>({input});
    });
}

result<node> added_leaf(reader& proposal, std::size_t suite) {
    if (proposal.integer(2) != 1 || proposal.integer(2) != suite) {
        return error::invalid_parameters;
    }
    proposal.field();  // init key
    node addition{.leaf = proposal.leaf()};
    proposal.field();  // extensions
    proposal.field();  // signature
    if (!proposal.done()) {
        return error::invalid_parameters;
    }
    return addition;
}

result<void> tree::apply(std::size_t sender, view data) {
    reader proposal{.rest = data};
    auto const kind = proposal.integer(2);
    std::size_t target = sender;
    node change;
    if (kind == 1) {
        auto addition = added_leaf(proposal, suite);
        if (!addition) {
            return addition.error();
        }
        change = std::move(*addition);
        target = 0;
        while (target <= nodes.size() / 2 && !nodes[2 * target].blank()) {
            ++target;
        }
        if (target > nodes.size() / 2) {
            if (nodes.size() >= 1023) {
                return error::input_too_long;
            }
            nodes.resize((2 * nodes.size()) + 1);
        }
    } else if (kind == 2) {
        change.leaf = proposal.leaf();
    } else if (kind == 3) {
        target = proposal.integer(4);
    } else {
        return error::invalid_parameters;
    }
    if (!proposal.done() || target > nodes.size() / 2 || (kind != 1 && nodes[2 * target].blank())) {
        return error::invalid_parameters;
    }
    nodes[2 * target] = std::move(change);
    invalidate(2 * target);
    trees::topology const shape((nodes.size() / 2) + 1);
    for (auto const ancestor : shape.ancestors({.height = 0, .offset = target})) {
        auto& parent = nodes[shape.in_order(ancestor)];
        if (kind != 1) {
            parent = node{};
        } else if (!parent.blank()) {
            auto& list = parent.unmerged;
            list.insert(std::ranges::lower_bound(list, target), target);
        }
    }
    while (nodes.size() > 1 &&
           std::ranges::all_of(std::span(nodes).subspan((nodes.size() / 2) + 1), &node::blank)) {
        nodes.resize(nodes.size() / 2);
    }
    return {};
}

void geometry() {
    // MLS-002, MLS-014. Table 2 attaches V's empty resolution to U before filtering.
    BOOST_TEST((navigation(1, 0) == relations{}));
    BOOST_TEST((navigation(8, 7) == relations{3, 11, {}, {}}));
    BOOST_TEST((navigation(8, 0) == relations{std::nullopt, std::nullopt, 1, 2}));
    tree group{.nodes = std::vector<node>(15), .suite = 1};
    for (std::size_t const i : indices{0, 2, 8, 10, 12}) {
        group.nodes[i].leaf = {1};
    }
    for (std::size_t const i : indices{1, 7, 9, 11}) {
        group.nodes[i].public_key = {1};
    }
    BOOST_TEST((filtered_path(group, 0) == path{{1, 2}, {7, 11}}));
    BOOST_TEST((filtered_path(group, 6) == path{{11, 9}, {7, 3}}));
}

void wire_format() {
    // MLS-003, MLS-004, MLS-005, MLS-006. Omitted blanks, boundaries, reserved and overlong
    // encodings.
    for (auto const& [length, hex] : std::array<std::pair<std::size_t, std::string_view>, 5>{
             {
                 {63, "3f"},
                 {64, "4040"},
                 {16383, "7fff"},
                 {16384, "80004000"},
                 {1073741823, "bfffffff"},
             },
         }) {
        auto encoded = length_header(length);
        if (!BOOST_TEST(encoded.has_value())) {
            return;
        }
        BOOST_TEST_EQ(to_hex(*encoded), hex);
        view input(*encoded);
        auto read = read_length(input);
        BOOST_TEST(read && *read == length && input.empty());
    }
    BOOST_TEST(!length_header(1073741824));
    for (auto const* hex : {"", "40", "4000", "403f", "8000", "80003fff", "c0"}) {
        auto wire = from_hex(hex);
        view input(wire);
        BOOST_TEST(!read_length(input));
    }
    for (auto const* hex : {
             "",
             "00",
             "0100",
             "0102",
             "020103",
             "020102",
             "030101",
             "0000",
             "0401012000",
             "400100",
             "0900010201ab00000000",
         }) {
        BOOST_TEST(!decode(from_hex(hex), 1));
    }
    auto wire = from_hex("0700010201ab0000");
    auto decoded = decode(wire, 1);
    if (!BOOST_TEST(decoded.has_value())) {
        return;
    }
    BOOST_TEST_EQ(decoded->nodes.size(), 3U);
    BOOST_TEST(decoded->nodes.back().blank());
    BOOST_TEST(decoded->serialize() == wire);
}

void blanks() {
    // MLS-007, MLS-008, MLS-012
    std::array<std::size_t, 7> const sizes{32, 32, 32, 64, 64, 64, 48};
    for (std::size_t i = 0; i < sizes.size(); ++i) {
        auto size = hash_size(i + 1);
        BOOST_TEST(size && *size == sizes[i]);
    }
    BOOST_TEST(!hash_size(0));
    BOOST_TEST(!hash_size(8));
    tree empty{.nodes = std::vector<node>(3), .suite = 1};
    auto root = empty.fold(1);
    if (!BOOST_TEST(root.has_value() && empty.hashes.size() == 3)) {
        return;
    }
    BOOST_TEST_EQ(to_hex(empty.hashes[0]),
                  "36c159d76b52e03e496363607c5940227f62f4e048df344b050159bc97bba3d7");
    BOOST_TEST_EQ(to_hex(empty.hashes[2]),
                  "a90d4563c6a0ae0417ab3110f1ba68592833465954774201b0a69e8c457dc6ad");
    BOOST_TEST_EQ(to_hex(*root),
                  "d7c368e06ce04517a1a9378b8bee6e886ede978a91da686b94018602db996b23");
}

void parent_metadata() {
    // MLS-013, MLS-018, MLS-019. Test payload bytes stand for previously checked nodes.
    tree group{.nodes = std::vector<node>(7), .suite = 1};
    group.nodes[3] = {
        .leaf = {},
        .public_key = {0x12, 0x34},
        .parent_hash = {},
        .unmerged = {2},
    };
    group.nodes[4].leaf = {0x44};
    group.nodes[5] = {
        .leaf = {},
        .public_key = {0xaa, 0xbb},
        .parent_hash = {0xcc},
        .unmerged = {2},
    };
    BOOST_TEST((group.resolve(5) == indices{5, 4}));
    auto before = group.fold(3);
    if (!BOOST_TEST(before.has_value())) {
        return;
    }
    // Independent SHA-256 answers for 02 01 02 aa bb 01 cc 00 || V(H2) || V(H3)
    // with blank leaf hashes H2 and H3, then 02 12 34 00 || V(original).
    auto original = group.sibling_hash(3, 5);
    auto parent = group.parent_hash(3, 5);
    if (!BOOST_TEST(original && parent)) {
        return;
    }
    BOOST_TEST_EQ(to_hex(*original),
                  "be93a8a98d98b57a7e50ccbbbf311da20e6e2286f658b8a3f95c521759b977ce");
    BOOST_TEST_EQ(to_hex(*parent),
                  "9ab0cf2e311b667e082423b1a68d9fc25197095a0cf500d2e26ea747dbb584a7");
    BOOST_TEST(group.hashes[5] != *original);
    auto old = group.hashes;
    group.nodes[5].public_key[0] ^= 1U;
    group.invalidate(5);
    auto changed = group.fold(3);
    BOOST_TEST(changed && *changed != *before);
    BOOST_TEST((group.computed == indices{5, 3}));
    for (std::size_t const i : indices{0, 1, 2, 4, 6}) {
        BOOST_TEST(group.hashes[i] == old[i]);
    }
}

void tree_math() {
    // MLS-001. The parent and sibling of the root and children of leaves are absent.
    std::size_t leaves{};
    std::size_t nodes{};
    std::size_t root{};
    std::cin >> leaves >> nodes >> root;
    BOOST_TEST_EQ(nodes, (2 * leaves) - 1);
    BOOST_TEST_EQ(root, leaves - 1);
    for (std::size_t index = 0; index < nodes; ++index) {
        auto const actual = navigation(leaves, index);
        for (auto const& relative : actual) {
            std::int64_t expected{};
            std::cin >> expected;
            if (expected < 0) {
                BOOST_TEST(!relative);
            } else {
                BOOST_TEST(relative && std::cmp_equal(*relative, expected));
            }
        }
    }
}

void validate_tree(std::size_t suite) {
    // MLS-009, MLS-010, MLS-011
    std::string input;
    std::size_t count{};
    std::cin >> input >> count;
    auto wire = from_hex(input);
    auto group = decode(wire, suite);
    if (!BOOST_TEST(group.has_value())) {
        return;
    }
    BOOST_TEST(group->serialize() == wire);
    auto root = group->fold(group->nodes.size() / 2);
    if (!BOOST_TEST(root.has_value())) {
        return;
    }
    if (count == 0) {
        std::string expected;
        std::cin >> expected;
        BOOST_TEST_EQ(to_hex(*root), expected);
        return;
    }
    if (!BOOST_TEST(count == group->hashes.size())) {
        return;
    }
    std::size_t blanks{};
    for (std::size_t index = 0; index < count; ++index) {
        std::string expected;
        std::size_t size{};
        std::cin >> expected >> size;
        indices resolution(size);
        for (auto& child : resolution) {
            std::cin >> child;
        }
        BOOST_TEST_EQ(to_hex(group->hashes[index]), expected);
        BOOST_TEST(group->resolve(index) == resolution);
        if (index % 2 == 0 && suite <= 3 && group->nodes[index].blank()) {
            ++blanks;
        }
    }
    std::cout << "validation " << count << ' ' << blanks << '\n';
}

void proposal_case(std::size_t suite) {
    // MLS-015, MLS-016, MLS-017, MLS-020. Read the post-state only after applying the proposal.
    std::size_t sender{};
    std::string input;
    std::string proposal;
    std::string old_hash;
    std::cin >> sender >> input >> proposal >> old_hash;
    auto wire = from_hex(input);
    auto candidate = decode(wire, suite);
    if (!BOOST_TEST(candidate.has_value())) {
        return;
    }
    BOOST_TEST(candidate->serialize() == wire);
    auto original = candidate->fold(candidate->nodes.size() / 2);
    if (!BOOST_TEST(original.has_value())) {
        return;
    }
    if (old_hash != "-") {
        BOOST_TEST_EQ(to_hex(*original), old_hash);
    }
    if (!BOOST_TEST(candidate->apply(sender, from_hex(proposal)).has_value())) {
        return;
    }
    auto root = candidate->fold(candidate->nodes.size() / 2);
    if (!BOOST_TEST(root.has_value())) {
        return;
    }
    BOOST_TEST(candidate->computed.size() < candidate->nodes.size());
    tree rebuilt{.nodes = candidate->nodes, .suite = suite};
    auto full = rebuilt.fold(rebuilt.nodes.size() / 2);
    BOOST_TEST(full && *full == *root);
    BOOST_TEST(rebuilt.hashes == candidate->hashes);
    std::string output;
    std::string new_hash;
    std::cin >> output >> new_hash;
    BOOST_TEST_EQ(to_hex(candidate->serialize()), output);
    if (new_hash != "-") {
        BOOST_TEST_EQ(to_hex(*root), new_hash);
    }
}

void vectors() {
    std::size_t count{};
    std::cin >> count;
    if (!BOOST_TEST(count != 0)) {
        return;
    }
    for (std::size_t index = 0; index < count; ++index) {
        std::string kind;
        std::size_t suite{};
        if (!BOOST_TEST(static_cast<bool>(std::cin >> kind >> suite))) {
            return;
        }
        if (kind == "math") {
            tree_math();
        } else if (kind == "validate") {
            validate_tree(suite);
        } else if (kind == "proposal") {
            proposal_case(suite);
        } else {
            BOOST_ERROR("unexpected MLS fixture");
            return;
        }
        if (!BOOST_TEST(std::cin.good())) {
            return;
        }
    }
    std::string end;
    std::cin >> end;
    BOOST_TEST_EQ(end, "done");
    std::cout << "processed " << count << '\n';
}

}  // namespace
}  // namespace webcpp::test::mls

int main(int argc, char* const* argv) {
    namespace mls = webcpp::test::mls;
    mls::geometry();
    mls::wire_format();
    mls::blanks();
    mls::parent_metadata();
    if (argc == 2 && std::string_view(argv[1]) == "--vectors") {
        mls::vectors();
    } else {
        BOOST_TEST_EQ(argc, 1);
    }
    return boost::report_errors();
}
