// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// hash::formats::base58_with_checksum, Base58Check (design D2, D4), against Bitcoin Core's
// key_io_valid.json, read at run time from the directory WEBCPP_TEST_BITCOIN_BASE58_VECTORS gives:
// every entry that is no segwit address (22 addresses and 16 WIF keys, the test asserts both
// counts) has its payload built from the entry (P2PKH `76a914<h>88ac` is version 0x00 on main and
// 0x6f on a test chain, P2SH `a914<h>87` is 0x05 and 0xc4, a WIF key is 0x80 or 0xef, the key, and
// 0x01 when it is compressed), which encodes to the entry's string, public and secret, and which
// the string decodes to; each WIF key is also decoded as a secret result, through
// codecs::tokens::secret and into a codecs::secret_bytes (pre-flight F2). The Bitcoin wiki's
// address 1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs comes from its payload; every single-character change
// of it is codecs::error::checksum_mismatch, in the public and in the secret decode, whose scratch
// is wiped (Review Focus 4); "111" is invalid_length; a payload of 101 bytes, a text past 143
// characters and a text of 105 `1`s (a payload of 101 after the checksum) are input_too_long
// before the checksum is computed (Review Focus 2, pre-flight F4), shown by a checksum of the
// test's own that counts its calls; two zero bytes and 19 more keep two leading `1`s (Review Focus
// 3); the empty payload is the base58 of its checksum (Review Focus 5); a `0` in a text is
// invalid_character.

#include <webcpp/hash/base58_with_checksum.hpp>

#include "support/wipe_record.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base58.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/hash2/sha2.hpp>
#include <boost/json.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/data_file.hpp"
#include "support/hex.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#ifndef WEBCPP_TEST_BITCOIN_BASE58_VECTORS
#error "the test needs /webcpp/third_party//bitcoin_base58_vectors, which defines its directory"
#endif

namespace {

namespace codecs = webcpp::codecs;
namespace hash = webcpp::hash;
namespace json = boost::json;
namespace test = webcpp::test;
using hash::formats::base58_with_checksum;
using hash::formats::base58_with_checksum_t;

static_assert(std::is_same_v<base58_with_checksum_t,
                             codecs::formats::basic_base58<100, codecs::formats::bitcoin_alphabet,
                                                           hash::checksums::double_sha256>>);
static_assert(base58_with_checksum_t::name == "base58");
static_assert(base58_with_checksum_t::maximum_bytes == 100);
static_assert(base58_with_checksum_t::checksum_size == 4);
static_assert(base58_with_checksum_t::maximum_characters == 143);
static_assert(codecs::encodable<std::vector<std::uint8_t>, base58_with_checksum_t>);
static_assert(codecs::decodable<std::vector<std::uint8_t>, base58_with_checksum_t>);
static_assert(codecs::decodable<codecs::secret_bytes<100>, base58_with_checksum_t>);
// A decode of a dynamic text into the secret token is a heap result, a typed one is in place.
static_assert(std::is_same_v<decltype(codecs::decode(base58_with_checksum, std::string_view{},
                                                     codecs::tokens::secret)),
                             codecs::result<codecs::secret_byte_vector>>);
static_assert(std::is_same_v<decltype(codecs::decode<codecs::secret_bytes<100>>(
                                 base58_with_checksum, std::string_view{})),
                             codecs::result<codecs::secret_bytes<100>>>);

// The default public decode is a public vector: a WIF key is read with the secret token.
static_assert(std::is_same_v<decltype(codecs::decode(base58_with_checksum, std::string_view{})),
                             codecs::result<std::vector<std::uint8_t>>>);

using bytes_type = std::vector<std::uint8_t>;

// A checksum of the test's own in the shape of the format's: it counts its calls, then is the
// double SHA-256 it stands for.
struct counting_checksum {
    static constexpr std::size_t size = 4;

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the count of the calls
    static inline std::size_t calls = 0;

    static void compute(std::span<std::uint8_t const> payload_bytes,
                        std::span<std::uint8_t, size> checksum_bytes) noexcept {
        ++calls;
        hash::checksums::double_sha256::compute(payload_bytes, checksum_bytes);
    }
};

using counting_format_t =
    codecs::formats::basic_base58<100, codecs::formats::bitcoin_alphabet, counting_checksum>;
constexpr counting_format_t counting_format{};

template <class Result>
bool failed_with(Result const& actual, codecs::error expected) {
    return !actual.has_value() && actual.error() == expected;
}

bool equal_bytes(std::span<std::uint8_t const> left, std::span<std::uint8_t const> right) {
    return std::ranges::equal(left, right);
}

// One entry of the file that is a base58 address or key, with its payload built as design D4 says.
struct base58_entry {
    std::string text;
    bytes_type payload;
    bool is_key = false;
};

std::uint8_t version_of(std::string_view chain, std::uint8_t main_version,
                        std::uint8_t test_version) {
    if (chain == "main") {
        return main_version;
    }
    // The test chains share Bitcoin's test prefixes; any other name fails the test.
    if (chain == "testnet4" || chain == "signet" || chain == "regtest") {
        return test_version;
    }
    std::cerr << "unknown chain: " << chain << '\n';
    BOOST_ERROR("key_io_valid.json names a chain the test does not know");
    return 0;
}

bool is_segwit(std::string_view text) {
    return text.starts_with("bc1") || text.starts_with("tb1") || text.starts_with("bcrt1");
}

std::vector<base58_entry> entries_of_the_file() {
    std::string const text =
        test::read_text(std::string{WEBCPP_TEST_BITCOIN_BASE58_VECTORS "/key_io_valid.json"});
    json::value const parsed = json::parse(text);
    std::vector<base58_entry> entries;
    for (json::value const& entry_value : parsed.as_array()) {
        json::array const& entry = entry_value.as_array();
        std::string const address{entry.at(0).as_string()};
        if (is_segwit(address)) {
            continue;
        }
        std::string const hex{entry.at(1).as_string()};
        json::object const& flags = entry.at(2).as_object();
        std::string const chain{flags.at("chain").as_string()};
        bool const is_key = flags.at("isPrivkey").as_bool();
        bytes_type const script = test::from_hex(hex);
        bytes_type payload;
        if (is_key) {
            payload.push_back(version_of(chain, 0x80, 0xef));
            payload.insert(payload.end(), script.begin(), script.end());
            if (flags.at("isCompressed").as_bool()) {
                payload.push_back(0x01);
            }
        } else if (hex.starts_with("76a914") && hex.ends_with("88ac") && script.size() == 25) {
            payload.push_back(version_of(chain, 0x00, 0x6f));
            payload.insert(payload.end(), script.begin() + 3, script.begin() + 23);
        } else if (hex.starts_with("a914") && hex.ends_with("87") && script.size() == 23) {
            payload.push_back(version_of(chain, 0x05, 0xc4));
            payload.insert(payload.end(), script.begin() + 2, script.begin() + 22);
        } else {
            std::cerr << "unknown script: " << hex << '\n';
            BOOST_ERROR("key_io_valid.json holds a script that is neither P2PKH nor P2SH");
        }
        entries.push_back({.text = address, .payload = payload, .is_key = is_key});
    }
    return entries;
}

// Bitcoin Core's entries, public: encode to the string, decode to the payload, every buffer form.
void the_file_public(std::vector<base58_entry> const& entries) {
    std::size_t addresses = 0;
    std::size_t keys = 0;
    for (base58_entry const& entry : entries) {
        (entry.is_key ? keys : addresses) += 1;
        auto const encoded = codecs::encode(base58_with_checksum, entry.payload);
        if (!BOOST_TEST(encoded.has_value() && encoded.value() == entry.text)) {
            std::cerr << "  entry " << entry.text << '\n';
        }
        BOOST_TEST_EQ(codecs::encoded_size(base58_with_checksum, entry.payload), entry.text.size());
        auto const decoded = codecs::decode(base58_with_checksum, entry.text);
        BOOST_TEST(decoded.has_value() && equal_bytes(decoded.value(), entry.payload));
        std::array<std::uint8_t, 100> buffer{};
        auto const written = codecs::decode(base58_with_checksum, entry.text, std::span{buffer});
        BOOST_TEST(written.has_value() && written.value() == entry.payload.size() &&
                   equal_bytes(std::span{buffer}.first(entry.payload.size()), entry.payload));
    }
    BOOST_TEST_EQ(addresses, 22U);
    BOOST_TEST_EQ(keys, 16U);
}

// The secret operations on Bitcoin Core's entries: the secret encode gives the string, the secret
// decodes (the token's heap result, the in-place codecs::secret_bytes) the payload.
void the_file_secret(std::vector<base58_entry> const& entries) {
    for (base58_entry const& entry : entries) {
        auto const encoded =
            codecs::encode(base58_with_checksum, entry.payload, codecs::tokens::secret);
        BOOST_TEST(encoded.has_value() && encoded.value().view() == entry.text);

        auto const heap = codecs::decode(base58_with_checksum, entry.text, codecs::tokens::secret);
        static_assert(codecs::is_secret_v<decltype(heap.value())>);
        BOOST_TEST(heap.has_value() && equal_bytes(heap.value().view(), entry.payload));

        auto const in_place =
            codecs::decode<codecs::secret_bytes<100>>(base58_with_checksum, entry.text);
        BOOST_TEST(in_place.has_value() && equal_bytes(in_place.value().view(), entry.payload));
        test::clear_wipes();
    }
}

constexpr std::string_view wiki_address = "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs";
constexpr std::string_view wiki_payload = "00f54a5851e9372b87810a8e60cdd2e7cfd80b6e31";

void the_wiki_address() {
    bytes_type const payload = test::from_hex(wiki_payload);
    auto const encoded = codecs::encode(base58_with_checksum, payload);
    BOOST_TEST(encoded.has_value() && encoded.value() == wiki_address);
    auto const decoded = codecs::decode(base58_with_checksum, wiki_address);
    BOOST_TEST(decoded.has_value() && equal_bytes(decoded.value(), payload));
}

// Every position of the address takes every other character of Bitcoin's alphabet: never a payload.
void every_single_character_change() {
    std::string_view const alphabet = codecs::formats::bitcoin_alphabet::characters;
    std::size_t changes = 0;
    std::size_t not_mismatch = 0;
    std::size_t secret_not_mismatch = 0;
    std::size_t wrong_wipes = 0;
    constexpr std::size_t scratch_size =
        (std::max)(base58_with_checksum_t::maximum_characters,
                   base58_with_checksum_t::maximum_bytes + base58_with_checksum_t::checksum_size);
    constexpr std::size_t state_size = sizeof(boost::hash2::sha2_256);
    std::vector<std::size_t> const expected_wipes{state_size, state_size, 32, 32, 4, scratch_size};
    for (std::size_t position = 0; position < wiki_address.size(); ++position) {
        for (char const replacement : alphabet) {
            if (replacement == wiki_address[position]) {
                continue;
            }
            std::string changed{wiki_address};
            changed[position] = replacement;
            ++changes;
            auto const plain = codecs::decode(base58_with_checksum, changed);
            if (!failed_with(plain, codecs::error::checksum_mismatch)) {
                ++not_mismatch;
                std::cerr << "  public: " << changed << '\n';
            }
            test::clear_wipes();
            auto const secret =
                codecs::decode(base58_with_checksum, changed, codecs::tokens::secret);
            if (!failed_with(secret, codecs::error::checksum_mismatch)) {
                ++secret_not_mismatch;
                std::cerr << "  secret: " << changed << '\n';
            }
            // The record holds the secret decode's wipes alone (cleared after the public decode),
            // in order: the checksum's two hashers' states and two digests, then codecs' checksum
            // buffer, then codecs' scratch of the format's bound; every byte zero (the record
            // checks that), so that a decode that kept its scratch unwiped fails here.
            auto const sizes = test::wiped_sizes();
            if (!std::ranges::equal(sizes, expected_wipes)) {
                ++wrong_wipes;
                for (std::size_t const wiped : sizes) {
                    std::cerr << "  wiped " << wiped << '\n';
                }
            }
        }
    }
    BOOST_TEST_EQ(changes, wiki_address.size() * (alphabet.size() - 1));
    BOOST_TEST_EQ(not_mismatch, 0U);
    BOOST_TEST_EQ(secret_not_mismatch, 0U);
    BOOST_TEST_EQ(wrong_wipes, 0U);
}

void the_refusals() {
    BOOST_TEST(failed_with(codecs::decode(base58_with_checksum, std::string_view{"111"}),
                           codecs::error::invalid_length));
    BOOST_TEST(failed_with(
        codecs::decode(base58_with_checksum, std::string_view{"111"}, codecs::tokens::secret),
        codecs::error::invalid_length));
    // A character outside the alphabet is found before the checksum: `0`, `O`, `I` and `l`.
    for (char const bad : std::string_view{"0OIl"}) {
        std::string text{wiki_address};
        text[10] = bad;
        BOOST_TEST(failed_with(codecs::decode(base58_with_checksum, text),
                               codecs::error::invalid_character));
        BOOST_TEST(failed_with(codecs::decode(base58_with_checksum, text, codecs::tokens::secret),
                               codecs::error::invalid_character));
    }
    test::clear_wipes();
}

// A payload of 101 bytes, a text of 144 characters and a text whose payload is 101 bytes after the
// checksum split off are input_too_long, and none computes the checksum.
void the_bound_before_the_checksum() {
    counting_checksum::calls = 0;
    bytes_type const past(101, 0x01);
    BOOST_TEST(failed_with(codecs::encode(counting_format, past), codecs::error::input_too_long));
    BOOST_TEST(failed_with(codecs::encode(counting_format, past, codecs::tokens::secret),
                           codecs::error::input_too_long));
    BOOST_TEST_EQ(codecs::encoded_size(counting_format, past), std::size_t(-1));
    std::string const too_many_characters(144, '2');
    BOOST_TEST(failed_with(codecs::decode(counting_format, too_many_characters),
                           codecs::error::input_too_long));
    BOOST_TEST(
        failed_with(codecs::decode(counting_format, too_many_characters, codecs::tokens::secret),
                    codecs::error::input_too_long));
    // 105 zero bytes: 101 of payload and the 4 of the checksum.
    std::string const too_long_payload(105, '1');
    BOOST_TEST(failed_with(codecs::decode(counting_format, too_long_payload),
                           codecs::error::input_too_long));
    BOOST_TEST(
        failed_with(codecs::decode(counting_format, too_long_payload, codecs::tokens::secret),
                    codecs::error::input_too_long));
    BOOST_TEST_EQ(counting_checksum::calls, 0U);
    // The control: a payload within the bound does compute it, and 100 bytes round trip.
    bytes_type const most(100, 0xff);
    auto const encoded = codecs::encode(counting_format, most);
    BOOST_TEST(encoded.has_value());
    BOOST_TEST_GT(counting_checksum::calls, 0U);
    BOOST_TEST(encoded.has_value() && encoded.value().size() <= 143);
    BOOST_TEST(encoded.has_value() &&
               equal_bytes(codecs::decode(base58_with_checksum, encoded.value()).value(), most));
    // The format itself, with the real checksum, refuses the same.
    BOOST_TEST(
        failed_with(codecs::encode(base58_with_checksum, past), codecs::error::input_too_long));
    BOOST_TEST(failed_with(codecs::decode(base58_with_checksum, too_long_payload),
                           codecs::error::input_too_long));
    test::clear_wipes();
}

// Two zero bytes then 19 bytes (an address of version 0 whose hash starts with a zero byte): two
// leading `1`s, and it round trips.
void leading_zero_bytes() {
    bytes_type payload{0x00, 0x00};
    for (std::uint8_t byte = 1; byte <= 19; ++byte) {
        payload.push_back(byte);
    }
    auto const encoded = codecs::encode(base58_with_checksum, payload);
    BOOST_TEST(encoded.has_value());
    if (encoded.has_value()) {
        std::string const& text = encoded.value();
        BOOST_TEST(text.size() > 2 && text[0] == '1' && text[1] == '1' && text[2] != '1');
        auto const decoded = codecs::decode(base58_with_checksum, text);
        BOOST_TEST(decoded.has_value() && equal_bytes(decoded.value(), payload));
        auto const secret = codecs::decode(base58_with_checksum, text, codecs::tokens::secret);
        BOOST_TEST(secret.has_value() && equal_bytes(secret.value().view(), payload));
    }
    test::clear_wipes();
}

// The empty payload is the base58 of its checksum, 5df6e0e2: "3QJmnh", and decodes to nothing.
void the_empty_payload() {
    bytes_type const nothing;
    auto const encoded = codecs::encode(base58_with_checksum, nothing);
    BOOST_TEST(encoded.has_value() && encoded.value() == "3QJmnh");
    auto const decoded = codecs::decode(base58_with_checksum, std::string_view{"3QJmnh"});
    BOOST_TEST(decoded.has_value() && decoded.value().empty());
    auto const secret =
        codecs::decode(base58_with_checksum, std::string_view{"3QJmnh"}, codecs::tokens::secret);
    BOOST_TEST(secret.has_value());
    if (secret.has_value()) {
        auto const& secret_bytes = secret.value();
        BOOST_TEST_EQ(secret_bytes.size(), 0U);
    }
    auto const secret_encoded =
        codecs::encode(base58_with_checksum, nothing, codecs::tokens::secret);
    BOOST_TEST(secret_encoded.has_value() && secret_encoded.value().view() == "3QJmnh");
    test::clear_wipes();
}

}  // namespace

int main() {
    std::vector<base58_entry> const entries = entries_of_the_file();
    the_file_public(entries);
    the_file_secret(entries);
    the_wiki_address();
    every_single_character_change();
    the_refusals();
    the_bound_before_the_checksum();
    leading_zero_bytes();
    the_empty_payload();
    return webcpp::test::exit_status(boost::report_errors());
}
