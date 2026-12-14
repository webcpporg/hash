// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_HASH_BACKENDS_BITCOIN_CRYPTO_HPP
#define WEBCPP_HASH_BACKENDS_BITCOIN_CRYPTO_HPP

#include <webcpp/hash/config.hpp>

#ifndef WEBCPP_HASH_HAS_BITCOIN_CRYPTO
#error "Add /webcpp/hash//bitcoin_crypto to the program's Jamfile"
#endif

#include <webcpp/hash/detail/bitcoin_crypto_bridge.hpp>
#include <webcpp/hash/digest.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/mac.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace webcpp::hash {
namespace backends {
/** Select the optional native Bitcoin Core backend. */
struct bitcoin_crypto {};
}  // namespace backends

namespace detail::btc {
/** Borrowed input bytes. */
using input = std::span<std::uint8_t const>;
/** Caller-owned output bytes. */
using output = std::span<std::uint8_t>;
/** Status of one provider operation. */
using result = boost::system::result<void>;

/** Largest byte count that fits the 64-bit bit counter. */
inline constexpr std::uint64_t byte_limit = (std::uint64_t{1} << 61U) - 1;

/** Checks the remaining capacity without wrapping. */
constexpr bool fits(std::uint64_t used_bytes, std::uint64_t incoming_bytes) noexcept {
    return used_bytes <= byte_limit && incoming_bytes <= byte_limit - used_bytes;
}

static_assert(fits(byte_limit - 1, 1) && !fits(byte_limit, 1));

/** Inline state for a single Core primitive. */
template <algorithm Id, std::size_t Prefix = 0>
struct context {
    /** Aligned storage checked against the concrete upstream type. */
    alignas(8) std::array<std::byte, capacity(Id)> storage{};
    /** Bytes counted so far, including the HMAC inner pad. */
    std::uint64_t consumed = Prefix;

    /** Initializes empty storage. */
    context() noexcept = default;

    // memcpy starts the implicit lifetime of the trivially copyable Core
    // object in the destination. The public hasher wipes the source.
    /** Transfers the live state by representation. */
    context(context&& source_state) noexcept : consumed(source_state.consumed) {
        std::memcpy(storage.data(), source_state.storage.data(), storage.size());
    }

    /** Replaces the destination state with the source representation. */
    context& operator=(context&& source_state) noexcept {
        if (this != &source_state) {
            std::memcpy(storage.data(), source_state.storage.data(), storage.size());
            consumed = source_state.consumed;
        }
        return *this;
    }

    /** Erases storage and resets the byte count. */
    void wipe() noexcept {
        secure::erase_secret(storage);
        consumed = 0;
    }

    /** Wipes unfinished operations. */
    ~context() { wipe(); }

    /** Starts the selected engine with an optional key. */
    [[nodiscard]] result start(input key_bytes = {}) noexcept {
        WEBCPP_HASH_DETAIL_BITCOIN_CANARY();
        consumed = Prefix;
        if (key_bytes.size() > byte_limit) {
            return error::input_too_long;
        }
        if (!provider<Id>().start(storage.data(), key_bytes.data(), key_bytes.size())) {
            return error::backend_failure;
        }
        return {};
    }

    /** Feeds one nonempty piece after checking the length. */
    [[nodiscard]] result append(input input_bytes) noexcept {
        if (input_bytes.empty()) {
            return {};
        }
        if constexpr (Id != algorithm::sha3 && Id != algorithm::sip24) {
            if (!fits(consumed, input_bytes.size())) {
                return error::input_too_long;
            }
            consumed += input_bytes.size();
        }
        provider<Id>().append(storage.data(), input_bytes.data(), input_bytes.size());
        return {};
    }

    /** Writes the entire digest or tag. */
    void finish(output full_output) noexcept {
        provider<Id>().finish(storage.data(), full_output.data());
    }
};

/** Adapts Core to the incremental digest interface. */
template <class Digest, algorithm Id>
struct digest_impl : full_engine {
    /** Inline digest state. */
    using state = context<Id>;
    /** Options checked by the public digest family. */
    using options = digest_options<Digest>;

    /** Initializes a fresh digest. */
    [[nodiscard]] static result init(state& digest_state, options const& /*unused*/) noexcept {
        return digest_state.start();
    }

    /** Feeds a fragment. */
    [[nodiscard]] static result update(state& digest_state, input input_bytes) noexcept {
        return digest_state.append(input_bytes);
    }

    /** Finalizes into a validated buffer. */
    [[nodiscard]] static result finish(state& digest_state, output output_bytes) noexcept {
        digest_state.finish(output_bytes);
        return {};
    }

    /** Discards the current digest. */
    static void destroy(state& digest_state) noexcept { digest_state.wipe(); }

    /** Runs one digest from initialization to finalization. */
    [[nodiscard]] static result one_shot(output output_bytes, input input_bytes,
                                         options const& digest_params) noexcept {
        state digest_state;
        if (auto started_state = init(digest_state, digest_params); !started_state) {
            return started_state;
        }
        if (auto absorbed_bytes = update(digest_state, input_bytes); !absorbed_bytes) {
            return absorbed_bytes;
        }
        return finish(digest_state, output_bytes);
    }
};

/** SHA-256 state including the inner block. */
using hmac256 = context<algorithm::hmac256, 64>;
/** SHA-512 state including the inner block. */
using hmac512 = context<algorithm::hmac512, 128>;
/** SipHash state with a 128-bit key. */
using sip24 = context<algorithm::sip24>;

/** Computes a full tag before copying the requested prefix. */
template <class Tag, class State, std::size_t Width>
struct mac_impl : full_engine {
    /** Generates the tag and wipes the temporary copy. */
    [[nodiscard]] static result compute(output output_bytes, input key_bytes, input input_bytes,
                                        mac_options<Tag> const& /*unused*/) noexcept {
        State mac_state;
        if (auto started_state = mac_state.start(key_bytes); !started_state) {
            return started_state;
        }
        if (auto absorbed_bytes = mac_state.append(input_bytes); !absorbed_bytes) {
            return absorbed_bytes;
        }
        std::array<std::uint8_t, Width> full_tag{};
        mac_state.finish(full_tag);
        std::memcpy(output_bytes.data(), full_tag.data(), output_bytes.size());
        secure::erase_secret(full_tag);
        return {};
    }
};

// RFC 5869 over incremental HMAC. Never route a generic request through
// CHKDF_HMAC_SHA256_L32, which only supports one 32-byte output block.
/** RFC 5869 over incremental HMAC and fragmented inputs. */
template <class Hmac, class State>
struct hkdf_parts {
    /** The full HMAC result used as a pseudorandom key. */
    using prk_type = Hmac::result_type;

    /** Extracts a key from the ordered input fragments. */
    [[nodiscard]] static boost::system::result<prk_type> extract(
        input salt_bytes, byte_pieces key_material) noexcept {
        State mac_state;
        if (auto const started_state = mac_state.start(salt_bytes); !started_state) {
            return started_state.error();
        }
        for (auto const current_piece : key_material) {
            if (auto const part_result = mac_state.append(current_piece); !part_result) {
                return part_result.error();
            }
        }
        boost::system::result<prk_type> derived_key{boost::system::in_place_value};
        auto& result_bytes = derived_key.unsafe_value();
        mac_state.finish(output{result_bytes.data(), result_bytes.size()});
        return derived_key;
    }

    /** Expands by replaying the info pieces for each counter. */
    [[nodiscard]] static result expand(output output_bytes, input key_bytes,
                                       byte_pieces info_pieces) noexcept {
        // The outer family has already checked the PRK and the 255-block bound.
        struct block_buffer {
            prk_type current{};

            ~block_buffer() { secure::erase_secret(std::span(&current, 1)); }
        } previous_block;

        auto& block_bytes = previous_block.current;
        for (unsigned block_number = 1; !output_bytes.empty(); ++block_number) {
            State mac_state;
            if (auto init_result = mac_state.start(key_bytes); !init_result) {
                return init_result;
            }
            if (block_number > 1) {
                auto prior_result = mac_state.append({block_bytes.data(), block_bytes.size()});
                if (!prior_result) {
                    return prior_result;
                }
            }
            for (auto const current_piece : info_pieces) {
                if (auto part_result = mac_state.append(current_piece); !part_result) {
                    return part_result;
                }
            }
            auto const counter_byte = static_cast<std::uint8_t>(block_number);
            if (auto end_result = mac_state.append({&counter_byte, 1}); !end_result) {
                return end_result;
            }
            mac_state.finish(output{block_bytes.data(), block_bytes.size()});
            auto const copied_bytes = (std::min)(output_bytes.size(), block_bytes.size());
            std::memcpy(output_bytes.data(), block_bytes.data(), copied_bytes);
            output_bytes = output_bytes.subspan(copied_bytes);
        }
        return {};
    }

    /** Erases the intermediate extracted key after expansion. */
    [[nodiscard]] static result extract_and_expand(output output_bytes, input salt_bytes,
                                                   byte_pieces key_material,
                                                   byte_pieces info_pieces) noexcept {
        return hkdf_pieces_extract_and_expand<hkdf_parts>(output_bytes, salt_bytes, key_material,
                                                          info_pieces);
    }
};

/** Adapts contiguous inputs to the fragmented implementation. */
template <class Hmac, class State>
struct hkdf_single {
    /** Shared implementation for this HMAC. */
    using parts = hkdf_parts<Hmac, State>;

    /** Extracts from a single input span. */
    [[nodiscard]] static auto extract(input salt_bytes, input key_material) noexcept {
        return parts::extract(salt_bytes, byte_pieces{key_material});
    }

    /** Expands with a single info span. */
    [[nodiscard]] static result expand(output output_bytes, input key_bytes,
                                       input info_bytes) noexcept {
        return parts::expand(output_bytes, key_bytes, byte_pieces{info_bytes});
    }

    /** Extracts and expands in one call. */
    [[nodiscard]] static result extract_and_expand(output output_bytes, input salt_bytes,
                                                   input key_material, input info_bytes) noexcept {
        return parts::extract_and_expand(output_bytes, salt_bytes, byte_pieces{key_material},
                                         byte_pieces{info_bytes});
    }
};
}  // namespace detail::btc

namespace detail {
template <>
struct digest_engine<backends::bitcoin_crypto, digests::sha1>
    : btc::digest_impl<digests::sha1, btc::algorithm::sha1> {};

template <>
struct digest_engine<backends::bitcoin_crypto, digests::sha2_256>
    : btc::digest_impl<digests::sha2_256, btc::algorithm::sha256> {};

template <>
struct digest_engine<backends::bitcoin_crypto, digests::sha2_512>
    : btc::digest_impl<digests::sha2_512, btc::algorithm::sha512> {};

template <>
struct digest_engine<backends::bitcoin_crypto, digests::sha3_256>
    : btc::digest_impl<digests::sha3_256, btc::algorithm::sha3> {};

template <>
struct digest_engine<backends::bitcoin_crypto, digests::ripemd_160>
    : btc::digest_impl<digests::ripemd_160, btc::algorithm::ripemd> {};

template <>
struct mac_engine<backends::bitcoin_crypto, macs::hmac<digests::sha2_256>>
    : btc::mac_impl<macs::hmac<digests::sha2_256>, btc::hmac256, 32> {};

template <>
struct mac_engine<backends::bitcoin_crypto, macs::hmac<digests::sha2_512>>
    : btc::mac_impl<macs::hmac<digests::sha2_512>, btc::hmac512, 64> {};

template <>
struct mac_engine<backends::bitcoin_crypto, macs::siphash_2_4>
    : btc::mac_impl<macs::siphash_2_4, btc::sip24, 8> {};

template <>
struct hkdf_engine<backends::bitcoin_crypto, hmac_sha2_256>
    : btc::hkdf_single<hmac_sha2_256, btc::hmac256> {};

template <>
struct hkdf_pieces_engine<backends::bitcoin_crypto, hmac_sha2_256>
    : btc::hkdf_parts<hmac_sha2_256, btc::hmac256> {};

template <>
struct hkdf_engine<backends::bitcoin_crypto, hmac_sha2_512>
    : btc::hkdf_single<hmac_sha2_512, btc::hmac512> {};

template <>
struct hkdf_pieces_engine<backends::bitcoin_crypto, hmac_sha2_512>
    : btc::hkdf_parts<hmac_sha2_512, btc::hmac512> {};
}  // namespace detail

}  // namespace webcpp::hash

#endif
