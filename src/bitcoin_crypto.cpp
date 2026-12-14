// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/detail/bitcoin_crypto_bridge.hpp>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <crypto/ripemd160.h>
#include <crypto/sha1.h>
#include <crypto/sha256.h>
#include <crypto/sha3.h>
#include <crypto/sha512.h>
#include <crypto/siphash.h>
#ifdef WEBCPP_BITCOIN_KERNEL
#include <kernel/context.h>
#endif

#include <new>
#include <span>
#include <string>
#include <type_traits>

extern "C" void WEBCPP_HASH_DETAIL_BITCOIN_CANARY() noexcept {}

namespace webcpp::hash::detail::btc {
bool prepare_sha256() noexcept {
    try {
#ifdef WEBCPP_BITCOIN_KERNEL
        // Rely on the kernel's own once flag even during global initialization.
        static kernel::Context const shared_context{};
        (void)shared_context;
#else
        static bool const ready = !SHA256AutoDetect().empty();
        return ready;
#endif
    } catch (...) {
        return false;
    }
    return true;
}

namespace {
template <algorithm Id, class T>
bool start(void* storage, std::uint8_t const* key, std::size_t size) noexcept {
    if constexpr (Id == algorithm::sha256 || Id == algorithm::hmac256) {
        if (!prepare_sha256()) {
            return false;
        }
    }
    if constexpr (std::is_same_v<T, CSipHasher>) {
        if (size != 16) {
            return false;
        }
        ::new (storage) T(ReadLE64(key), ReadLE64(key + 8));
    } else if constexpr (std::is_same_v<T, CHMAC_SHA256> || std::is_same_v<T, CHMAC_SHA512>) {
        // The short-key path calls memcpy even when the key is empty.
        static constexpr std::uint8_t empty_key{};
        ::new (storage) T(size ? key : &empty_key, size);
    } else {
        ::new (storage) T{};
    }
    return true;
}

template <algorithm Id, class T, std::size_t Width>
constexpr operations bind_core() noexcept {
    static_assert(sizeof(T) <= capacity(Id) && alignof(T) <= 8);
    static_assert(std::is_trivially_copyable_v<T> && std::is_trivially_destructible_v<T>);
    if constexpr (std::is_same_v<T, CSipHasher>) {
        static_assert(Width == 8);
    } else {
        static_assert(T::OUTPUT_SIZE == Width);
    }

    return {
        start<Id, T>,
        [](void* storage, std::uint8_t const* data, std::size_t length) noexcept {
            auto& engine = *std::launder(static_cast<T*>(storage));
            if constexpr (std::is_same_v<T, SHA3_256> || std::is_same_v<T, CSipHasher>) {
                engine.Write(std::span{data, length});
            } else {
                engine.Write(data, length);
            }
        },
        [](void* storage, std::uint8_t* data) noexcept {
            if constexpr (std::is_same_v<T, CSipHasher>) {
                auto const& engine = *std::launder(static_cast<T*>(storage));
                WriteLE64(data, engine.Finalize());
            } else if constexpr (std::is_same_v<T, SHA3_256>) {
                std::launder(static_cast<T*>(storage))->Finalize(std::span{data, Width});
            } else {
                std::launder(static_cast<T*>(storage))->Finalize(data);
            }
        },
    };
}
}  // namespace

extern "C" {
constinit operations const webcpp_hash_btc_v1_sha1 = bind_core<algorithm::sha1, CSHA1, 20>();
constinit operations const webcpp_hash_btc_v1_sha256 = bind_core<algorithm::sha256, CSHA256, 32>();
constinit operations const webcpp_hash_btc_v1_sha512 = bind_core<algorithm::sha512, CSHA512, 64>();
constinit operations const webcpp_hash_btc_v1_sha3 = bind_core<algorithm::sha3, SHA3_256, 32>();
constinit operations const webcpp_hash_btc_v1_ripemd =
    bind_core<algorithm::ripemd, CRIPEMD160, 20>();
constinit operations const webcpp_hash_btc_v1_hmac256 =
    bind_core<algorithm::hmac256, CHMAC_SHA256, 32>();
constinit operations const webcpp_hash_btc_v1_hmac512 =
    bind_core<algorithm::hmac512, CHMAC_SHA512, 64>();
constinit operations const webcpp_hash_btc_v1_sip24 = bind_core<algorithm::sip24, CSipHasher, 8>();
}
}  // namespace webcpp::hash::detail::btc
