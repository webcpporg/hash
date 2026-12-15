// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/bitcoin_crypto.hpp"

#include <webcpp/hash/backends/bitcoin_crypto.hpp>
#include <webcpp/hash/digest.hpp>

#ifdef WITH_KERNEL
#include <kernel/bitcoinkernel.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace wh = webcpp::hash;
using backend = wh::backends::bitcoin_crypto;
using bytes = std::span<std::uint8_t const>;
constexpr std::array<std::uint8_t, 3> abc{'a', 'b', 'c'};

static_assert(!wh::backend_has_v<backend, wh::digests::sha2_384, void>);
static_assert(!wh::backend_has_v<backend, wh::digests::sha3_512, void>);

void check(bool result, char const* label) {
    if (!result) {
        static_cast<void>(std::fprintf(stderr, "FAIL %s\n", label));
        std::exit(1);
    }
}

template <class Algorithm, std::size_t Size, class Provider>
std::array<std::uint8_t, Size> hash_bytes(bytes data) {
    std::array<std::uint8_t, Size> out{};
    auto const status = wh::digest_of<Algorithm, Provider>(out, data);
    check(status.has_value(), "digest_of");
    return out;
}

template <class Algorithm, std::size_t Size>
void known(bytes input, std::string_view hex) {
    auto value = hash_bytes<Algorithm, Size, backend>(input);
    constexpr std::string_view digits = "0123456789abcdef";
    check(hex.size() == 2 * Size, "expected size");
    for (std::size_t i = 0; i < Size; ++i) {
        check(hex[2 * i] == digits[value[i] >> 4U] && hex[(2 * i) + 1] == digits[value[i] & 15U],
              "known answer");
    }
}

void concurrent_start() {
    using algorithm = wh::digests::sha2_256;
    const auto reference = hash_bytes<algorithm, 32, wh::backends::hash2>(abc);
    std::barrier start{9};
    std::atomic<bool> success{true};
    std::vector<std::thread> workers;
    workers.reserve(8);
    for (int k = 0; k < 8; ++k) {
        workers.emplace_back([&] {
            start.arrive_and_wait();
            for (int i = 0; i < 1024; ++i) {
                if (hash_bytes<algorithm, 32, backend>(abc) != reference) {
                    success = false;
                }
            }
        });
    }
    start.arrive_and_wait();
#ifdef WITH_KERNEL
    auto* context = btck_context_create(nullptr);
    check(context != nullptr, "kernel context");
#endif
    for (auto& worker : workers) {
        worker.join();
    }
    check(success, "concurrent first use");
#ifdef WITH_KERNEL
    btck_context_destroy(context);
    std::puts("PASS kernel context and WebCpp Hash in one process");
#endif
    std::puts("PASS 8 concurrent SHA-256 first callers");
}

template <class Algorithm, std::size_t Size>
void test_digest(char const* name, std::string_view empty_hex, std::string_view abc_hex,
                 std::string_view million_hex, bytes million, bytes buffer) {
    static_assert(wh::backend_has_v<backend, Algorithm, void>);
    static_assert(std::same_as<wh::default_backend<Algorithm>, wh::backends::hash2>);
    using stream = wh::hasher<Algorithm, backend>;
    known<Algorithm, Size>({}, empty_hex);
    known<Algorithm, Size>(abc, abc_hex);
    known<Algorithm, Size>(million, million_hex);

    std::array<std::uint8_t, Size + 1> guard{};
    guard.fill(0x5a);
    const auto before = guard;
    for (auto const length : {Size - 1, Size + 1}) {
        auto const output = std::span{guard}.first(length);
        auto const rejected = wh::digest_of<Algorithm, backend>(output, abc);
        check(!rejected && rejected.error() == wh::error::invalid_output_size && guard == before,
              "one-shot output guard");
        auto state = stream::make();
        check(state && state->update(abc), "prepare streaming guard");
        auto const wrong_size = state->finish(output);
        check(
            !wrong_size && wrong_size.error() == wh::error::invalid_output_size && guard == before,
            "streaming output guard");
        std::array<std::uint8_t, Size> retry{};
        check(
            state->finish(retry) && retry == hash_bytes<Algorithm, Size, wh::backends::hash2>(abc),
            "retry after invalid output size");
    }

    // Sweep all short lengths, then sample longer messages with unaligned starts.
    std::size_t tested{};
    for (std::size_t n = 0; n <= 2048; ++n) {
        const auto length =
            n < 1025 ? n : (static_cast<std::size_t>(buffer[2 * n]) * 256) + buffer[(2 * n) + 1];
        auto const data = buffer.subspan(n % 13, length);
        const auto expected = hash_bytes<Algorithm, Size, wh::backends::hash2>(data);
        check(hash_bytes<Algorithm, Size, backend>(data) == expected, "one-shot agreement");

        auto partial = stream::make();
        check(partial && partial->update({}), "empty update");
        const auto cut = length / 3;
        check(partial->update(data.first(cut)).has_value(), "prefix");
        auto second = std::move(*partial);
        auto const moved = partial->update({});
        check(!moved && moved.error() == wh::error::invalid_state, "move construction");
        auto final_state = stream::make();
        check(final_state && final_state->update(abc), "second state");
        *final_state = std::move(second);
        // The public contract explicitly permits checking the moved-from state.
        auto const assigned = second.update({});  // NOLINT(bugprone-use-after-move)
        check(!assigned && assigned.error() == wh::error::invalid_state, "move assignment");
        for (auto tail = data.subspan(cut); !tail.empty();) {
            const auto step = (std::min)(tail.size(), (n % 163) + 1);
            check(final_state->update(tail.first(step)).has_value(), "chunk");
            tail = tail.subspan(step);
        }
        std::array<std::uint8_t, Size> out{};
        check(final_state->finish(out) && out == expected, "streaming agreement");
        auto const spent = final_state->finish(out);
        auto const late = final_state->update({});
        check(!spent && spent.error() == wh::error::invalid_state && out == expected && !late &&
                  late.error() == wh::error::invalid_state,
              "spent state");
        ++tested;
    }
    std::printf("PASS %s 3 known answers, %zu differential cases, moves and errors\n", name,
                tested);
}

}  // namespace

int main() {
    concurrent_start();
    // tag::provider[]
    namespace h = webcpp::hash;
    using provider = h::backends::bitcoin_crypto;
    std::array<std::uint8_t, 32> result{};
    auto const status = h::digest_of<h::digests::sha2_256, provider>(result, abc);
    if (!status) {
        return 1;
    }
    // end::provider[]

    const std::vector<std::uint8_t> million(1'000'000, 'a');
    std::vector<std::uint8_t> buffer(65536 + 13);
    std::uint32_t prng = 0x12345678;
    for (auto& b : buffer) {
        prng = (prng * 1664525U) + 1013904223U;
        b = static_cast<std::uint8_t>(prng >> 24U);
    }

    test_digest<wh::digests::sha1, 20>("SHA-1", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                       "a9993e364706816aba3e25717850c26c9cd0d89d",
                                       "34aa973cd4c4daa4f61eeb2bdbad27316534016f", million, buffer);
    test_digest<wh::digests::sha2_256, 32>(
        "SHA-256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", million, buffer);
    test_digest<wh::digests::sha2_512, 64>(
        "SHA-512",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        million, buffer);
    test_digest<wh::digests::sha3_256, 32>(
        "SHA3-256", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1", million, buffer);
    test_digest<wh::digests::ripemd_160, 20>(
        "RIPEMD-160", "9c1185a5c5e9fc54612808977ee8f548b2258d31",
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "52783243c1697bdbe16d37f97f68f08325dc1528",
        million, buffer);

    test_keyed();
}
