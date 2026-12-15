// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/accumulators/muhash3072.hpp>
#include <webcpp/hash/detail/bitcoin_crypto_bridge.hpp>

#include <crypto/muhash.h>
#include <uint256.h>

#include <algorithm>
#include <new>
#include <type_traits>

namespace {
MuHash3072& engine(void* bytes) noexcept {
    return *std::launder(static_cast<MuHash3072*>(bytes));
}

MuHash3072 const& engine(void const* bytes) noexcept {
    return *std::launder(static_cast<MuHash3072 const*>(bytes));
}

// SHA-256 expects a valid pointer even for an empty message.
std::span<std::uint8_t const> nonnull(std::span<std::uint8_t const> input) noexcept {
    static constexpr std::uint8_t dummy{};
    return input.empty() ? std::span{&dummy, std::size_t{0}} : input;
}

}  // namespace

namespace webcpp::hash::accumulators {

muhash3072::muhash3072() noexcept {
    static_assert(sizeof(MuHash3072) == sizeof(state_));
    static_assert(alignof(MuHash3072) <= alignof(muhash3072));
    static_assert(std::is_trivially_copyable_v<MuHash3072> &&
                  std::is_trivially_destructible_v<MuHash3072>);
    ::new (state_.data()) MuHash3072{};
}

boost::system::result<muhash3072> muhash3072::make() noexcept {
    if (!detail::btc::prepare_sha256()) {
        return error::backend_failure;
    }
    return muhash3072{};
}

muhash3072::muhash3072(muhash3072 const& other) noexcept {
    ::new (state_.data()) MuHash3072(engine(other.state_.data()));
}

muhash3072& muhash3072::operator=(muhash3072 const& other) noexcept {
    if (this != &other) {
        engine(state_.data()) = engine(other.state_.data());
    }
    return *this;
}

void muhash3072::insert(std::span<std::uint8_t const> item) noexcept {
    engine(state_.data()).Insert(nonnull(item));
}

void muhash3072::remove(std::span<std::uint8_t const> item) noexcept {
    engine(state_.data()).Remove(nonnull(item));
}

// lint-std: std::chrono::duration::operator+= returns the modified value by reference
muhash3072& muhash3072::operator+=(muhash3072 const& other) noexcept {
    if (this == &other) {
        auto const snapshot = engine(state_.data());
        engine(state_.data()) *= snapshot;
        return *this;
    }
    engine(state_.data()) *= engine(other.state_.data());
    return *this;
}

// lint-std: std::chrono::duration::operator-= returns the modified value by reference
muhash3072& muhash3072::operator-=(muhash3072 const& other) noexcept {
    // Core mutates its numerator before it reads the divisor's numerator.
    if (this == &other) {
        auto const snapshot = engine(state_.data());
        engine(state_.data()) /= snapshot;
        return *this;
    }
    engine(state_.data()) /= engine(other.state_.data());
    return *this;
}

muhash3072::digest_type muhash3072::digest() const noexcept {
    auto snapshot = engine(state_.data());
    uint256 raw;
    snapshot.Finalize(raw);
    digest_type output;
    std::copy_n(raw.data(), output.size(), output.begin());
    return output;
}

}  // namespace webcpp::hash::accumulators
