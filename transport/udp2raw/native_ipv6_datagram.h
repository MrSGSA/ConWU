#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace native_ipv6_datagram {

constexpr char first = 'f';
constexpr char last = 'l';
constexpr int safer_header_size = 18;
// Reserve IPv6 and TCP headers, the largest auth tag, CBC padding and the GRO length.
constexpr int max_part = 1280 - 40 - 40 - safer_header_size - 20 - 16 - 2;
constexpr std::uint64_t reassembly_ms = 2000;

inline bool is_part(char type) {
    return type == first || type == last;
}

class Reassembly {
public:
    // The sender emits both records consecutively on the same connection.
    // The caller checks each record's session and replay sequence first.
    std::optional<std::string> push(char type, std::uint64_t sequence, std::string_view part,
                                    std::size_t max_datagram, std::uint64_t now) {
        if (type == first) {
            if (part.size() != max_part) return std::nullopt;
        } else if (type == last) {
            if (sequence == 0 || part.empty() || max_part + part.size() > max_datagram) return std::nullopt;
            --sequence;
        } else {
            return std::nullopt;
        }

        auto &entry = pending[sequence % pending.size()];
        if (entry.deadline <= now || entry.sequence != sequence) {
            if (entry.deadline > now && entry.sequence > sequence) return std::nullopt;
            entry = {sequence, now + reassembly_ms, {}, {}};
        }
        auto &stored = type == first ? entry.head : entry.tail;
        if (stored.empty()) stored.assign(part);
        if (entry.head.empty() || entry.tail.empty()) return std::nullopt;

        auto datagram = std::move(entry.head);
        datagram += entry.tail;
        entry = {};
        return datagram;
    }

private:
    struct Assembly {
        std::uint64_t sequence = 0;
        std::uint64_t deadline = 0;
        std::string head;
        std::string tail;
    };
    std::array<Assembly, 32> pending{};
};

}  // namespace native_ipv6_datagram
