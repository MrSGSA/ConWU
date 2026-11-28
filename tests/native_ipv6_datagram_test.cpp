#include "native_ipv6_datagram.h"

#include <cassert>

namespace {
using namespace native_ipv6_datagram;
constexpr std::size_t max_datagram = 1800 - safer_header_size;
const std::string head(max_part, 'a');

void accepts_two_records_in_either_order() {
    Reassembly receiver;
    const std::string tail(max_datagram - max_part, 'b');
    assert(!receiver.push(first, 64, head, max_datagram, 1));
    assert(receiver.push(last, 65, tail, max_datagram, 2) == head + tail);
    assert(!receiver.push(last, 130, "x", max_datagram, 3));
    assert(receiver.push(first, 129, head, max_datagram, 4) == head + "x");
}

void discards_invalid_and_expired_parts() {
    Reassembly receiver;
    assert(!receiver.push(first, 1, std::string_view(head).substr(1), max_datagram, 1));
    assert(!receiver.push(last, 2, {}, max_datagram, 2));
    assert(!receiver.push(last, 0, "x", max_datagram, 3));
    assert(!receiver.push(last, 2, std::string(max_datagram - max_part + 1, 'b'), max_datagram, 4));
    assert(!receiver.push(first, 8, head, max_datagram, 10));
    assert(!receiver.push(last, 9, "x", max_datagram, 10 + reassembly_ms));
    assert(!receiver.push(first, 40, head, max_datagram, 11 + reassembly_ms));
    assert(receiver.push(last, 41, "fresh", max_datagram, 12 + reassembly_ms) == head + "fresh");
}

void keeps_interleaved_datagrams_separate() {
    Reassembly receiver;
    assert(!receiver.push(first, 96, head, max_datagram, 1));
    assert(!receiver.push(last, 129, "new", max_datagram, 2));
    assert(!receiver.push(last, 97, "old", max_datagram, 3));
    assert(receiver.push(first, 128, head, max_datagram, 4) == head + "new");
}
}  // namespace

int main() {
    accepts_two_records_in_either_order();
    discards_invalid_and_expired_parts();
    keeps_interleaved_datagrams_separate();
}
