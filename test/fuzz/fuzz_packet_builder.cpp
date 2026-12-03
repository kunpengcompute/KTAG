#include "fuzz_support.h"

namespace fuzz {
namespace {
void be16(std::vector<uint8_t> &v, size_t p, uint16_t n) {
    v[p] = uint8_t(n >> 8); v[p + 1] = uint8_t(n);
}
void be32(std::vector<uint8_t> &v, size_t p, uint32_t n) {
    be16(v, p, uint16_t(n >> 16)); be16(v, p + 2, uint16_t(n));
}
std::vector<uint8_t> payload(unsigned kind, unsigned variant) {
    static const char *text[] = {
        "GET /search?q=hello-world123&HTTP=www&n=12345&one=a&mixed=AaBb&latin=\xc0\xe9\xff HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "POST /service HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/grpc\r\n\r\n",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"};
    if (kind < 3) {
        const auto *s = reinterpret_cast<const uint8_t *>(text[kind]);
        std::vector<uint8_t> v(s, s + std::strlen(text[kind]));
        if (kind == 2) v.insert(v.end(), {0,0,0,4,0,0,0,0,0});
        return v;
    }
    if (kind == 3) {
        if (variant == 2) return {0x17,3,3,0,4,1,2,3,4};
        if (variant == 3) return {0x16,3,3,0,8,1,0,0,20,3};
        // Complete ClientHello with supported_versions and ALPN, no secrets.
        std::vector<uint8_t> body{3,3};
        body.insert(body.end(), 32, 0x11);
        body.insert(body.end(), {0,0,2,0x13,1,1,0});
        const std::vector<uint8_t> ext{
            0,0,0,16,0,14,0,0,11,'e','x','a','m','p','l','e','.','c','o','m',
            0,43,0,3,2,3,uint8_t(variant == 1 ? 3 : 4),
            0,16,0,14,0,12,2,'h','2',8,'h','t','t','p','/','1','.','1',
            0,42,0,0, 0,41,0,2,0,0};
        body.push_back(0); body.push_back(uint8_t(ext.size()));
        body.insert(body.end(), ext.begin(), ext.end());
        std::vector<uint8_t> v{0x16,3,1,0,uint8_t(body.size()+4),1,0,0,uint8_t(body.size())};
        v.insert(v.end(), body.begin(), body.end());
        return v;
    }
    if (kind == 4) return {0,1,0x81,0x80,0,1,0,1,0,0,0,0,1,'a',0,0,1,0,1,
                           0xc0,12,0,1,0,1,0,0,0,2,0,4,10,0,0,2};
    if (kind == 5 || kind == 6) {
        if (kind == 6 && variant == 0) return {0x40,1,2,3,4,5,6,7,8,9,0xff,0,0x7f};
        std::vector<uint8_t> v{0xc0,0,0,0,1,4,1,2,3,4,4,5,6,7,8};
        if (kind == 5 && variant == 2) {
            be32(v, 1, 0); v.insert(v.end(), {0,0,0,1,0x6b,0x33,0x43,0xcf});
            return v;
        }
        const bool retry = (kind == 5 && variant == 3) || (kind == 6 && variant == 3);
        if (retry) { v[0] = 0xf0; v.insert(v.end(), 16, 0x11); return v; }
        if (kind == 5 && variant == 1) { v[0] = 0xd0; be32(v, 1, 0x6b3343cf); }
        if (kind == 6) v[0] = variant == 1 ? 0xd0 : 0xe0;
        if (kind == 5) v.push_back(0); // Initial token length
        v.insert(v.end(), {2,0,0}); // protected length and two bytes
        return v;
    }
    return std::vector<uint8_t>(128, 0);
}

} // namespace

std::vector<uint8_t> frame(input &in, unsigned index, bool structured) {
    if (!structured) {
        const auto text = in.text(4096);
        return {text.begin(), text.end()};
    }
    const auto mode = in.byte();
    const unsigned kind = (mode >> 3) % 8;
    const bool ipv6 = mode & 1;
    const bool udp = mode & 2;
    const bool reverse = (index & 1) != 0;
    auto data = payload(kind, mode >> 6);
    const auto mutation = in.byte();
    if ((mutation & 3) == 1 && !data.empty()) data[in.byte() % data.size()] ^= in.byte();
    if ((mutation & 3) == 2) {
        const auto extra = in.text(256);
        data.insert(data.end(), extra.begin(), extra.end());
    }
    if ((mutation & 3) == 3) data.resize(in.byte() % (data.size() + 1));
    const bool extension = ipv6 && (in.byte() & 1);
    const size_t ip = 14, network = ipv6 ? (extension ? 48 : 40) : 20, transport = udp ? 8 : 20;
    std::vector<uint8_t> v(ip + network + transport + data.size());
    be16(v, 12, ipv6 ? 0x86dd : 0x0800);
    if (ipv6) {
        v[ip] = 0x60; be16(v, ip + 4, uint16_t(network - 40 + transport + data.size()));
        v[ip + 6] = extension ? 0 : (udp ? 17 : 6); v[ip + 7] = 64;
        if (extension) v[ip + 40] = udp ? 17 : 6;
        v[ip + 8] = v[ip + 24] = 0x20;
        v[ip + 23] = reverse ? 2 : 1; v[ip + 39] = reverse ? 1 : 2;
    } else {
        v[ip] = 0x45; be16(v, ip + 2, uint16_t(network + transport + data.size()));
        v[ip + 8] = 64; v[ip + 9] = udp ? 17 : 6;
        v[ip + 12] = v[ip + 16] = 10;
        v[ip + 15] = reverse ? 2 : 1; v[ip + 19] = reverse ? 1 : 2;
    }
    const size_t t = ip + network;
    const uint16_t port = kind == 4 ? 53 : 443;
    be16(v, t, reverse ? port : 50000); be16(v, t + 2, reverse ? 50000 : port);
    if (udp) be16(v, t + 4, uint16_t(transport + data.size()));
    else {
        const auto sequence_mode = in.byte() % 4;
        uint32_t sequence = 1000 + (index / 2) * uint32_t(data.size());
        if (sequence_mode == 1) sequence = 1000; // retransmission
        if (sequence_mode == 2) sequence += index & 2 ? 80 : 0; // gap
        if (sequence_mode == 3) sequence = 2000 - index * 8; // out of order
        be32(v, t + 4, sequence);
        v[t + 12] = 0x50; v[t + 13] = index == 7 ? 0x11 : 0x18;
    }
    std::copy(data.begin(), data.end(), v.begin() + t + transport);
    return v;
}

} // namespace fuzz
