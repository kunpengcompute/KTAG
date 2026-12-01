#include "fuzz_support.h"
#include "proxy_ids.h"

#include <dlfcn.h>
#include <unistd.h>

namespace fuzz {
namespace {
void be16(std::vector<uint8_t> &v, size_t p, uint16_t n) {
    v[p] = uint8_t(n >> 8); v[p + 1] = uint8_t(n);
}
void be32(std::vector<uint8_t> &v, size_t p, uint32_t n) {
    be16(v, p, uint16_t(n >> 16)); be16(v, p + 2, uint16_t(n));
}
std::vector<uint8_t> payload(unsigned kind) {
    static const char *text[] = {
        "GET /search?q=hello-world123 HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "POST /service HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/grpc\r\n\r\n",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"};
    if (kind < 3) {
        const auto *s = reinterpret_cast<const uint8_t *>(text[kind]);
        std::vector<uint8_t> v(s, s + std::strlen(text[kind]));
        if (kind == 2) v.insert(v.end(), {0,0,0,4,0,0,0,0,0});
        return v;
    }
    if (kind == 3) {
        // Complete ClientHello with supported_versions and ALPN, no secrets.
        std::vector<uint8_t> body{3,3};
        body.insert(body.end(), 32, 0x11);
        body.insert(body.end(), {0,0,2,0x13,1,1,0});
        const std::vector<uint8_t> ext{0,43,0,3,2,3,4, 0,16,0,5,0,3,2,'h','2'};
        body.push_back(0); body.push_back(uint8_t(ext.size()));
        body.insert(body.end(), ext.begin(), ext.end());
        std::vector<uint8_t> v{0x16,3,1,0,uint8_t(body.size()+4),1,0,0,uint8_t(body.size())};
        v.insert(v.end(), body.begin(), body.end());
        return v;
    }
    if (kind == 4) return {0,1,0x81,0x80,0,1,0,1,0,0,0,0,1,'a',0,0,1,0,1,
                           0xc0,12,0,1,0,1,0,0,0,2,0,4,10,0,0,2};
    if (kind == 5) return {0xc0,0,0,0,1,4,1,2,3,4,4,5,6,7,8,0,2,0,0};
    if (kind == 6) return {0x40,1,2,3,4,5,6,7,8,9,0xff,0,0x7f};
    return std::vector<uint8_t>(128, 0);
}

struct official_plugins {
    registry_ptr registry{ktag_feature_registry_create(), ktag_feature_registry_destroy};
    schema_ptr legacy{ktag_feature_schema_create_legacy_v1(), ktag_feature_schema_destroy};
    schema_ptr combined{ktag_feature_schema_create("fuzz.all.providers", 1), ktag_feature_schema_destroy};
    ktag_loaded_feature_plugin *traffic = nullptr;
    ktag_loaded_feature_plugin *proxy = nullptr;
    official_plugins() {
        require(bool(registry) && bool(legacy) && bool(combined));
        traffic = ktag_feature_plugin_load(KTAG_FUZZ_FEATURE_PLUGIN, registry.get());
        proxy = ktag_feature_plugin_load(KTAG_FUZZ_PROXY_PLUGIN, registry.get());
        if (!traffic || !proxy) {
            std::fprintf(stderr, "Fuzz plugin setup: %s\n", ktag_feature_plugin_get_last_error());
            std::abort();
        }
        for (uint32_t i = 0; i < ktag_feature_schema_get_feature_count(legacy.get()); ++i) {
            auto d = header<ktag_feature_descriptor>(); uint32_t offset = 0;
            require(ktag_feature_schema_get_descriptor(legacy.get(), i, &d, &offset) == KTAG_SUCCESS);
            require(ktag_feature_schema_add_registered(combined.get(), registry.get(), d.feature_id) == KTAG_SUCCESS);
        }
        // Public feature IDs; no private parser or provider implementation is called.
        for (const char *id : proxy_feature_ids)
            require(ktag_feature_schema_add_registered(combined.get(), registry.get(), id) == KTAG_SUCCESS);
        require(ktag_feature_schema_freeze(combined.get()) == KTAG_SUCCESS);
    }
    ~official_plugins() {
        combined.reset(); legacy.reset(); registry.reset();
        ktag_feature_plugin_unload(proxy);
        ktag_feature_plugin_unload(traffic);
    }
};
official_plugins &official() { static official_plugins value; return value; }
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
    auto data = payload(kind);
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

void initialize_packets() { (void)official(); }

void packets(input in) {
    auto &bundle = official();
    const uint8_t control = in.byte();
    auto *schema = (control & 1) ? bundle.combined.get() : bundle.legacy.get();
    auto config = header<ktag_feature_config>();
    config.registry = bundle.registry.get(); config.schema = schema;
    config.flow_capacity = 8;
    config.udp_packet_limit = 1 + ((control >> 2) % 8);
    config.tcp_idle_timeout_us = config.udp_idle_timeout_us = 100000;
    config.lifecycle_mode = (control & 2) ? KTAG_FEATURE_LIFECYCLE_MODERN : KTAG_FEATURE_LIFECYCLE_LEGACY_COMPAT;
    config.collect_annotations = (control >> 4) & 1;
    context_ptr context(ktag_feature_create(&config), ktag_feature_destroy);
    batch_ptr batch(ktag_feature_batch_create(schema, 1), ktag_feature_batch_destroy);
    require(bool(context) && bool(batch));
    for (unsigned i = 0; i < 8; ++i) {
        auto copy = in;
        auto data = frame(copy, i, (control & 0x80) == 0);
        auto p = header<ktag_packet>();
        p.data = data.data(); p.captured_length = p.original_length = uint32_t(data.size());
        p.link_type = 1; p.sequence = i + 1;
        p.timestamp = {1, int32_t(i * 1000)};
        // Also exercise RAW/SLL/SLL2 and VLAN without requiring random headers to decode.
        if ((control & 0x60) && data.size() >= 14) {
            const uint8_t hi = data[12], lo = data[13];
            data.erase(data.begin(), data.begin() + 14);
            switch ((control >> 5) & 3) {
            case 1: p.link_type = 12; break;
            case 2: data.insert(data.begin(), 16, 0); data[14] = hi; data[15] = lo; p.link_type = 113; break;
            case 3: data.insert(data.begin(), 20, 0); data[0] = hi; data[1] = lo; p.link_type = 276; break;
            }
            p.data = data.data(); p.captured_length = p.original_length = uint32_t(data.size());
        }
        (void)ktag_feature_process_packet(context.get(), &p, batch.get());
        inspect_batch(batch.get());
    }
    require(ktag_feature_expire(context.get(), 3000000, batch.get()) == KTAG_SUCCESS);
    inspect_batch(batch.get());
    require(ktag_feature_flush(context.get(), batch.get()) == KTAG_SUCCESS);
    inspect_batch(batch.get());
    auto stats = header<ktag_feature_statistics>();
    require(ktag_feature_get_statistics(context.get(), &stats) == KTAG_SUCCESS);
    require(stats.received_packets <= 8);
    (void)ktag_feature_process_packet(context.get(), nullptr, batch.get());
    (void)ktag_feature_flush(context.get(), nullptr);
    (void)ktag_feature_get_statistics(context.get(), nullptr);
}

void plugins(input in) {
    auto &bundle = official();
    require(ktag_feature_plugin_get_id(bundle.traffic) != nullptr);
    require(ktag_feature_plugin_get_version(bundle.proxy) != nullptr);
    registry_ptr registry(ktag_feature_registry_create(), ktag_feature_registry_destroy);
    const char *path = (in.byte() & 1) ? KTAG_FUZZ_FEATURE_PLUGIN : KTAG_FUZZ_PROXY_PLUGIN;
    auto *handle = ktag_feature_plugin_load(path, registry.get());
    require(handle != nullptr);
    (void)ktag_feature_plugin_get_id(handle);
    (void)ktag_feature_plugin_get_version(handle);
    // The public contract requires registry destruction before plugin unloading.
    registry.reset();
    ktag_feature_plugin_unload(handle);
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    require(library != nullptr);
    auto ktag_feature_plugin_query = reinterpret_cast<ktag_feature_plugin_query_fn>(
        dlsym(library, KTAG_FEATURE_PLUGIN_ENTRYPOINT));
    require(ktag_feature_plugin_query != nullptr);
    auto description = header<ktag_feature_plugin_descriptor>();
    require(ktag_feature_plugin_query(KTAG_FEATURE_PLUGIN_ABI_VERSION, &description) == KTAG_SUCCESS);
    require(ktag_feature_plugin_query(KTAG_FEATURE_PLUGIN_ABI_VERSION + 1, &description) != KTAG_SUCCESS);
    require(ktag_feature_plugin_query(KTAG_FEATURE_PLUGIN_ABI_VERSION, nullptr) != KTAG_SUCCESS);
    dlclose(library);
    library = dlopen(KTAG_FUZZ_FEATURE_PLUGIN, RTLD_NOW | RTLD_LOCAL);
    require(library != nullptr);
    auto ktag_traffic_features_register = reinterpret_cast<ktag_status (*)(ktag_feature_registry *)>(
        dlsym(library, "ktag_traffic_features_register"));
    require(ktag_traffic_features_register != nullptr);
    {
        registry_ptr direct(ktag_feature_registry_create(), ktag_feature_registry_destroy);
        require(ktag_traffic_features_register(direct.get()) == KTAG_SUCCESS);
        require(ktag_traffic_features_register(nullptr) != KTAG_SUCCESS);
    }
    dlclose(library);
    for (const char *bad : {KTAG_FUZZ_BAD_ABI, KTAG_FUZZ_NO_ENTRY, KTAG_FUZZ_CREATE_FAIL}) {
        registry_ptr r(ktag_feature_registry_create(), ktag_feature_registry_destroy);
        require(ktag_feature_plugin_load(bad, r.get()) == nullptr);
    }
    char truncated[] = "/tmp/ktag-fuzz-plugin-XXXXXX";
    const int fd = mkstemp(truncated);
    require(fd >= 0);
    FILE *source = std::fopen(KTAG_FUZZ_FEATURE_PLUGIN, "rb");
    FILE *destination = fdopen(fd, "wb");
    require(source != nullptr && destination != nullptr);
    uint8_t prefix[1024]{};
    const size_t bytes = std::fread(prefix, 1, sizeof(prefix), source);
    require(bytes == sizeof(prefix));
    require(std::fwrite(prefix, 1, bytes, destination) == bytes);
    require(std::fclose(source) == 0 && std::fclose(destination) == 0);
    {
        registry_ptr r(ktag_feature_registry_create(), ktag_feature_registry_destroy);
        require(ktag_feature_plugin_load(truncated, r.get()) == nullptr);
    }
    require(unlink(truncated) == 0);
    (void)ktag_feature_plugin_load(nullptr, nullptr);
    (void)ktag_feature_plugin_get_id(nullptr);
    (void)ktag_feature_plugin_get_version(nullptr);
    (void)ktag_feature_plugin_get_last_error();
    ktag_feature_plugin_unload(nullptr);
}
} // namespace fuzz
