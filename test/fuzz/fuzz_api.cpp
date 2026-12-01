#include "fuzz_support.h"

#include <array>
#include <limits>
#include <unistd.h>

namespace fuzz {
void schema_batch(input in) {
    schema_ptr schema(ktag_feature_schema_create("fuzz.schema", 1 + in.byte()), ktag_feature_schema_destroy);
    require(bool(schema));
    auto d = descriptor("fuzz.vector", 1 + in.byte() % 8);
    const uint32_t width = d.dimension;
    require(ktag_feature_schema_add(schema.get(), &d) == KTAG_SUCCESS);
    require(ktag_feature_schema_add(schema.get(), &d) != KTAG_SUCCESS);
    auto second = descriptor("fuzz.optional", 1);
    require(ktag_feature_schema_add(schema.get(), &second) == KTAG_SUCCESS);
    require(ktag_feature_schema_remove(schema.get(), "fuzz.optional") == KTAG_SUCCESS);
    require(ktag_feature_schema_remove(schema.get(), "missing") != KTAG_SUCCESS);
    auto bad = d;
    switch (in.byte() % 5) {
    case 0: bad.api_version++; break;
    case 1: bad.struct_size = 0; break;
    case 2: bad.feature_id = nullptr; break;
    case 3: bad.dimension = 0; break;
    default: bad.provider_id = ""; break;
    }
    require(ktag_feature_schema_add(schema.get(), &bad) != KTAG_SUCCESS);
    require(ktag_feature_schema_get_name(schema.get()) != nullptr);
    require(ktag_feature_schema_get_version(schema.get()) != 0);
    require(ktag_feature_schema_get_feature_count(schema.get()) == 1);
    require(ktag_feature_schema_freeze(schema.get()) == KTAG_SUCCESS);
    require(ktag_feature_schema_is_frozen(schema.get()) != 0);
    require(ktag_feature_schema_add(schema.get(), &second) != KTAG_SUCCESS);
    require(ktag_feature_schema_remove(schema.get(), d.feature_id) != KTAG_SUCCESS);
    uint32_t offset = UINT32_MAX;
    auto found = header<ktag_feature_descriptor>();
    require(ktag_feature_schema_get_descriptor(schema.get(), 0, &found, &offset) == KTAG_SUCCESS);
    require(offset == 0 && found.dimension == width);
    require(ktag_feature_schema_find(schema.get(), d.feature_id, &found, &offset) == KTAG_SUCCESS);
    require(ktag_feature_schema_find(schema.get(), "missing", &found, &offset) != KTAG_SUCCESS);
    require(ktag_feature_schema_get_descriptor(schema.get(), 1, &found, &offset) != KTAG_SUCCESS);
    batch_ptr batch(ktag_feature_batch_create(schema.get(), in.byte() % 8), ktag_feature_batch_destroy);
    require(bool(batch));
    require(ktag_feature_batch_reserve(batch.get(), 8) == KTAG_SUCCESS);
    auto metadata = header<ktag_feature_record_metadata>();
    std::vector<float> values(width);
    const unsigned count = 1 + in.byte() % 8;
    for (unsigned i = 0; i < count; ++i) {
        metadata.flow_id = in.number();
        for (float &v : values) v = static_cast<int8_t>(in.byte());
        require(ktag_feature_batch_append(batch.get(), &metadata, values.data(), width) == KTAG_SUCCESS);
    }
    require(ktag_feature_batch_get_count(batch.get()) == count);
    require(ktag_feature_batch_append(batch.get(), &metadata, values.data(), width - 1) != KTAG_SUCCESS);
    inspect_batch(batch.get());
    ktag_feature_batch_clear(batch.get());
    require(ktag_feature_batch_get_count(batch.get()) == 0);
    require(ktag_feature_batch_get_value_count(batch.get()) == width);
    require(ktag_feature_batch_get_schema_hash(batch.get()) == ktag_feature_schema_get_hash(schema.get()));
    (void)ktag_feature_schema_get_hash(nullptr);
    (void)ktag_feature_schema_get_name(nullptr);
    (void)ktag_feature_schema_get_version(nullptr);
    (void)ktag_feature_schema_is_frozen(nullptr);
    (void)ktag_feature_schema_get_feature_count(nullptr);
    (void)ktag_feature_schema_get_value_count(nullptr);
    (void)ktag_feature_schema_freeze(nullptr);
    (void)ktag_feature_batch_reserve(nullptr, 1);
    (void)ktag_feature_batch_create(nullptr, 0);
}

void domains(input in) {
    auto config = header<ktag_domain_store_config>();
    config.max_entries = 4;
    config.journal_capacity = 2;
    owned<ktag_domain_store, ktag_domain_store_destroy> store(ktag_domain_store_create(&config), ktag_domain_store_destroy);
    require(bool(store));
    auto cc = header<ktag_domain_cache_config>();
    cc.authority_lookup_on_miss = in.byte() & 1;
    owned<ktag_domain_cache, ktag_domain_cache_destroy> cache(ktag_domain_cache_create(store.get(), &cc), ktag_domain_cache_destroy);
    require(bool(cache));
    ktag_ip_address address{};
    address.version = (in.byte() & 1) ? 4 : 6;
    address.bytes[0] = 10;
    uint64_t version = 0;
    // Deliberately overflow the journal before sync to exercise snapshot recovery.
    for (unsigned i = 0; i < 8; ++i) {
        address.bytes[3] = i % 4;
        require(ktag_domain_store_put(store.get(), &address, "fuzz.example", 100 + i, &version) == KTAG_SUCCESS);
    }
    require(ktag_domain_cache_sync(cache.get()) == KTAG_SUCCESS);
    char domain[KTAG_DOMAIN_NAME_MAX_LENGTH + 1]{};
    uint32_t needed = 0;
    require(ktag_domain_cache_lookup(cache.get(), &address, 1, domain, sizeof(domain), &needed) == KTAG_SUCCESS);
    require(std::strcmp(domain, "fuzz.example") == 0);
    (void)ktag_domain_cache_lookup(cache.get(), &address, 1, domain, in.byte() % 4, &needed);
    std::string candidate = in.text(280);
    (void)ktag_domain_store_put(store.get(), &address, candidate.c_str(), 1000, &version);
    (void)ktag_domain_store_delete(store.get(), &address, &version);
    (void)ktag_domain_cache_lookup(cache.get(), &address, 1001, domain, sizeof(domain), &needed);
    require(ktag_domain_cache_sync(cache.get()) == KTAG_SUCCESS);
    uint32_t deleted = 0;
    require(ktag_domain_store_expire(store.get(), 2000, &deleted) == KTAG_SUCCESS);
    require(ktag_domain_cache_sync(cache.get()) == KTAG_SUCCESS);
    auto stats = header<ktag_domain_store_stats>();
    auto cached = header<ktag_domain_cache_stats>();
    require(ktag_domain_store_get_stats(store.get(), &stats) == KTAG_SUCCESS);
    require(ktag_domain_cache_get_stats(cache.get(), &cached) == KTAG_SUCCESS);
    require(ktag_domain_cache_get_applied_version(cache.get()) == ktag_domain_store_get_version(store.get()));
    address.version = 0;
    require(ktag_domain_store_put(store.get(), &address, "bad", 0, nullptr) != KTAG_SUCCESS);
    (void)ktag_domain_store_get_stats(nullptr, &stats);
    (void)ktag_domain_cache_get_stats(nullptr, &cached);
    (void)ktag_domain_cache_sync(nullptr);
    (void)ktag_domain_cache_lookup(nullptr, &address, 0, domain, sizeof(domain), &needed);
    (void)ktag_domain_store_expire(nullptr, 0, &deleted);
    // Exercise the documented store-before-cache destruction order.
    store.reset();
    require(ktag_domain_cache_sync(cache.get()) == KTAG_SUCCESS);
}

void capture(input in) {
    auto bytes = frame(in, 0, (in.byte() & 1) != 0);
    auto packet = header<ktag_packet>();
    ktag_packet_init(&packet);
    packet.data = bytes.data();
    packet.captured_length = packet.original_length = static_cast<uint32_t>(bytes.size());
    packet.link_type = KTAG_CAPTURE_LINKTYPE_ETHERNET;
    auto key = header<ktag_flow_key>();
    if (ktag_packet_get_flow_key(&packet, &key) == KTAG_SUCCESS) {
        (void)ktag_flow_hash(&key, in.number());
        require(ktag_flow_select_worker(&key, 4, 0) < 4);
        require(ktag_flow_select_worker(&key, 0, 0) == KTAG_WORKER_INDEX_INVALID);
    }
    if (!bytes.empty()) {
        require(ktag_packet_make_owned(&packet) == KTAG_SUCCESS);
        require(ktag_packet_is_owned(&packet) != 0);
        ktag_packet copy = packet;
        require(ktag_packet_retain(&copy) == KTAG_SUCCESS);
        ktag_packet_release(&packet);
        require(copy.captured_length == bytes.size());
        require(std::memcmp(copy.data, bytes.data(), bytes.size()) == 0);
        ktag_packet_release(&copy);
    }
    ktag_packet_release(&packet);
    char path[] = "/tmp/ktag-fuzz-pcap-XXXXXX";
    const int fd = mkstemp(path);
    require(fd >= 0);
    FILE *file = fdopen(fd, "wb");
    require(file != nullptr);
    const uint32_t global[] = {0xa1b2c3d4U, 0x00040002U, 0, 0, 65535, 1};
    const uint32_t record[] = {1, 0, static_cast<uint32_t>(bytes.size()), static_cast<uint32_t>(bytes.size())};
    require(fwrite(global, sizeof(global), 1, file) == 1);
    require(fwrite(record, sizeof(record), 1, file) == 1);
    require(bytes.empty() || fwrite(bytes.data(), bytes.size(), 1, file) == 1);
    require(fclose(file) == 0);
    auto config = header<ktag_capture_config>();
    config.source_type = KTAG_CAPTURE_SOURCE_PCAP_FILE;
    config.source = path;
    config.packet_mode = (in.byte() & 1) ? KTAG_CAPTURE_PACKET_OWNED : KTAG_CAPTURE_PACKET_BORROWED;
    config.packet_buffer_capacity = 2;
    auto *context = ktag_capture_open(&config);
    require(context != nullptr);
    require(ktag_capture_get_link_type(context) == 1);
    require(ktag_capture_next(context, &packet) == KTAG_SUCCESS);
    require(packet.captured_length == bytes.size());
    ktag_packet_release(&packet);
    require(ktag_capture_next(context, &packet) == KTAG_STATUS_END_OF_STREAM);
    ktag_capture_interrupt(context);
    ktag_capture_close(context);
    // Keep an owned packet alive after capture close: the pool must defer deletion.
    config.packet_mode = KTAG_CAPTURE_PACKET_OWNED;
    config.packet_buffer_capacity = 1;
    context = ktag_capture_open(&config);
    require(context != nullptr);
    require(ktag_capture_next(context, &packet) == KTAG_SUCCESS);
    require(ktag_capture_next(context, &packet) == KTAG_ERROR_INVALID_STATE);
    auto another = header<ktag_packet>();
    ktag_packet_init(&another);
    require(ktag_capture_next(context, &another) == KTAG_ERROR_CAPACITY);
    ktag_packet copy = packet;
    require(ktag_packet_retain(&copy) == KTAG_SUCCESS);
    ktag_capture_close(context);
    require(copy.captured_length == bytes.size());
    if (!bytes.empty()) require(std::memcmp(copy.data, bytes.data(), bytes.size()) == 0);
    ktag_packet_release(&packet);
    ktag_packet_release(&copy);
    // Exercise independent configuration checks without touching any live NIC.
    for (unsigned field = 0; field < 8; ++field) {
        auto bad = config;
        switch (field) {
        case 0: bad.struct_size = 0; break;
        case 1: bad.api_version++; break;
        case 2: bad.source = ""; break;
        case 3: bad.source_type = static_cast<ktag_capture_source_type>(0); break;
        case 4: bad.packet_mode = static_cast<ktag_capture_packet_mode>(3); break;
        case 5: bad.snapshot_length = UINT32_MAX; break;
        case 6: bad.read_timeout_ms = UINT32_MAX; break;
        case 7: bad.live_buffer_size = UINT32_MAX; break;
        }
        require(ktag_capture_open(&bad) == nullptr);
    }
    require(ktag_packet_retain(&another) != KTAG_SUCCESS);
    (void)ktag_capture_get_link_type(nullptr);
    ktag_capture_interrupt(nullptr);
    ktag_capture_close(nullptr);
    require(unlink(path) == 0);
    config.api_version = KTAG_API_VERSION;
    require(ktag_capture_open(&config) == nullptr); // offline file no longer exists
    // Linux interface names cannot reach this length; exercise live-open failure
    // without opening a real device or changing its configuration.
    auto missing_interface = header<ktag_capture_config>();
    missing_interface.source_type = KTAG_CAPTURE_SOURCE_LIVE_INTERFACE;
    missing_interface.source = "ktag-fuzz-nonexistent-interface";
    missing_interface.snapshot_length = 64;
    missing_interface.read_timeout_ms = 1;
    missing_interface.live_buffer_size = 4096;
    require(ktag_capture_open(&missing_interface) == nullptr);
    config.api_version++;
    require(ktag_capture_open(&config) == nullptr);
    (void)ktag_capture_next(nullptr, &packet);
    (void)ktag_capture_get_last_error();
    (void)ktag_packet_make_owned(nullptr);
    (void)ktag_packet_retain(nullptr);
    (void)ktag_flow_hash(nullptr, 0);
    (void)ktag_flow_select_worker(nullptr, 1, 0);
    (void)KTAG_GetLibVersion();
    KTAGProVersion product{};
    require(KTAG_GetProductVersion(&product) == KTAG_STS_NO_ERR);
    (void)KTAG_GetProductVersion(nullptr);
    // Enumerate once; never start live capture or change an interface.
    static owned<ktag_capture_device_list, ktag_capture_device_list_destroy> devices(
        ktag_capture_list_devices(), ktag_capture_device_list_destroy);
    const uint32_t device_count = ktag_capture_device_list_get_count(devices.get());
    for (uint32_t i = 0; i < std::min(device_count, 8U); ++i) {
        (void)ktag_capture_device_list_get_name(devices.get(), i);
        (void)ktag_capture_device_list_get_description(devices.get(), i);
        const uint32_t v4 = ktag_capture_device_list_get_ipv4_count(devices.get(), i);
        const uint32_t v6 = ktag_capture_device_list_get_ipv6_count(devices.get(), i);
        for (uint32_t j = 0; j < std::min(v4 + 1, 8U); ++j)
            (void)ktag_capture_device_list_get_ipv4(devices.get(), i, j);
        for (uint32_t j = 0; j < std::min(v6 + 1, 8U); ++j)
            (void)ktag_capture_device_list_get_ipv6(devices.get(), i, j);
    }
    (void)ktag_capture_device_list_get_name(devices.get(), device_count);
    (void)ktag_capture_device_list_get_description(nullptr, 0);
    (void)ktag_capture_device_list_get_ipv4_count(nullptr, 0);
    (void)ktag_capture_device_list_get_ipv6_count(nullptr, 0);
    (void)ktag_capture_device_list_get_ipv4(nullptr, 0, 0);
    (void)ktag_capture_device_list_get_ipv6(nullptr, 0, 0);
}
} // namespace fuzz
