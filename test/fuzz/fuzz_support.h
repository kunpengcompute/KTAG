#pragma once

#include "ktag_capture.h"
#include "ktag_core.h"
#include "ktag_feature_plugin.h"
#include "ktag_inference.h"
#include "ktag_traffic_features.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace fuzz {
inline void require(bool condition) {
    if (!condition) std::abort();
}
template<class T> T header() {
    T value{};
    value.struct_size = sizeof(T);
    value.api_version = KTAG_API_VERSION;
    return value;
}
struct input {
    const uint8_t *data;
    size_t size;
    uint8_t byte() {
        if (!size) return 0;
        --size;
        return *data++;
    }
    uint32_t number() {
        uint32_t v = 0;
        for (unsigned i = 0; i < 4; ++i) v = (v << 8U) | byte();
        return v;
    }
    std::string text(size_t limit = 256) {
        const size_t n = std::min(size, limit);
        std::string v(reinterpret_cast<const char *>(data), n);
        data += n;
        size -= n;
        return v;
    }
};
template<class T, void (*Destroy)(T *)>
using owned = std::unique_ptr<T, decltype(Destroy)>;
using schema_ptr = owned<ktag_feature_schema, ktag_feature_schema_destroy>;
using batch_ptr = owned<ktag_feature_batch, ktag_feature_batch_destroy>;
using registry_ptr = owned<ktag_feature_registry, ktag_feature_registry_destroy>;
using context_ptr = owned<ktag_feature_context, ktag_feature_destroy>;

inline ktag_feature_descriptor descriptor(const char *id, uint32_t width = 2) {
    auto v = header<ktag_feature_descriptor>();
    v.feature_id = id;
    v.display_name = id;
    v.provider_id = "fuzz.provider";
    v.provider_version = 1;
    v.value_type = KTAG_FEATURE_FLOAT32;
    v.dimension = width;
    return v;
}
inline schema_ptr small_schema(bool packet_counts = false) {
    schema_ptr s(ktag_feature_schema_create("fuzz.inference", 1), ktag_feature_schema_destroy);
    require(bool(s));
    auto d = descriptor("fuzz.vector");
    require(ktag_feature_schema_add(s.get(), &d) == KTAG_SUCCESS);
    if (packet_counts) {
        for (const char *id : {"traffic.send.packet_count", "traffic.receive.packet_count"}) {
            d = descriptor(id, 1);
            require(ktag_feature_schema_add(s.get(), &d) == KTAG_SUCCESS);
        }
    }
    require(ktag_feature_schema_freeze(s.get()) == KTAG_SUCCESS);
    return s;
}
inline void inspect_batch(ktag_feature_batch *batch) {
    const auto n = ktag_feature_batch_get_count(batch);
    const auto width = ktag_feature_batch_get_value_count(batch);
    const auto hash = ktag_feature_batch_get_schema_hash(batch);
    for (uint32_t i = 0; i < n; ++i) {
        auto record = header<ktag_feature_record>();
        require(ktag_feature_batch_get_record(batch, i, &record) == KTAG_SUCCESS);
        require(record.value_count == width && record.schema_hash == hash);
        require(record.values != nullptr);
        auto details = header<ktag_feature_record_details>();
        require(ktag_feature_batch_get_record_details(batch, i, &details) == KTAG_SUCCESS);
        require(details.metadata.flow_id == record.metadata.flow_id);
        const char *annotation = nullptr;
        (void)ktag_feature_batch_get_annotation(batch, i, KTAG_TRAFFIC_RAWBOW_ANNOTATION, &annotation);
        (void)ktag_feature_batch_get_annotation(batch, i, "fuzz.note", &annotation);
    }
    auto bad = header<ktag_feature_record>();
    require(ktag_feature_batch_get_record(batch, n, &bad) != KTAG_SUCCESS);
}

void schema_batch(input in);
void domains(input in);
void capture(input in);
void providers(input in);
void inference(input in);
void packets(input in);
void plugins(input in);
void initialize_packets();
std::vector<uint8_t> frame(input &in, unsigned index, bool structured = true);
} // namespace fuzz
