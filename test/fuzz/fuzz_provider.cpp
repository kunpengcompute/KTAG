#include "fuzz_support.h"

namespace fuzz {
namespace {
struct state { uint8_t failure; uint32_t creates = 0, destroys = 0; };
ktag_status create(const ktag_feature_provider_config *c, void **out) {
    *out = c->user_data;
    return static_cast<state *>(*out)->failure == 1 ? KTAG_ERROR_INTERNAL : KTAG_SUCCESS;
}
void destroy(void *) {}
ktag_status flow_create(void *p, const ktag_flow_view *, void **out) {
    auto &s = *static_cast<state *>(p);
    if (s.failure == 2) return KTAG_ERROR_INTERNAL;
    *out = new uint32_t(0);
    ++s.creates;
    return KTAG_SUCCESS;
}
void flow_destroy(void *p, void *flow) {
    ++static_cast<state *>(p)->destroys;
    delete static_cast<uint32_t *>(flow);
}
ktag_status on_packet(void *p, void *s, const ktag_packet_view *packet, const ktag_flow_view *flow) {
    ++*static_cast<uint32_t *>(s);
    uint32_t n = 0, h = 0, payload = 0;
    require(ktag_packet_view_get_data(packet, &n) != nullptr);
    (void)ktag_packet_view_get_payload(packet, &payload);
    ktag_timestamp time{};
    require(ktag_packet_view_get_timestamp(packet, &time) == KTAG_SUCCESS);
    auto transport = header<ktag_packet_transport_view>();
    require(ktag_packet_view_get_transport(packet, &transport) == KTAG_SUCCESS);
    require(ktag_packet_view_get_capture_lengths(packet, &n, &h, &payload) == KTAG_SUCCESS);
    require(h <= n);
    auto key = header<ktag_flow_key>();
    require(ktag_flow_view_get_flow_key(flow, &key) == KTAG_SUCCESS);
    (void)ktag_flow_view_get_flow_id(flow);
    for (auto direction : {KTAG_DIRECTION_FORWARD, KTAG_DIRECTION_REVERSE}) {
        ktag_ip_address address{}; uint16_t port = 0;
        require(ktag_flow_view_get_endpoint(flow, direction, &address, &port) == KTAG_SUCCESS);
        (void)ktag_flow_view_get_packet_count(flow, direction);
        (void)ktag_flow_view_get_total_bytes(flow, direction);
        (void)ktag_flow_view_get_domain(flow, direction);
    }
    transport.struct_size = 0;
    require(ktag_packet_view_get_transport(packet, &transport) != KTAG_SUCCESS);
    return static_cast<state *>(p)->failure == 3 ? KTAG_ERROR_INTERNAL : KTAG_SUCCESS;
}
ktag_status finish(void *p, void *s, const ktag_flow_view *, ktag_feature_output *out) {
    const float values[] = {float(*static_cast<uint32_t *>(s)), 1};
    require(ktag_feature_output_set(out, "fuzz.vector", values, 2) == KTAG_SUCCESS);
    require(ktag_feature_output_set(out, "missing", values, 2) != KTAG_SUCCESS);
    require(ktag_feature_output_set(out, "fuzz.vector", values, 1) != KTAG_SUCCESS);
    if (ktag_feature_output_annotations_enabled(out)) {
        require(ktag_feature_output_set_annotation(out, "fuzz.note", "callback") == KTAG_SUCCESS);
        (void)ktag_feature_output_set_annotation(out, "", "invalid");
    }
    return static_cast<state *>(p)->failure == 4 ? KTAG_ERROR_INTERNAL : KTAG_SUCCESS;
}
} // namespace

void providers(input in) {
    state counters{uint8_t(in.byte() % 5)};
    auto d = descriptor("fuzz.vector");
    auto r = header<ktag_feature_provider_registration>();
    r.provider_id = d.provider_id; r.provider_version = 1;
    r.features = &d; r.feature_count = 1; r.user_data = &counters;
    r.callbacks = header<ktag_feature_callbacks>();
    r.callbacks.provider_create = create; r.callbacks.provider_destroy = destroy;
    r.callbacks.flow_create = flow_create; r.callbacks.flow_destroy = flow_destroy;
    r.callbacks.on_packet = on_packet; r.callbacks.flow_finish = finish;
    r.callback_error_policy = (in.byte() & 1) ? KTAG_FEATURE_CALLBACK_ERROR_FAIL_FLOW : KTAG_FEATURE_CALLBACK_ERROR_FILL_ZERO;
    registry_ptr registry(ktag_feature_registry_create(), ktag_feature_registry_destroy);
    require(bool(registry));
    require(ktag_feature_registry_register(registry.get(), &r, 0) == KTAG_SUCCESS);
    require(ktag_feature_registry_register(registry.get(), &r, 0) != KTAG_SUCCESS);
    require(ktag_feature_registry_register(registry.get(), &r, KTAG_FEATURE_REGISTER_REPLACE) == KTAG_SUCCESS);
    require(ktag_feature_registry_get_provider_count(registry.get()) == 1);
    auto invalid = r; invalid.callbacks.flow_finish = nullptr;
    require(ktag_feature_registry_register(registry.get(), &invalid, 0) != KTAG_SUCCESS);
    schema_ptr schema(ktag_feature_schema_create("fuzz.callbacks", 1), ktag_feature_schema_destroy);
    require(bool(schema));
    require(ktag_feature_schema_add_registered(schema.get(), registry.get(), "fuzz.vector") == KTAG_SUCCESS);
    require(ktag_feature_schema_add_registered(schema.get(), registry.get(), "missing") != KTAG_SUCCESS);
    require(ktag_feature_schema_freeze(schema.get()) == KTAG_SUCCESS);
    {
        auto config = header<ktag_feature_config>();
        config.schema = schema.get(); config.registry = registry.get();
        config.flow_capacity = 2; config.collect_annotations = 1;
        config.udp_packet_limit = 2;
        context_ptr context(ktag_feature_create(&config), ktag_feature_destroy);
        if (context) {
            batch_ptr batch(ktag_feature_batch_create(schema.get(), 0), ktag_feature_batch_destroy);
            require(bool(batch));
            for (unsigned i = 0; i < 4; ++i) {
                auto copy = in; auto data = frame(copy, i);
                auto packet = header<ktag_packet>();
                packet.data = data.data(); packet.captured_length = packet.original_length = uint32_t(data.size());
                packet.link_type = 1; packet.sequence = i + 1; packet.timestamp = {1, int32_t(i)};
                (void)ktag_feature_process_packet(context.get(), &packet, batch.get());
                inspect_batch(batch.get());
            }
            (void)ktag_feature_flush(context.get(), batch.get());
            inspect_batch(batch.get());
        } else require(counters.failure == 1);
    }
    require(counters.creates == counters.destroys);
    require(ktag_feature_registry_unregister(registry.get(), r.provider_id) == KTAG_SUCCESS);
    require(ktag_feature_registry_unregister(registry.get(), r.provider_id) != KTAG_SUCCESS);
    (void)ktag_feature_registry_get_provider_count(nullptr);
    uint32_t length = 0; ktag_timestamp time{};
    auto transport = header<ktag_packet_transport_view>();
    auto key = header<ktag_flow_key>(); ktag_ip_address address{}; uint16_t port = 0;
    (void)ktag_packet_view_get_data(nullptr, &length);
    (void)ktag_packet_view_get_payload(nullptr, &length);
    (void)ktag_packet_view_get_timestamp(nullptr, &time);
    (void)ktag_packet_view_get_transport(nullptr, &transport);
    (void)ktag_packet_view_get_capture_lengths(nullptr, &length, &length, &length);
    (void)ktag_flow_view_get_flow_id(nullptr);
    (void)ktag_flow_view_get_flow_key(nullptr, &key);
    (void)ktag_flow_view_get_endpoint(nullptr, KTAG_DIRECTION_FORWARD, &address, &port);
    (void)ktag_flow_view_get_packet_count(nullptr, KTAG_DIRECTION_FORWARD);
    (void)ktag_flow_view_get_total_bytes(nullptr, KTAG_DIRECTION_FORWARD);
    (void)ktag_flow_view_get_domain(nullptr, KTAG_DIRECTION_FORWARD);
    (void)ktag_feature_output_set(nullptr, "fuzz.vector", nullptr, 0);
    (void)ktag_feature_output_annotations_enabled(nullptr);
    (void)ktag_feature_output_set_annotation(nullptr, "fuzz.note", "x");
}
} // namespace fuzz
