#include "fuzz_support.h"
#include "fixture_model.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <limits>
#include <unistd.h>

namespace fuzz {
namespace {
struct model_fixture {
    schema_ptr schema = small_schema(true);
    std::filesystem::path directory;
    owned<ktag_inference_context, ktag_inference_destroy> context{nullptr, ktag_inference_destroy};
    owned<ktag_inference_context, ktag_inference_destroy> filtered{nullptr, ktag_inference_destroy};
    owned<ktag_inference_context, ktag_inference_destroy> zero_filled{nullptr, ktag_inference_destroy};
    model_fixture() {
        char path[] = "/tmp/ktag-fuzz-model-XXXXXX";
        require(mkdtemp(path) != nullptr);
        directory = path;
        {
            std::ofstream model(directory / "model.onnx", std::ios::binary);
            model.write(reinterpret_cast<const char *>(fixture_model), sizeof(fixture_model));
            require(bool(model));
            std::ofstream invalid(directory / "invalid.onnx", std::ios::binary);
            invalid << "invalid ONNX fixture";
            require(bool(invalid));
        }
        write_contract(0);
        auto c = header<ktag_inference_config>();
        const std::string path_string = directory.string();
        c.model_package_path = path_string.c_str(); c.feature_schema = schema.get();
        c.intra_op_threads = c.inter_op_threads = 1;
        context.reset(ktag_inference_create(&c));
        if (!context) {
            std::fprintf(stderr, "Fuzz ONNX fixture: %s\n", ktag_inference_get_last_error());
            std::abort();
        }
        write_contract(50);
        filtered.reset(ktag_inference_create(&c));
        require(bool(filtered));
        write_contract(14);
        zero_filled.reset(ktag_inference_create(&c));
        require(bool(zero_filled));
        write_contract(0);
    }
    void write_contract(unsigned variant) {
        std::ostringstream hash;
        hash << "0x" << std::hex << (ktag_feature_schema_get_hash(schema.get()) + (variant == 1));
        std::string hash_value = "\"" + hash.str() + "\"";
        std::string features = "[\"fuzz.vector\"]", scaler_features = features;
        std::string model_path = "\"model.onnx\"", scaler_path = "\"scaler.json\"";
        std::string mean = "[0,0]", scale = "[1,1]", policy = "reject";
        std::string minimum = "0", counts = "", log_level = "WARNING", name = "fuzz-oracle";
        std::string scaler_hash = hash_value;
        switch (variant) {
        case 2: features = "[\"missing\"]"; break;
        case 3: model_path = "\"../escape.onnx\""; break;
        case 4: policy = "invalid"; break;
        case 5: scale = "[0,1]"; break;
        case 7: features = "{}"; break;
        case 8: features = "[]"; break;
        case 9: features = "[\"\"]"; break;
        case 10: features = "[\"fuzz.vector\",\"fuzz.vector\"]"; break;
        case 11: features = "[{}]"; break;
        case 12: features = "[{\"feature_id\":\"fuzz.vector\",\"dimension\":3}]"; break;
        case 13: features = "[{\"feature_id\":\"fuzz.vector\",\"dimension\":\"bad\"}]"; break;
        case 14:
            features = "[{\"feature_id\":\"missing\",\"dimension\":2}]";
            scaler_features = "[\"missing\"]"; policy = "zero"; break;
        case 15: features = "[\"missing\"]"; policy = "zero"; break;
        case 16:
            features = "[{\"feature_id\":\"missing\",\"dimension\":4294967295},{\"feature_id\":\"fuzz.vector\"}]";
            policy = "zero"; break;
        case 17: minimum = "3"; counts = ",\"packet_count_features\":[\"fuzz.vector\"]"; break;
        case 18: minimum = "3"; counts = ",\"packet_count_features\":[]"; break;
        case 19: minimum = "\"bad\""; break;
        case 20: log_level = "invalid"; break;
        case 21: name = ""; break;
        case 22: hash_value = "\"-1\""; break;
        case 23: hash_value = "\"0x\""; break;
        case 24: hash_value = "\"12tail\""; break;
        case 25: hash_value = "\"184467440737095516160\""; break;
        case 26: scaler_features = "[\"wrong.order\"]"; break;
        case 27: scaler_hash = "\"1\""; break;
        case 28: mean = "[0]"; break;
        case 29: mean = "{}"; break;
        case 30: scale = "[\"bad\",1]"; break;
        case 31: mean = "[.nan,0]"; break;
        case 32: scale = "[1e-12,1]"; break;
        case 33: model_path = "\"missing.onnx\""; break;
        case 34: model_path = "\"/outside.onnx\""; break;
        case 35: model_path = "[]"; break;
        case 36: scaler_path = "[]"; break;
        case 37: scaler_path = "\"missing.json\""; break;
        case 38: features = "[{\"feature_id\":\"fuzz.vector\",\"dimension\":2}]"; break;
        case 39: log_level = "ERROR"; break;
        case 40: log_level = "INFO"; break;
        case 41: log_level = "FATAL"; break;
        case 42: minimum = "3"; counts = ",\"packet_count_features\":{}"; break;
        case 43: hash_value = "[]"; break;
        case 44: scaler_features = "{}"; break;
        case 45: scale = "{}"; break;
        case 46: scale = "[1]"; break;
        case 47: minimum = "3"; counts = ",\"packet_count_features\":[{}]"; break;
        case 48: minimum = "3"; counts = ",\"packet_count_features\":[\"\"]"; break;
        case 49: model_path = "\"\""; break;
        case 50: minimum = "3"; break; // default packet-count feature IDs
        case 51: minimum = "3"; counts = ",\"packet_count_features\":[\"traffic.send.packet_count\",\"traffic.send.packet_count\"]"; break;
        case 52: minimum = "3"; counts = ",\"packet_count_features\":[\"unknown.count\"]"; break;
        case 53: minimum = "3"; counts = ",\"packet_count_features\":[\"traffic.send.packet_count\",\"traffic.receive.packet_count\"]"; break;
        case 54: minimum = "3"; counts = ",\"packet_count_features\":[\"traffic.send.packet_count\"]"; break;
        case 55: model_path = "\"invalid.onnx\""; break;
        default: break;
        }
        std::ofstream manifest(directory / "manifest.json");
        manifest << "{\"model_name\":\"" << name << "\",\"model_version\":\"1\",\"schema_hash\":"
                 << hash_value << ",\"input_features\":" << features
                 << ",\"onnx_log_level\":\"" << log_level << "\",\"model\":" << model_path
                 << ",\"preprocessing\":{\"minimum_total_packets\":" << minimum
                 << ",\"missing_value_policy\":\"" << policy << "\",\"scaler\":" << scaler_path << counts << "}}";
        std::ofstream scaler(directory / "scaler.json");
        scaler << "{\"schema_hash\":" << scaler_hash << ",\"input_features\":" << scaler_features
               << ",\"mean\":" << mean << ",\"scale\":" << scale << "}";
        require(bool(manifest) && bool(scaler));
    }
    ~model_fixture() {
        zero_filled.reset(); filtered.reset();
        context.reset();
        std::error_code ignored;
        std::filesystem::remove_all(directory, ignored);
    }
};
model_fixture &fixture() { static model_fixture value; return value; }
} // namespace

void inference(input in) {
    auto &f = fixture();
    batch_ptr batch(ktag_feature_batch_create(f.schema.get(), 0), ktag_feature_batch_destroy);
    owned<ktag_prediction_batch, ktag_prediction_batch_destroy> predictions(
        ktag_prediction_batch_create(0), ktag_prediction_batch_destroy);
    require(bool(batch) && bool(predictions));
    require(ktag_prediction_batch_reserve(predictions.get(), 8) == KTAG_SUCCESS);
    auto validation = header<ktag_model_package_validation>();
    const std::string path = f.directory.string();
    // Session is immutable; vary manifest/scaler only through the preflight API.
    const unsigned variant = in.byte() % 64;
    f.write_contract(variant);
    if (variant == 6) {
        std::ofstream manifest(f.directory / "manifest.json");
        manifest << in.text(256);
    }
    const auto status = ktag_inference_validate_model_package(path.c_str(), f.schema.get(), &validation);
    const bool valid = variant == 0 || variant == 14 || (variant >= 38 && variant <= 41)
        || variant == 50 || variant == 53 || variant == 54 || variant >= 55;
    if (valid) require(status == KTAG_SUCCESS);
    else if (variant != 6) require(status != KTAG_SUCCESS);
    if (variant == 55) {
        auto invalid = header<ktag_inference_config>();
        invalid.feature_schema = f.schema.get(); invalid.model_package_path = path.c_str();
        invalid.intra_op_threads = invalid.inter_op_threads = 1;
        require(ktag_inference_create(&invalid) == nullptr);
    }
    f.write_contract(0);
    require(ktag_inference_get_schema_hash(f.context.get()) == ktag_feature_schema_get_hash(f.schema.get()));
    require(ktag_inference_get_input_value_count(f.context.get()) == 2);
    require(std::strcmp(ktag_inference_get_model_name(f.context.get()), "fuzz-oracle") == 0);
    std::vector<int64_t> expected;
    const unsigned n = in.byte() % 9;
    for (unsigned i = 0; i < n; ++i) {
        const float values[] = {float(static_cast<int8_t>(in.byte())), float(static_cast<int8_t>(in.byte())),
                                (i & 1) ? 0.0F : 2.0F, (i & 1) ? 0.0F : 2.0F};
        auto metadata = header<ktag_feature_record_metadata>(); metadata.flow_id = i + 1;
        require(ktag_feature_batch_append(batch.get(), &metadata, values, 4) == KTAG_SUCCESS);
        expected.push_back(values[1] > values[0] ? 1 : 0);
    }
    require(ktag_inference_predict(f.context.get(), batch.get(), predictions.get()) == KTAG_SUCCESS);
    require(ktag_prediction_batch_get_count(predictions.get()) == n);
    for (unsigned i = 0; i < n; ++i) {
        auto record = header<ktag_prediction_record>();
        require(ktag_prediction_batch_get_record(predictions.get(), i, &record) == KTAG_SUCCESS);
        require(record.label == expected[i]);
        require(record.source_record_index == i && record.metadata.flow_id == i + 1);
        require(record.confidence >= 0.5F && record.confidence <= 1.0F);
    }
    auto record = header<ktag_prediction_record>();
    require(ktag_prediction_batch_get_record(predictions.get(), n, &record) != KTAG_SUCCESS);
    require(ktag_inference_predict(f.filtered.get(), batch.get(), predictions.get()) == KTAG_SUCCESS);
    require(ktag_prediction_batch_get_count(predictions.get()) == (n + 1) / 2);
    for (unsigned i = 0; i < (n + 1) / 2; ++i) {
        require(ktag_prediction_batch_get_record(predictions.get(), i, &record) == KTAG_SUCCESS);
        require(record.source_record_index == i * 2 && record.label == expected[i * 2]);
    }
    require(ktag_inference_predict(f.zero_filled.get(), batch.get(), predictions.get()) == KTAG_SUCCESS);
    require(ktag_prediction_batch_get_count(predictions.get()) == n);
    for (unsigned i = 0; i < n; ++i) {
        require(ktag_prediction_batch_get_record(predictions.get(), i, &record) == KTAG_SUCCESS);
        require(record.label == 0 && record.confidence == 0.5F);
    }
    ktag_prediction_batch_clear(predictions.get());
    require(ktag_prediction_batch_get_count(predictions.get()) == 0);
    auto bad_config = header<ktag_inference_config>();
    bad_config.model_package_path = path.c_str(); bad_config.feature_schema = f.schema.get();
    bad_config.api_version++;
    require(ktag_inference_create(&bad_config) == nullptr);
    bad_config.api_version = KTAG_API_VERSION; bad_config.struct_size = 0;
    require(ktag_inference_create(&bad_config) == nullptr);
    validation.struct_size = 0;
    require(ktag_inference_validate_model_package(path.c_str(), f.schema.get(), &validation) != KTAG_SUCCESS);
    validation = header<ktag_model_package_validation>();
    require(ktag_inference_validate_model_package("", f.schema.get(), &validation) != KTAG_SUCCESS);
    // Valid storage with a different schema hash, and valid storage containing NaN.
    schema_ptr wrong(ktag_feature_schema_create("fuzz.wrong", 1), ktag_feature_schema_destroy);
    auto field = descriptor("fuzz.vector");
    require(bool(wrong) && ktag_feature_schema_add(wrong.get(), &field) == KTAG_SUCCESS);
    require(ktag_feature_schema_freeze(wrong.get()) == KTAG_SUCCESS);
    batch_ptr wrong_batch(ktag_feature_batch_create(wrong.get(), 0), ktag_feature_batch_destroy);
    require(bool(wrong_batch));
    require(ktag_inference_predict(f.context.get(), wrong_batch.get(), predictions.get()) == KTAG_ERROR_SCHEMA_MISMATCH);
    ktag_feature_batch_clear(batch.get());
    auto metadata = header<ktag_feature_record_metadata>();
    const float nonfinite[] = {std::numeric_limits<float>::quiet_NaN(), 0, 2, 2};
    require(ktag_feature_batch_append(batch.get(), &metadata, nonfinite, 4) == KTAG_SUCCESS);
    require(ktag_inference_predict(f.context.get(), batch.get(), predictions.get()) == KTAG_ERROR_INVALID_ARGUMENT);
    ktag_feature_batch_clear(batch.get());
    const float bad_count[] = {0, 0, std::numeric_limits<float>::infinity(), 2};
    require(ktag_feature_batch_append(batch.get(), &metadata, bad_count, 4) == KTAG_SUCCESS);
    require(ktag_inference_predict(f.filtered.get(), batch.get(), predictions.get()) == KTAG_ERROR_SCHEMA_MISMATCH);
    (void)ktag_inference_predict(nullptr, batch.get(), predictions.get());
    (void)ktag_inference_predict(f.context.get(), nullptr, predictions.get());
    (void)ktag_inference_predict(f.context.get(), batch.get(), nullptr);
    (void)ktag_inference_validate_model_package(nullptr, f.schema.get(), &validation);
    (void)ktag_inference_get_schema_hash(nullptr);
    (void)ktag_inference_get_input_value_count(nullptr);
    (void)ktag_inference_get_model_name(nullptr);
    (void)ktag_inference_create(nullptr);
    (void)ktag_inference_get_last_error();
    (void)ktag_prediction_batch_reserve(nullptr, 1);
    (void)ktag_prediction_batch_get_count(nullptr);
    ktag_prediction_batch_clear(nullptr);
    ktag_prediction_batch_destroy(nullptr);
    ktag_inference_destroy(nullptr);
}
} // namespace fuzz
