#include "fuzz_support.h"
#include "fixture_model.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace fuzz {
namespace {
struct model_fixture {
    schema_ptr schema = small_schema();
    std::filesystem::path directory;
    owned<ktag_inference_context, ktag_inference_destroy> context{nullptr, ktag_inference_destroy};
    model_fixture() {
        char path[] = "/tmp/ktag-fuzz-model-XXXXXX";
        require(mkdtemp(path) != nullptr);
        directory = path;
        {
            std::ofstream model(directory / "model.onnx", std::ios::binary);
            model.write(reinterpret_cast<const char *>(fixture_model), sizeof(fixture_model));
            require(bool(model));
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
    }
    void write_contract(unsigned variant) {
        std::ostringstream hash;
        hash << "0x" << std::hex << (ktag_feature_schema_get_hash(schema.get()) + (variant == 1));
        const char *features = variant == 2 ? "[\"missing\"]" : "[\"fuzz.vector\"]";
        std::ofstream manifest(directory / "manifest.json");
        manifest << "{\"model_name\":\"fuzz-oracle\",\"model_version\":\"1\",\"schema_hash\":\""
                 << hash.str() << "\",\"input_features\":" << features
                 << ",\"model\":\"" << (variant == 3 ? "../escape.onnx" : "model.onnx")
                 << "\",\"preprocessing\":{\"minimum_total_packets\":0,\"missing_value_policy\":\""
                 << (variant == 4 ? "invalid" : "reject") << "\",\"scaler\":\"scaler.json\"}}";
        std::ofstream scaler(directory / "scaler.json");
        scaler << "{\"schema_hash\":\"" << hash.str()
               << "\",\"input_features\":[\"fuzz.vector\"],\"mean\":[0,0],\"scale\":"
               << (variant == 5 ? "[0,1]" : "[1,1]") << "}";
        require(bool(manifest) && bool(scaler));
    }
    ~model_fixture() {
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
    const unsigned variant = in.byte() % 7;
    f.write_contract(variant);
    if (variant == 6) {
        std::ofstream manifest(f.directory / "manifest.json");
        manifest << in.text(256);
    }
    const auto status = ktag_inference_validate_model_package(path.c_str(), f.schema.get(), &validation);
    if (variant == 0) require(status == KTAG_SUCCESS);
    else if (variant < 6) require(status != KTAG_SUCCESS);
    f.write_contract(0);
    require(ktag_inference_get_schema_hash(f.context.get()) == ktag_feature_schema_get_hash(f.schema.get()));
    require(ktag_inference_get_input_value_count(f.context.get()) == 2);
    require(std::strcmp(ktag_inference_get_model_name(f.context.get()), "fuzz-oracle") == 0);
    std::vector<int64_t> expected;
    const unsigned n = in.byte() % 9;
    for (unsigned i = 0; i < n; ++i) {
        const float values[] = {float(static_cast<int8_t>(in.byte())), float(static_cast<int8_t>(in.byte()))};
        auto metadata = header<ktag_feature_record_metadata>(); metadata.flow_id = i + 1;
        require(ktag_feature_batch_append(batch.get(), &metadata, values, 2) == KTAG_SUCCESS);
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
    ktag_prediction_batch_clear(predictions.get());
    require(ktag_prediction_batch_get_count(predictions.get()) == 0);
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
