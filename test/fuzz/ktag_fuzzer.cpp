#include "fuzz_support.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    // Load instrumented DSOs before libFuzzer sizes its counter tables.
    fuzz::initialize_packets();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || !size) return 0;
    fuzz::input in{data, size};
    switch (in.byte() % 7) {
    case 0: fuzz::schema_batch(in); break;
    case 1: fuzz::domains(in); break;
    case 2: fuzz::capture(in); break;
    case 3: fuzz::providers(in); break;
    case 4: fuzz::inference(in); break;
    case 5: fuzz::packets(in); break;
    case 6: fuzz::plugins(in); break;
    }
    return 0;
}
