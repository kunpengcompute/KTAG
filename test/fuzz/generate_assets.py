"""Deterministic ONNX ArgMax/Softmax fixture, encoded from onnx.proto; stdlib only."""
from pathlib import Path
import argparse


def varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def integer(field, value):
    return varint(field << 3) + varint(value)


def blob(field, value):
    if isinstance(value, str):
        value = value.encode()
    return varint((field << 3) | 2) + varint(len(value)) + value


def tensor(name, dtype, width=None):
    shape = blob(1, blob(2, "N"))
    if width is not None:
        shape += blob(1, integer(1, width))
    return blob(1, name) + blob(2, blob(1, integer(1, dtype) + blob(2, shape)))


def attribute(name, value):
    return blob(1, name) + integer(3, value) + integer(20, 2)


def model_bytes():
    argmax = (blob(1, "x") + blob(2, "label") + blob(4, "ArgMax")
              + blob(5, attribute("axis", 1)) + blob(5, attribute("keepdims", 0)))
    softmax = (blob(1, "x") + blob(2, "probability") + blob(4, "Softmax")
               + blob(5, attribute("axis", 1)))
    graph = (blob(1, argmax) + blob(1, softmax) + blob(2, "ktag-fuzz-oracle")
             + blob(11, tensor("x", 1, 2)) + blob(12, tensor("label", 7))
             + blob(12, tensor("probability", 1, 2)))
    return integer(1, 8) + blob(7, graph) + blob(8, integer(2, 13))


def generate(output):
    output.mkdir(parents=True, exist_ok=True)
    model = model_bytes()
    (output / "fixture_model.h").write_text(
        "#pragma once\ninline constexpr unsigned char fixture_model[] = {\n"
        + ",".join(str(b) for b in model) + "\n};\n", encoding="utf-8")
    (output / "model.onnx").write_bytes(model)
    corpus = output / "corpus"
    corpus.mkdir(exist_ok=True)
    for group in range(7):
        for mode in range(32):
            (corpus / f"api-{group}-{mode:02}").write_bytes(
                bytes([group, mode, ((mode * 8) & 255) | (mode % 4), 0, 0, 0, 0, 0]))
    # Packet kind and transport must vary independently. The original diagonal
    # seeds routed TLS into UDP and QUIC into TCP, missing both deep parsers.
    for control in (1, 17):
        for kind in range(8):
            for transport in range(4):
                for variant in range(4):
                    mode = (variant << 6) | (kind << 3) | transport
                    (corpus / f"packet-{control}-{kind}-{transport}-{variant}").write_bytes(
                        bytes([5, control, mode, 0, 0, 0, 0, 0]))
    for control in (0x21, 0x41, 0x61):
        for mode in (0, 25, 42):
            (corpus / f"link-{control}-{mode}").write_bytes(bytes([5, control, mode, 0, 1, 0, 0, 0]))
    for variant in range(64):
        (corpus / f"contract-{variant:02}").write_bytes(bytes([4, variant, 3, 1, 2, 3, 4, 5]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    generate(parser.parse_args().output)
