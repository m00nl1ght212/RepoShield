#!/usr/bin/env python3
"""Compila wasm/engine.wat -> wasm/engine.wasm y ejecuta pruebas básicas.

Requisito: pip install wasmtime
Uso:       python3 tools/build_wasm.py
"""
import math
import pathlib
import struct
import sys

import wasmtime

ROOT = pathlib.Path(__file__).resolve().parent.parent
WAT = ROOT / "wasm" / "engine.wat"
WASM = ROOT / "wasm" / "engine.wasm"


def build() -> bytes:
    binary = wasmtime.wat2wasm(WAT.read_text(encoding="utf-8"))
    WASM.write_bytes(binary)
    print(f"OK  {WASM.relative_to(ROOT)}  ({len(binary)} bytes)")
    return binary


def selftest(binary: bytes) -> None:
    store = wasmtime.Store()
    module = wasmtime.Module(store.engine, binary)
    log2 = wasmtime.Func(
        store,
        wasmtime.FuncType([wasmtime.ValType.f64()], [wasmtime.ValType.f64()]),
        lambda x: math.log2(x),
    )
    inst = wasmtime.Instance(store, module, [log2])
    ex = inst.exports(store)
    mem = ex["memory"]

    def put(text: str, ptr: int = 1024) -> int:
        data = text.encode("utf-16-le")
        mem.write(store, data, ptr)
        return len(data) // 2

    # line_offsets
    text = "a\nbb\n\nccc"
    n = put(text)
    out = 4096
    count = ex["line_offsets"](store, 1024, n, out)
    offs = struct.unpack(f"<{count}i", mem.read(store, out, out + 4 * count))
    assert list(offs) == [i for i, c in enumerate(text) if c == "\n"], offs

    # entropy
    n = put("aaaa")
    assert ex["entropy"](store, 1024, n) == 0.0
    n = put("abcd")
    assert abs(ex["entropy"](store, 1024, n) - 2.0) < 1e-9

    # scan_tokens
    secret = "Xk9fP2qLzR7tW4mN8vB1cY6hJ3sD5gA0"
    text = f'const key = "{secret}";\nconst name = "aaaaaaaaaaaaaaaaaaaaaaaa";'
    n = put(text)
    out = 1024 + n * 2 + 64
    count = ex["scan_tokens"](store, 1024, n, out, 100, 20, 4.0)
    assert count == 1, count
    start, length, ent = struct.unpack("<iid", mem.read(store, out, out + 16))
    assert text[start:start + length] == secret, (start, length)
    assert ent > 4.5, ent

    # token al final del texto (sin delimitador final)
    n = put(secret)
    count = ex["scan_tokens"](store, 1024, n, 8192, 100, 20, 4.0)
    assert count == 1, count
    print("OK  pruebas del motor WASM")


if __name__ == "__main__":
    selftest(build())
    sys.exit(0)
