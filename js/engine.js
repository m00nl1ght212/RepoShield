// Puente entre JavaScript y el motor WebAssembly (wasm/engine.wasm).
// Si WebAssembly no está disponible se usa una implementación equivalente en JS.

const BASE = 1024; // los primeros 1024 bytes son el histograma interno del módulo

export async function loadEngine(url) {
  try {
    const imports = { env: { log2: Math.log2 } };
    let instance;
    if (url instanceof Uint8Array) ({ instance } = await WebAssembly.instantiate(url, imports)); // Node (tools/check.mjs) pasa los bytes
    else if (WebAssembly.instantiateStreaming) {
      try {
        ({ instance } = await WebAssembly.instantiateStreaming(fetch(url), imports));
      } catch {
        instance = null; // p. ej. servidor sin MIME application/wasm
      }
    }
    if (!instance) {
      const bytes = await (await fetch(url)).arrayBuffer();
      ({ instance } = await WebAssembly.instantiate(bytes, imports));
    }
    return wasmEngine(instance.exports);
  } catch (err) {
    console.warn('WASM no disponible, usando motor JS:', err);
    return jsEngine();
  }
}

function wasmEngine(ex) {
  const mem = ex.memory;
  let current = { text: null, n: 0 };

  function ensure(bytes) {
    const need = Math.ceil((BASE + bytes) / 65536) - mem.buffer.byteLength / 65536;
    if (need > 0) mem.grow(need);
  }

  function load(text) {
    const n = text.length;
    // entrada (2n) + salida para líneas (4n) o tokens (hasta 16 * n/20)
    ensure(2 * n + 4 * n + 64);
    const u16 = new Uint16Array(mem.buffer, BASE, n);
    for (let i = 0; i < n; i++) u16[i] = text.charCodeAt(i);
    current = { text, n };
  }

  const outPtr = () => (BASE + 2 * current.n + 15) & ~15;

  return {
    kind: 'wasm',
    /** Entropía de Shannon (bits/carácter) de una cadena corta. */
    entropy(str) {
      const n = Math.min(str.length, 4096);
      ensure(2 * n);
      const u16 = new Uint16Array(mem.buffer, BASE, n);
      for (let i = 0; i < n; i++) u16[i] = str.charCodeAt(i);
      current = { text: null, n: 0 }; // la entrada anterior se ha sobrescrito
      return ex.entropy(BASE, n);
    },
    /** Índices de cada salto de línea del texto. */
    lineIndex(text) {
      if (current.text !== text) load(text);
      const out = outPtr();
      const count = ex.line_offsets(BASE, current.n, out);
      return new Int32Array(mem.buffer, out, count).slice();
    },
    /** Tramos con aspecto de secreto (alta entropía). */
    highEntropyTokens(text, minLen = 20, minEntropy = 4.0, max = 500) {
      if (current.text !== text) load(text);
      const out = outPtr();
      const count = ex.scan_tokens(BASE, current.n, out, max, minLen, minEntropy);
      const view = new DataView(mem.buffer, out, count * 16);
      const res = [];
      for (let i = 0; i < count; i++) {
        const start = view.getInt32(i * 16, true);
        const len = view.getInt32(i * 16 + 4, true);
        res.push({ start, len, entropy: view.getFloat64(i * 16 + 8, true), value: text.substr(start, len) });
      }
      return res;
    },
  };
}

function jsEngine() {
  const TOK = /[A-Za-z0-9+/=_.-]/;
  const entropy = (s) => {
    const m = new Map();
    for (const c of s) m.set(c, (m.get(c) || 0) + 1);
    let h = 0;
    for (const c of m.values()) { const p = c / s.length; h -= p * Math.log2(p); }
    return h;
  };
  return {
    kind: 'js',
    entropy,
    lineIndex(text) {
      const r = [];
      for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) r.push(i);
      return Int32Array.from(r);
    },
    highEntropyTokens(text, minLen = 20, minEntropy = 4.0, max = 500) {
      const res = [];
      let start = -1;
      for (let i = 0; i <= text.length && res.length < max; i++) {
        if (i < text.length && TOK.test(text[i])) { if (start < 0) start = i; continue; }
        if (start >= 0) {
          const len = i - start;
          if (len >= minLen && len <= 512) {
            const value = text.substr(start, len);
            const e = entropy(value);
            if (e >= minEntropy) res.push({ start, len, entropy: e, value });
          }
          start = -1;
        }
      }
      return res;
    },
  };
}

/** Convierte un índice de carácter en número de línea (1-based) por búsqueda binaria. */
export function lineOf(lineIdx, pos) {
  let lo = 0, hi = lineIdx.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (lineIdx[mid] < pos) lo = mid + 1; else hi = mid;
  }
  return lo + 1;
}
