;; RepoShield — motor de análisis en WebAssembly
;;
;; Trabaja sobre texto codificado como unidades UTF-16 (igual que las cadenas
;; de JavaScript), de modo que los índices que devuelve coinciden exactamente
;; con los índices de String/RegExp en JS.
;;
;; Mapa de memoria:
;;   [0, 1024)      histograma de 256 contadores i32 (uso interno)
;;   [1024, ...)    zona libre que gestiona JS (entrada y salida)
;;
;; Exporta:
;;   line_offsets(ptr, n, out) -> count
;;       Escribe en `out` el índice (i32) de cada '\n'. Devuelve cuántos hay.
;;   entropy(ptr, n) -> f64
;;       Entropía de Shannon (bits por carácter) de n unidades UTF-16.
;;   scan_tokens(ptr, n, out, max, minLen, minEntropy) -> count
;;       Busca tramos de caracteres "de token" ([A-Za-z0-9+/=_.-]) con longitud
;;       >= minLen (y <= 512) y entropía >= minEntropy: candidatos a secretos.
;;       Escribe registros de 16 bytes: start i32, len i32, entropy f64.

(module
  (import "env" "log2" (func $log2 (param f64) (result f64)))
  (memory (export "memory") 2)

  (func $clear_hist
    (local $i i32)
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i) (i32.const 1024)))
        (i32.store (local.get $i) (i32.const 0))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br $l))))

  (func $entropy (export "entropy") (param $p i32) (param $n i32) (result f64)
    (local $i i32) (local $a i32) (local $c i32) (local $h f64) (local $pr f64)
    (if (i32.eqz (local.get $n)) (then (return (f64.const 0))))
    (call $clear_hist)
    (block $d
      (loop $l
        (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $a
          (i32.shl
            (i32.and
              (i32.load16_u (i32.add (local.get $p) (i32.shl (local.get $i) (i32.const 1))))
              (i32.const 255))
            (i32.const 2)))
        (i32.store (local.get $a) (i32.add (i32.load (local.get $a)) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (local.set $i (i32.const 0))
    (block $d2
      (loop $l2
        (br_if $d2 (i32.ge_u (local.get $i) (i32.const 1024)))
        (local.set $c (i32.load (local.get $i)))
        (if (local.get $c)
          (then
            (local.set $pr
              (f64.div (f64.convert_i32_u (local.get $c)) (f64.convert_i32_u (local.get $n))))
            (local.set $h
              (f64.sub (local.get $h) (f64.mul (local.get $pr) (call $log2 (local.get $pr)))))))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br $l2)))
    (local.get $h))

  ;; ¿Es un carácter que puede formar parte de un token/secreto?
  (func $is_tok (param $b i32) (result i32)
    (i32.or
      (i32.or
        (i32.lt_u (i32.sub (local.get $b) (i32.const 65)) (i32.const 26))   ;; A-Z
        (i32.lt_u (i32.sub (local.get $b) (i32.const 97)) (i32.const 26)))  ;; a-z
      (i32.or
        (i32.lt_u (i32.sub (local.get $b) (i32.const 48)) (i32.const 10))   ;; 0-9
        (i32.or
          (i32.or (i32.eq (local.get $b) (i32.const 43))                    ;; +
                  (i32.eq (local.get $b) (i32.const 47)))                   ;; /
          (i32.or
            (i32.or (i32.eq (local.get $b) (i32.const 61))                  ;; =
                    (i32.eq (local.get $b) (i32.const 95)))                 ;; _
            (i32.or (i32.eq (local.get $b) (i32.const 45))                  ;; -
                    (i32.eq (local.get $b) (i32.const 46))))))))            ;; .

  (func (export "line_offsets") (param $p i32) (param $n i32) (param $out i32) (result i32)
    (local $i i32) (local $count i32)
    (block $d
      (loop $l
        (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
        (if (i32.eq
              (i32.load16_u (i32.add (local.get $p) (i32.shl (local.get $i) (i32.const 1))))
              (i32.const 10))
          (then
            (i32.store
              (i32.add (local.get $out) (i32.shl (local.get $count) (i32.const 2)))
              (local.get $i))
            (local.set $count (i32.add (local.get $count) (i32.const 1)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (local.get $count))

  (func (export "scan_tokens")
    (param $p i32) (param $n i32) (param $out i32) (param $max i32)
    (param $minLen i32) (param $minEnt f64) (result i32)
    (local $i i32) (local $start i32) (local $len i32) (local $count i32)
    (local $e f64) (local $rec i32) (local $inTok i32)
    (local.set $start (i32.const -1))
    (block $d
      (loop $l
        ;; Al llegar a i == n se fuerza el cierre del último tramo.
        (local.set $inTok
          (if (result i32) (i32.lt_u (local.get $i) (local.get $n))
            (then
              (call $is_tok
                (i32.load16_u (i32.add (local.get $p) (i32.shl (local.get $i) (i32.const 1))))))
            (else (i32.const 0))))
        (if (local.get $inTok)
          (then
            (if (i32.lt_s (local.get $start) (i32.const 0))
              (then (local.set $start (local.get $i)))))
          (else
            (if (i32.ge_s (local.get $start) (i32.const 0))
              (then
                (local.set $len (i32.sub (local.get $i) (local.get $start)))
                (if (i32.and
                      (i32.ge_u (local.get $len) (local.get $minLen))
                      (i32.le_u (local.get $len) (i32.const 512)))
                  (then
                    (local.set $e
                      (call $entropy
                        (i32.add (local.get $p) (i32.shl (local.get $start) (i32.const 1)))
                        (local.get $len)))
                    (if (f64.ge (local.get $e) (local.get $minEnt))
                      (then
                        (local.set $rec
                          (i32.add (local.get $out) (i32.shl (local.get $count) (i32.const 4))))
                        (i32.store (local.get $rec) (local.get $start))
                        (i32.store offset=4 (local.get $rec) (local.get $len))
                        (f64.store offset=8 (local.get $rec) (local.get $e))
                        (local.set $count (i32.add (local.get $count) (i32.const 1)))
                        (br_if $d (i32.ge_u (local.get $count) (local.get $max)))))))
                (local.set $start (i32.const -1))))))
        (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (local.get $count))
)
