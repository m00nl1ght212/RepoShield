#!/usr/bin/env python3
"""Genera los iconos PNG de la PWA (sin dependencias) a partir de la misma forma que icons/icon.svg."""
import pathlib, struct, zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BG, SHIELD, MARK = (15, 110, 106), (227, 242, 241), (15, 110, 106)

def inside_round_rect(x, y, s, r):
    cx, cy = min(max(x, r), s - r), min(max(y, r), s - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r

def inside_shield(u, v):  # coordenadas en el lienzo de 512
    if v < 92 or v > 400: return False
    if v <= 245:
        top = 92 + 51 * (abs(u - 256) / 136)
        return 120 <= u <= 392 and v >= top
    # parte inferior: curva aproximada con una elipse
    dy = (v - 245) / 155
    half = 136 * (1 - dy ** 2) ** 0.5 if dy <= 1 else 0
    return abs(u - 256) <= half

def dist_seg(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return ((px - ax - t * dx) ** 2 + (py - ay - t * dy) ** 2) ** 0.5

def pixel(u, v, maskable):
    if not maskable and not inside_round_rect(u, v, 512, 112): return None
    if maskable:  # zona segura: reducir el dibujo al 80 %
        u, v = 256 + (u - 256) / 0.8, 256 + (v - 256) / 0.8
    if inside_shield(u, v):
        if min(dist_seg(u, v, 196, 256, 238, 298), dist_seg(u, v, 238, 298, 318, 212)) <= 17: return MARK
        return SHIELD
    return BG

def render(size, maskable=False, ss=3):
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(ss):
                for sx in range(ss):
                    u = (x + (sx + .5) / ss) * 512 / size
                    v = (y + (sy + .5) / ss) * 512 / size
                    c = pixel(u, v, maskable)
                    if c:
                        acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 255
            n = ss * ss
            a = acc[3] // n
            row += bytes([acc[0] // max(1, acc[3] // 255), acc[1] // max(1, acc[3] // 255), acc[2] // max(1, acc[3] // 255), a] if a else [0, 0, 0, 0])
        rows.append(bytes(row))
    raw = b"".join(rows)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")

for name, size, mask in [("icon-192.png", 192, False), ("icon-512.png", 512, False), ("icon-maskable-512.png", 512, True)]:
    (ROOT / "icons" / name).write_bytes(render(size, mask))
    print("OK", name)
