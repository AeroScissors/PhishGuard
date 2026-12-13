"""Generates the toolbar icons (a shield with a check mark) as PNG files
using only the standard library, so no binary assets need to be trusted."""

import struct
import sys
import zlib
from pathlib import Path


def shield(x: float, y: float) -> bool:
    # x, y in [0, 1]; flat top, curved bottom
    if y < 0.08 or x < 0.12 or x > 0.88:
        return False
    if y < 0.55:
        return True
    half = 0.38 * max(0.0, 1 - ((y - 0.55) / 0.40) ** 1.6)
    return abs(x - 0.5) <= half


def check(x: float, y: float) -> bool:
    def near(px, py, ax, ay, bx, by, w):
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
        cx, cy = ax + t * dx, ay + t * dy
        return (px - cx) ** 2 + (py - cy) ** 2 <= w * w
    return near(x, y, 0.32, 0.47, 0.45, 0.62, 0.07) or near(x, y, 0.45, 0.62, 0.70, 0.33, 0.07)


def render(size: int) -> bytes:
    ss = 4
    rows = []
    for j in range(size):
        row = bytearray([0])
        for i in range(size):
            cov = chk = 0
            for a in range(ss):
                for b in range(ss):
                    x, y = (i + (a + 0.5) / ss) / size, (j + (b + 0.5) / ss) / size
                    if shield(x, y):
                        cov += 1
                        chk += check(x, y)
            n = ss * ss
            alpha = cov / n
            mix = chk / cov if cov else 0
            r = int(29 * (1 - mix) + 255 * mix)
            g = int(78 * (1 - mix) + 255 * mix)
            bl = int(216 * (1 - mix) + 255 * mix)
            row += bytes([r, g, bl, int(alpha * 255)])
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "static/icons")
    out.mkdir(parents=True, exist_ok=True)
    for s in (16, 32, 48, 128):
        (out / f"icon{s}.png").write_bytes(render(s))
