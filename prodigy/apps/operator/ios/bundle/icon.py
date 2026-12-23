"""Draws the app icon: the containers of three machines, in the app's reds."""
import struct, sys, zlib

SIZE, SUB = 1024, 4
ROWS = [(232, [(0.52, "#d23a52"), (0.27, "#9e1b32"), (0.21, "#5a1522")]),
        (432, [(0.24, "#9e1b32"), (0.44, "#ee7085"), (0.32, "#9e1b32")]),
        (632, [(0.36, "#5a1522"), (0.19, "#9e1b32"), (0.45, "#d23a52")])]
LEFT, WIDTH, HEIGHT, GAP, ROUND = 212, 600, 160, 18, 34

def rgb(text): return tuple(int(text[i:i + 2], 16) for i in (1, 3, 5))

blocks = []
for top, parts in ROWS:
    x = LEFT
    room = WIDTH - GAP * (len(parts) - 1)
    for share, color in parts:
        blocks.append((x, top, room * share, HEIGHT, rgb(color)))
        x += room * share + GAP

def cover(px, py, block):
    x, y, w, h, _ = block
    if px + 1 < x or px > x + w or py + 1 < y or py > y + h: return 0.0
    inside = 0
    for sy in range(SUB):
        for sx in range(SUB):
            qx, qy = px + (sx + .5) / SUB, py + (sy + .5) / SUB
            dx = max(x + ROUND - qx, 0, qx - (x + w - ROUND))
            dy = max(y + ROUND - qy, 0, qy - (y + h - ROUND))
            inside += x <= qx <= x + w and y <= qy <= y + h and dx * dx + dy * dy <= ROUND * ROUND
    return inside / SUB ** 2

top, bottom = rgb("#1d1113"), rgb("#0a0708")
raw = bytearray()
for y in range(SIZE):
    raw.append(0)
    ground = [a + (b - a) * y / SIZE for a, b in zip(top, bottom)]
    row = [b for b in blocks if b[1] - 1 <= y <= b[1] + b[3]]
    for x in range(SIZE):
        color = ground
        for block in row:
            if block[0] - 1 <= x <= block[0] + block[2]:
                part = cover(x, y, block)
                if part: color = [g + (c - g) * part for g, c in zip(color, block[4])]
        raw += bytes(round(v) for v in color)

def chunk(kind, data): return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
with open(sys.argv[1], "wb") as out:
    out.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 2, 0, 0, 0)) +
              chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))
