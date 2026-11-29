"""
qr.py -- a tiny, dependency-free QR code generator (stdlib only).

Built specifically so the dashboard can draw a "join this WiFi" QR on
the router, which only has a bare Python 3 (no pip packages, no pillow,
no qrencode). It supports exactly what we need:
  * byte mode (arbitrary ASCII/UTF-8 payload)
  * error-correction level M (good balance; survives a phone camera)
  * versions 1..10 (up to ~150 bytes at level M -- a WiFi string is ~40)

It returns the module grid (a list of rows of 0/1), plus a helper to
render that grid as a crisp SVG string the browser can drop straight
into the page.

The lookup tables (RS block structure, alignment-pattern positions)
were lifted verbatim from the reference `qrcode` library and the output
of this encoder is diffed module-for-module against that library in
qr_selftest.py, so this isn't a hand-wavy reimplementation.
"""

# ------------------------------------------------------------------
# Galois field GF(256) with the standard QR primitive polynomial
# 0x11d. We precompute exp/log tables so Reed-Solomon math is just
# table lookups.
# ------------------------------------------------------------------
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11d
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(n):
    """Generator polynomial for `n` error-correction codewords."""
    g = [1]
    for i in range(n):
        # multiply g by (x - alpha^i)
        ng = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            ng[j] ^= c
            ng[j + 1] ^= _gf_mul(c, _EXP[i])
        g = ng
    return g


def _rs_encode(data, n):
    """Return the `n` EC codewords for the `data` codeword list."""
    gen = _rs_generator(n)   # length n+1, gen[0] == 1
    res = [0] * n
    for d in data:
        factor = d ^ res[0]
        res = res[1:] + [0]
        for i in range(n):
            res[i] ^= _gf_mul(gen[i + 1], factor)
    return res


# ------------------------------------------------------------------
# Per-version tables (level M only), versions 1..10.
# _RS_BLOCKS[v] = list of (total_codewords, data_codewords) per block.
# _ALIGN[v]     = alignment-pattern centre coordinates.
# (Both extracted from the reference qrcode library.)
# ------------------------------------------------------------------
_RS_BLOCKS = {
    1:  [(26, 16)],
    2:  [(44, 28)],
    3:  [(70, 44)],
    4:  [(50, 32), (50, 32)],
    5:  [(67, 43), (67, 43)],
    6:  [(43, 27), (43, 27), (43, 27), (43, 27)],
    7:  [(49, 31), (49, 31), (49, 31), (49, 31)],
    8:  [(60, 38), (60, 38), (61, 39), (61, 39)],
    9:  [(58, 36), (58, 36), (58, 36), (59, 37), (59, 37)],
    10: [(69, 43), (69, 43), (69, 43), (69, 43), (70, 44)],
}
_ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
    10: [6, 28, 50],
}


def _data_capacity(version):
    """Total data codewords (bytes) available at this version, level M."""
    return sum(d for (_t, d) in _RS_BLOCKS[version])


def _choose_version(nbytes):
    """Smallest version 1..10 whose byte-mode payload fits `nbytes`."""
    for v in range(1, 11):
        # overhead: 4-bit mode + char-count (8 bits v<=9, else 16) + 4-bit
        # terminator, all rounded to bytes. Capacity is in codewords(bytes).
        count_bits = 8 if v <= 9 else 16
        needed_bits = 4 + count_bits + nbytes * 8
        if needed_bits <= _data_capacity(v) * 8:
            return v
    raise ValueError("payload too large for versions 1-10")


# ------------------------------------------------------------------
# Bitstream -> final interleaved codeword list.
# ------------------------------------------------------------------
def _encode_data(payload, version):
    data = payload.encode("utf-8")
    count_bits = 8 if version <= 9 else 16
    bits = []

    def put(value, length):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)                 # byte mode
    put(len(data), count_bits)     # character count
    for byte in data:
        put(byte, 8)

    cap_bits = _data_capacity(version) * 8
    # Terminator: up to four 0 bits.
    put(0, min(4, cap_bits - len(bits)))
    # Pad to a byte boundary.
    while len(bits) % 8:
        bits.append(0)
    # Convert to codewords.
    codewords = [int("".join(str(b) for b in bits[i:i + 8]), 2)
                 for i in range(0, len(bits), 8)]
    # Pad codewords with the standard alternating pattern.
    pad = [0xEC, 0x11]
    while len(codewords) < _data_capacity(version):
        codewords.append(pad[len(codewords) % 2])

    # Split into blocks, compute EC per block, then interleave.
    blocks = _RS_BLOCKS[version]
    data_blocks, ec_blocks = [], []
    pos = 0
    for (total, dcount) in blocks:
        blk = codewords[pos:pos + dcount]
        pos += dcount
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, total - dcount))

    result = []
    maxd = max(len(b) for b in data_blocks)
    for i in range(maxd):
        for b in data_blocks:
            if i < len(b):
                result.append(b[i])
    maxe = max(len(b) for b in ec_blocks)
    for i in range(maxe):
        for b in ec_blocks:
            if i < len(b):
                result.append(b[i])
    return result


# ------------------------------------------------------------------
# Matrix construction.
# ------------------------------------------------------------------
def _bch_format(fmt):
    """15-bit BCH for the 5-bit format value."""
    g = 0b10100110111
    v = fmt << 10
    for i in range(4, -1, -1):
        if (v >> (i + 10)) & 1:
            v ^= g << i
    return ((fmt << 10) | v) ^ 0b101010000010010


def _bch_version(ver):
    """18-bit BCH for the 6-bit version value (v >= 7 only)."""
    g = 0b1111100100101
    v = ver << 12
    for i in range(5, -1, -1):
        if (v >> (i + 12)) & 1:
            v ^= g << i
    return (ver << 12) | v


_MASKS = [
    lambda i, j: (i + j) % 2 == 0,
    lambda i, j: i % 2 == 0,
    lambda i, j: j % 3 == 0,
    lambda i, j: (i + j) % 3 == 0,
    lambda i, j: (i // 2 + j // 3) % 2 == 0,
    lambda i, j: (i * j) % 2 + (i * j) % 3 == 0,
    lambda i, j: ((i * j) % 2 + (i * j) % 3) % 2 == 0,
    lambda i, j: ((i + j) % 2 + (i * j) % 3) % 2 == 0,
]


def _build(payload):
    version = _choose_version(len(payload.encode("utf-8")))
    size = version * 4 + 17
    # None = unset module (used to find data positions). Function modules
    # are set to 0/1; a parallel `fixed` grid marks what must not be masked.
    mat = [[None] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def set_fixed(r, c, val):
        mat[r][c] = val
        fixed[r][c] = True

    # Finder pattern (7x7) + separator, at a given top-left.
    def finder(r0, c0):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if not (0 <= rr < size and 0 <= cc < size):
                    continue
                if 0 <= r <= 6 and 0 <= c <= 6:
                    border = (r in (0, 6) or c in (0, 6))
                    inner = (2 <= r <= 4 and 2 <= c <= 4)
                    set_fixed(rr, cc, 1 if (border or inner) else 0)
                else:
                    set_fixed(rr, cc, 0)   # separator
    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)

    # Timing patterns.
    for i in range(8, size - 8):
        set_fixed(6, i, 1 if i % 2 == 0 else 0)
        set_fixed(i, 6, 1 if i % 2 == 0 else 0)

    # Alignment patterns (skip any overlapping a finder).
    coords = _ALIGN[version]
    for r in coords:
        for c in coords:
            # Skip only the three that collide with the finder patterns.
            # Do NOT skip ones whose centre lands on the timing line
            # (e.g. (6,22) on v7) -- those are real alignment patterns and
            # must be drawn right over the timing row/column.
            if (r, c) in ((6, 6), (6, size - 7), (size - 7, 6)):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    ring = max(abs(dr), abs(dc))
                    set_fixed(r + dr, c + dc, 1 if ring != 1 else 0)

    # Dark module.
    set_fixed(size - 8, 8, 1)

    # Reserve format-info area (filled later) so data placement skips it.
    def reserve_format():
        for i in range(9):
            if i != 6:
                if mat[8][i] is None:
                    fixed[8][i] = True; mat[8][i] = 0
                if mat[i][8] is None:
                    fixed[i][8] = True; mat[i][8] = 0
        for i in range(8):
            if mat[8][size - 1 - i] is None:
                fixed[8][size - 1 - i] = True; mat[8][size - 1 - i] = 0
            if mat[size - 1 - i][8] is None:
                fixed[size - 1 - i][8] = True; mat[size - 1 - i][8] = 0
    reserve_format()

    # Reserve version-info area for v >= 7.
    if version >= 7:
        for i in range(6):
            for j in range(3):
                for (rr, cc) in ((i, size - 11 + j), (size - 11 + j, i)):
                    fixed[rr][cc] = True
                    if mat[rr][cc] is None:
                        mat[rr][cc] = 0

    # --- Place data+EC bitstream in the zigzag pattern ---
    codewords = _encode_data(payload, version)
    bitidx = 0
    databits = []
    for cw in codewords:
        for b in range(7, -1, -1):
            databits.append((cw >> b) & 1)

    col = size - 1
    upward = True
    while col > 0:
        if col == 6:   # skip the vertical timing column
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if mat[r][c] is None:
                    mat[r][c] = databits[bitidx] if bitidx < len(databits) else 0
                    bitidx += 1
        col -= 2
        upward = not upward

    # --- Try all 8 masks, keep the lowest-penalty one ---
    def apply_mask(src, mask_fn):
        out = [row[:] for row in src]
        for r in range(size):
            for c in range(size):
                if not fixed[r][c] and mask_fn(r, c):
                    out[r][c] ^= 1
        return out

    def penalty(g):
        score = 0
        # Rule 1: runs of 5+ same-colour in rows and columns.
        for line in list(g) + [list(col) for col in zip(*g)]:
            run = 1
            for k in range(1, size):
                if line[k] == line[k - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + (run - 5)
                    run = 1
            if run >= 5:
                score += 3 + (run - 5)
        # Rule 2: 2x2 blocks of same colour.
        for r in range(size - 1):
            for c in range(size - 1):
                if g[r][c] == g[r][c + 1] == g[r + 1][c] == g[r + 1][c + 1]:
                    score += 3
        # Rule 3: finder-like 1:1:3:1:1 patterns.
        pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
        pat2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
        for line in list(g) + [list(col) for col in zip(*g)]:
            for k in range(size - 10):
                seg = line[k:k + 11]
                if seg == pat1 or seg == pat2:
                    score += 40
        # Rule 4: how far the dark-module share strays from 50%.
        dark = sum(sum(row) for row in g)
        total = size * size
        pct = dark * 100 / total
        prev5 = int(pct // 5) * 5          # nearest multiples of 5 below/above
        score += (min(abs(prev5 - 50), abs(prev5 + 5 - 50)) // 5) * 10
        return score

    best, best_mask, best_pen = None, 0, None
    for m in range(8):
        cand = apply_mask(mat, _MASKS[m])
        p = penalty(cand)
        if best_pen is None or p < best_pen:
            best, best_mask, best_pen = cand, m, p

    # --- Write format info for the chosen mask ---
    fmt = _bch_format((0b00 << 3) | best_mask)   # 00 = level M
    fbits = [(fmt >> i) & 1 for i in range(14, -1, -1)]
    # Around top-left finder.
    for i in range(6):
        best[8][i] = fbits[i]
    best[8][7] = fbits[6]
    best[8][8] = fbits[7]
    best[7][8] = fbits[8]
    for i in range(9, 15):
        best[14 - i][8] = fbits[i]
    # Around the other two finders.
    for i in range(8):
        best[size - 1 - i][8] = fbits[i]
    for i in range(8, 15):
        best[8][size - 15 + i] = fbits[i]
    best[size - 8][8] = 1   # ensure dark module stays set

    # --- Version info for v >= 7 ---
    if version >= 7:
        vinfo = _bch_version(version)
        vbits = [(vinfo >> i) & 1 for i in range(17, -1, -1)]
        k = 17
        for i in range(6):
            for j in range(3):
                best[i][size - 11 + j] = vbits[k]
                best[size - 11 + j][i] = vbits[k]
                k -= 1

    return best


def make_matrix(payload):
    """Public: return the QR module grid (list of rows of 0/1)."""
    return _build(payload)


def make_svg(payload, scale=6, quiet=4, dark="#111", light="#fff"):
    """
    Render `payload` as an SVG string. `scale` = pixels per module,
    `quiet` = quiet-zone width in modules (the mandatory white border).
    """
    m = _build(payload)
    n = len(m)
    dim = (n + quiet * 2) * scale
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" '
        f'viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges">',
        f'<rect width="{dim}" height="{dim}" fill="{light}"/>',
    ]
    for r in range(n):
        for c in range(n):
            if m[r][c]:
                x = (c + quiet) * scale
                y = (r + quiet) * scale
                parts.append(f'<rect x="{x}" y="{y}" width="{scale}" height="{scale}" fill="{dark}"/>')
    parts.append("</svg>")
    return "".join(parts)


def wifi_payload(ssid, password, auth="WPA", hidden=False):
    """
    Build the standard 'WIFI:' URI phones understand. Special characters
    in the SSID/password (\\ ; , : ") must be backslash-escaped.
    """
    def esc(s):
        out = ""
        for ch in s:
            if ch in '\\;,:"':
                out += "\\"
            out += ch
        return out
    h = "true" if hidden else "false"
    return f"WIFI:T:{auth};S:{esc(ssid)};P:{esc(password)};H:{h};;"
