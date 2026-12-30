#!/usr/bin/env python3
"""boot2symvers - extract Module.symvers from a Linux kernel image.

Input is a raw Image/zImage/bzImage, a vmlinux ELF, or Android boot, init_boot
and vendor_boot images. Handles kernel 4.x to 7.x export layouts.

init_boot and vendor_boot hold no kernel. Their ramdisk modules are used to
verify the kernel CRCs or, with no kernel given, to write a partial file.

The export tables are located in the flat kernel image, so ELF section headers
are not needed. A CRC table is accepted only if it starts where the export
tables end and also ends where __ksymtab_strings begins. CRCs are read from
the input files, never computed or guessed.
"""
from __future__ import annotations
import argparse, array, bz2, gzip, io, json, lzma, re, os, shutil, struct, subprocess, sys, tempfile, zlib
from pathlib import Path

MIN_RUN = 8
KO_SUFFIXES = ('.ko', '.ko.gz', '.ko.xz', '.ko.zst')
IDENT = re.compile(rb'[A-Za-z0-9_.$]{1,511}\x00')
START_TABLE = bytes(1 if (chr(c).isascii() and (chr(c).isalpha() or c == 95)) else 0 for c in range(256))
R_AARCH64_RELATIVE = 0x403
# Usual link addresses, tried when the image has no ELF header (see guess_base).
KNOWN_BASES64 = [0xffffffc008000000, 0xffffffc010000000, 0xffffffc010080000, 0xffffff8008080000,
                 0xffff000008080000, 0xffff000010080000, 0xffff800008000000, 0xffff800010000000,
                 0xffff800080000000, 0xffffffc008080000, 0xffffffc000080000, 0xffffffff81000000,
                 0xffffffff80000000]
KNOWN_BASES32 = [0xc0008000, 0xc0208000, 0x80008000, 0x40008000, 0xc1000000]


class ToolError(Exception):
    pass


def log(msg):
    print(f'[+] {msg}', file=sys.stderr, flush=True)


def align(x, a):
    return (x + a - 1) // a * a


# Decompression
def lz4_block(src, out):
    i, n = 0, len(src)
    while i < n:
        tok = src[i]; i += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                b = src[i]; i += 1; lit += b
                if b != 255:
                    break
        out += src[i:i + lit]; i += lit
        if i >= n:
            break
        off = src[i] | src[i + 1] << 8; i += 2
        if not off or off > len(out):
            raise ToolError('corrupt LZ4 stream')
        ml = tok & 15
        if ml == 15:
            while True:
                b = src[i]; i += 1; ml += b
                if b != 255:
                    break
        ml += 4
        s = len(out) - off
        if off >= ml:
            out += out[s:s + ml]
        else:
            chunk = out[s:]
            out += (chunk * (ml // off + 1))[:ml]


def lz4_legacy(d):
    return lz4_legacy_stream(d)[0]


def lz4_legacy_stream(d):
    """Decompress legacy LZ4; also return how many input bytes were used."""
    out, p = bytearray(), 4
    while p + 4 <= len(d):
        size = struct.unpack_from('<I', d, p)[0]; p += 4
        if size == 0x184C2102:
            continue
        if not size or size > 0x900000 or p + size > len(d):
            p -= 4
            break
        lz4_block(d[p:p + size], out); p += size
    return bytes(out), p


def lz4_frame(d):
    flg = d[4]
    p = 7 + (8 if flg & 8 else 0) + (4 if flg & 1 else 0)
    out = bytearray()
    while p + 4 <= len(d):
        size = struct.unpack_from('<I', d, p)[0]; p += 4
        if not size:
            break
        raw, size = size >> 31, size & 0x7fffffff
        if raw:
            out += d[p:p + size]
        else:
            lz4_block(d[p:p + size], out)
        p += size + (4 if flg & 16 else 0)
    return bytes(out)


def external(cmd, data):
    if not shutil.which(cmd[0]):
        raise ToolError(f'kernel is {cmd[0]}-compressed; install the "{cmd[0]}" command first')
    r = subprocess.run(cmd, input=data, capture_output=True)
    # An appended DTB makes the tool exit non-zero although the output is complete,
    # so judge by the output instead of the return code.
    if not r.stdout:
        raise ToolError(f'{cmd[0]} failed: {r.stderr[-300:]!r}')
    return r.stdout


CODECS = [
    ('gzip', b'\x1f\x8b\x08', lambda d: zlib.decompressobj(31).decompress(d)),
    ('lz4-legacy', b'\x02\x21\x4c\x18', lz4_legacy),
    ('lz4', b'\x04\x22\x4d\x18', lz4_frame),
    ('xz', b'\xfd7zXZ\x00', lambda d: lzma.LZMADecompressor().decompress(d)),
    ('zstd', b'\x28\xb5\x2f\xfd', lambda d: external(['zstd', '-dcq'], d)),
    ('bzip2', b'BZh9', lambda d: bz2.BZ2Decompressor().decompress(d)),
    ('lzma', b'\x5d\x00\x00', lambda d: lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(d)),
    ('lzo', b'\x89LZO\x00', lambda d: external(['lzop', '-dcq'], d)),
]


def decompress(d):
    for name, magic, fn in CODECS:
        if d.startswith(magic):
            return name, fn(d)
    if b'Linux version ' in d:
        return 'none', d
    # zImage/bzImage: the compressed payload follows a decompressor stub.
    errors = []
    for name, magic, fn in CODECS:
        pos, tries = d.find(magic), 0
        while pos >= 0 and tries < 8:
            try:
                out = fn(d[pos:])
                if len(out) > 1 << 20 and b'Linux version ' in out:
                    return f'{name}@0x{pos:x}', out
            except Exception as e:
                errors.append(f'{name}@0x{pos:x}: {e}')
            pos, tries = d.find(magic, pos + 1), tries + 1
    return 'unknown', d


# Minimal ELF reader
class Elf:
    def __init__(self, d):
        if d[:4] != b'\x7fELF':
            raise ToolError('not an ELF file')
        self.d, self.bits = d, 64 if d[4] == 2 else 32
        e = self.e = '<' if d[5] == 1 else '>'
        if self.bits == 64:
            phoff, shoff = struct.unpack_from(e + 'QQ', d, 32)
            phsz, phn, shsz, shn, shstr = struct.unpack_from(e + '5H', d, 54)
        else:
            phoff, shoff = struct.unpack_from(e + 'II', d, 28)
            phsz, phn, shsz, shn, shstr = struct.unpack_from(e + '5H', d, 42)
        self.loads = []
        for i in range(phn):
            p = phoff + i * phsz
            if self.bits == 64:
                t, _, off, va, _, fsz = struct.unpack_from(e + 'IIQQQQ', d, p)
            else:
                t, off, va, _, fsz = struct.unpack_from(e + '5I', d, p)
            if t == 1 and fsz:
                self.loads.append((va, off, fsz))
        fmt = e + ('IIQQQQIIQQ' if self.bits == 64 else '10I')
        raw = [struct.unpack_from(fmt, d, shoff + i * shsz) for i in range(shn)]
        names = d[raw[shstr][4]:] if raw else b''
        self.sections = [dict(name=names[s[0]:names.find(b'\0', s[0])].decode(), type=s[1],
                              addr=s[3], off=s[4], size=s[5], link=s[6]) for s in raw]

    def by_name(self, name):
        return next((s for s in self.sections if s['name'] == name), None)

    def data(self, s):
        return b'' if s is None or s['type'] == 8 else self.d[s['off']:s['off'] + s['size']]

    def symbols(self):
        for s in self.sections:
            if s['type'] != 2:
                continue
            strtab, d = self.data(self.sections[s['link']]), self.data(s)
            size = 24 if self.bits == 64 else 16
            for p in range(0, len(d), size):
                if self.bits == 64:
                    n, _, _, shn, val, _ = struct.unpack_from(self.e + 'IBBHQQ', d, p)
                else:
                    n, val, _, _, _, shn = struct.unpack_from(self.e + 'IIIBBH', d, p)
                if n:
                    yield strtab[n:strtab.find(b'\0', n)].decode('latin1'), shn, val

    def flatten(self):
        if not self.loads:
            raise ToolError('ELF has no PT_LOAD segments')
        # The x86 per-CPU segment has vaddr 0 and would inflate the image.
        loads = [l for l in self.loads if l[0]] or self.loads
        base = min(l[0] for l in loads)
        end = max(va + sz for va, _, sz in loads)
        if end - base > 1 << 29:
            raise ToolError('implausible ELF layout (>512 MiB)')
        img = bytearray(end - base)
        for va, off, sz in loads:
            img[va - base:va - base + sz] = self.d[off:off + sz]
        return bytes(img), base


# Input files
SHARED_STORAGE = ('/sdcard/', '/storage/', '/mnt/')


def find_input(path):
    """Resolve an input path, also looking in the usual places for a bare name."""
    path = path.expanduser()
    if path.exists() or path.parent != Path('.'):
        return path
    for folder in (Path('..'), Path(__file__).resolve().parent.parent, Path.home(),
                   Path('/sdcard'), Path('/sdcard/Download')):
        if (folder / path).is_file():
            log(f'{path} found in {folder}')
            return folder / path
    return path


def stage_input(path, tmp):
    """Copy an input from shared or read-only storage into tmp; return the path to read.

    Each copy gets its own folder, so equal file names do not overwrite each other.
    """
    full = path.resolve()
    if not full.is_file():
        return path
    if not full.as_posix().startswith(SHARED_STORAGE) and os.access(full.parent, os.W_OK):
        return path
    copy = Path(tempfile.mkdtemp(dir=tmp)) / full.name
    log(f'copying {path} to temporary storage')
    shutil.copyfile(full, copy)
    return copy


# Android images and ramdisks
def split_image(d):
    """Return (kernel, ramdisk, meta). Either blob may be empty."""
    if d.startswith(b'VNDRBOOT'):
        hv, page = struct.unpack_from('<II', d, 8)
        size = struct.unpack_from('<I', d, 24)[0]
        hsize = struct.unpack_from('<I', d, 2096)[0]
        if page < 2048 or page & (page - 1):
            raise ToolError(f'invalid page_size: {page}')
        off = align(hsize, page)
        if off + size > len(d):
            raise ToolError('vendor_boot is truncated')
        return b'', d[off:off + size], dict(container='vendor-boot', header_version=hv)
    if not d.startswith(b'ANDROID!'):
        return d, b'', dict(container='raw')
    ksize, hv = struct.unpack_from('<I', d, 8)[0], struct.unpack_from('<I', d, 40)[0]
    if hv in (3, 4):
        page, rsize = 4096, struct.unpack_from('<I', d, 12)[0]
    else:
        page, rsize = struct.unpack_from('<I', d, 36)[0], struct.unpack_from('<I', d, 16)[0]
        if page < 2048 or page & (page - 1):
            raise ToolError(f'invalid page_size: {page}')
    roff = page + align(ksize, page)
    if (ksize and page + ksize > len(d)) or roff + rsize > len(d):
        raise ToolError('boot image is truncated')
    meta = dict(container='android-boot', header_version=hv if hv < 16 else 0, kernel_size=ksize)
    return d[page:page + ksize], d[roff:roff + rsize], meta


def unpack_stream(d):
    """Decompress the first stream in d. Return (data, bytes used) or None."""
    if d.startswith(b'\x02\x21\x4c\x18'):
        return lz4_legacy_stream(d)
    for magic, make in ((b'\x1f\x8b\x08', lambda: zlib.decompressobj(31)),
                        (b'\xfd7zXZ\x00', lzma.LZMADecompressor),
                        (b'BZh9', bz2.BZ2Decompressor),
                        (b'\x5d\x00\x00', lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE))):
        if d.startswith(magic):
            dec = make()
            out = dec.decompress(d)
            return out, len(d) - len(dec.unused_data)
    for _, magic, fn in CODECS:
        if d.startswith(magic):
            return fn(d), len(d)
    return None


def cpio_files(d):
    """Yield (path, data) for regular files in concatenated newc archives."""
    p = 0
    while p + 110 <= len(d):
        if d[p:p + 6] not in (b'070701', b'070702'):
            p += 1
            continue
        f = [int(d[p + 6 + i * 8:p + 14 + i * 8], 16) for i in range(13)]
        mode, size, nsize = f[1], f[6], f[11]
        name = d[p + 110:p + 110 + nsize - 1].decode('latin1')
        start = align(p + 110 + nsize, 4)
        if mode & 0o170000 == 0o100000:
            yield name, d[start:start + size]
        p = align(start + size, 4)


def ramdisk_modules(d):
    """Yield (file name, data) for every .ko in a ramdisk."""
    p = 0
    while p < len(d):
        if d[p] == 0:
            p += 1
            continue
        if d[p:p + 4] == b'0707':
            data, used = d[p:], len(d) - p
        else:
            found = unpack_stream(d[p:])
            if not found or not found[1]:
                if p == 0:
                    raise ToolError('unknown ramdisk compression')
                break
            data, used = found
        for name, blob in cpio_files(data):
            if name.endswith(KO_SUFFIXES):
                yield name.rsplit('/', 1)[-1], blob
        p += used


# Kernel loading
def load_kernel(d, meta):
    if d.startswith(b'\x88\x16\x88\x58'):
        d = d[512:]; meta['mtk_header'] = True
    meta['compression'], d = decompress(d)
    base = None
    if d.startswith(b'\x7fELF'):
        elf = Elf(d)
        d, base = elf.flatten()
        meta['container'] += '+elf'
    meta['image_size'] = len(d)
    return d, base, meta


def kernel_info(img):
    info = {}
    m = re.search(rb'Linux version (\d+\.\d+[^\n\0]*)', img)
    if m:
        info['banner'] = m.group(0).decode('latin1')
    m = re.search(rb'(\d+\.\d+\.\d+\S* SMP [^\0\n]*?(?:modversions )?[a-z0-9_]+ ?)\0', img)
    if m:
        info['vermagic'] = m.group(1).decode('latin1').strip()
    config = None
    p = img.find(b'IKCFG_ST')
    if p >= 0:
        try:
            config = zlib.decompressobj(31).decompress(img[p + 8:p + 8 + (4 << 20)])
            info['CONFIG_MODVERSIONS'] = b'\nCONFIG_MODVERSIONS=y' in config
        except zlib.error:
            pass
    return info, config


# Export table search
class Strings:
    def __init__(self, img):
        self.img, self.cache = img, {}

    def get(self, off):
        """Identifier at off. May point mid-string: the linker merges suffixes."""
        if off not in self.cache:
            m = IDENT.match(self.img, off) if 0 <= off < len(self.img) else None
            self.cache[off] = m.group(0)[:-1] if m else None
        return self.cache[off]

    def ns(self, off):
        if not 0 <= off < len(self.img):
            return None
        if self.img[off] == 0:
            return b''
        end = self.img.find(b'\0', off, off + 256)
        s = self.img[off:end] if end > 0 else b''
        return s if s and all(32 <= c < 127 for c in s) else None


def split_runs(entries):
    """Split entries into runs of ascending names.

    Each table is sorted by name, so a drop in order marks the next table
    (typically __ksymtab -> __ksymtab_gpl).
    """
    run = []
    for ent in entries:
        if ent is None or (run and ent['name'] <= run[-1]['name']):
            if len(run) >= MIN_RUN:
                yield run
            run = []
        if ent is not None:
            run.append(ent)
    if len(run) >= MIN_RUN:
        yield run


def scan_prel32(img, st):
    """Find struct kernel_symbol arrays that use PREL32 offsets.

    Each entry is { value, name[, namespace] }, every field a signed 32-bit
    offset relative to its own address: 12 bytes, or 8 without namespaces.
    """
    n = len(img) // 4
    words = array.array('i', img[:n * 4])
    if sys.byteorder == 'big':
        words.byteswap()
    flags = img.translate(START_TABLE)
    size, limit = len(img), min(len(img), 1 << 28)
    hits = [p for p, w in zip(range(4, n * 4, 4), memoryview(words)[1:])
            if 0 < w < limit and p + w < size and flags[p + w]]
    hitset = set(hits)        # offsets that look like a "name" field
    results = {}
    for stride in (12, 8):
        runs, used = [], set()
        for h in hits:
            if h in used or h - stride in hitset:
                continue
            ents, p = [], h
            while p in hitset:
                used.add(p)
                off = p - 4
                name_off = p + words[p // 4]
                name = st.get(name_off)
                ent = None
                if name:
                    ent = dict(off=off, name=name, name_off=name_off, ns=b'', ns_off=None)
                    if stride == 12:
                        rel = words[p // 4 + 1] if p // 4 + 1 < n else 0
                        if rel:
                            ent['ns_off'] = p + 4 + rel
                            ent['ns'] = st.ns(ent['ns_off'])
                            if ent['ns'] is None:
                                ent = None
                ents.append(ent)
                p += stride
            runs.extend(split_runs(ents))
        results[f'prel32/{stride}'] = (stride, sorted(runs, key=lambda r: r[0]['off']))
    return results


def apply_rela(img, forced_base):
    """Apply arm64 R_AARCH64_RELATIVE relocations to a raw Image.

    With CONFIG_RELOCATABLE, pointers may be left empty until boot.
    Returns (image, base, number of relocations applied).
    """
    n = len(img) // 8
    q = array.array('Q', img[:n * 8])
    rel = [(q[i - 1], q[i + 1]) for i in range(1, n - 1)
           if q[i] == R_AARCH64_RELATIVE and q[i - 1] >> 48 == 0xffff]
    if len(rel) < 1000:
        return img, None, 0
    lo = min(r[0] for r in rel)
    cands = [forced_base] if forced_base else [b for b in KNOWN_BASES64 if 0 <= lo - b < len(img)]
    if not cands:
        return img, None, 0
    base = max(cands)
    out, count = bytearray(img), 0
    for where, addend in rel:
        o = where - base
        if 0 <= o <= len(img) - 8:
            struct.pack_into('<Q', out, o, addend); count += 1
    return bytes(out), base, count


def guess_base(img, bits, endian):
    """Pick the known base that turns the most pointers into string starts."""
    code, n = ('Q' if bits == 64 else 'I'), len(img) // (bits // 8)
    a = array.array(code, img[:n * (bits // 8)])
    if (endian == '<') != (sys.byteorder == 'little'):
        a.byteswap()
    floor = 0xffff000000000000 if bits == 64 else 0x40000000
    vals = [v for v in a if v >= floor]
    vals = vals[::max(1, len(vals) // 40000)]
    flags = img.translate(START_TABLE)

    def score(b):
        return sum(1 for v in vals if 0 < v - b < len(img) and flags[v - b] and not img[v - b - 1])
    best = max(KNOWN_BASES64 if bits == 64 else KNOWN_BASES32, key=score)
    return best if score(best) >= MIN_RUN else None


def scan_absolute(img, st, base, bits, endian):
    """Like scan_prel32, for { value, name[, namespace] } absolute pointers."""
    ps = bits // 8
    code, n = ('Q' if ps == 8 else 'I'), len(img) // ps
    a = array.array(code, img[:n * ps])
    if (endian == '<') != (sys.byteorder == 'little'):
        a.byteswap()
    flags, size = img.translate(START_TABLE), len(img)
    hits = [i for i, v in enumerate(a) if 0 < v - base < size and flags[v - base]]
    hitset = set(hits)
    results = {}
    for fields in (3, 2):
        runs, used = [], set()
        for h in hits:
            if h in used or h - fields in hitset or h == 0:
                continue
            ents, i = [], h
            while i in hitset:
                used.add(i)
                name_off = a[i] - base
                name, value = st.get(name_off), a[i - 1]
                ent = None
                if name and (value >= base or value < 1 << 24):
                    ent = dict(off=(i - 1) * ps, name=name, name_off=name_off, ns=b'', ns_off=None)
                    if fields == 3 and i + 1 < n and a[i + 1]:
                        ent['ns_off'] = a[i + 1] - base
                        ent['ns'] = st.ns(ent['ns_off'])
                        if ent['ns'] is None:
                            ent = None
                ents.append(ent)
                i += fields
            runs.extend(split_runs(ents))
        results[f'absolute{bits}/{fields * ps}'] = (fields * ps, sorted(runs, key=lambda r: r[0]['off']))
    return results


def best_cluster(results):
    """Pick the layout and group of adjacent tables with the most entries."""
    best = (0, None, None, [])
    for layout, (stride, runs) in results.items():
        cluster = []
        for run in runs + [None]:
            if run and (not cluster or 0 <= run[0]['off'] - (cluster[-1][-1]['off'] + stride) <= 16):
                cluster.append(run)
                continue
            total = sum(map(len, cluster))
            if total > best[0]:
                best = (total, layout, stride, cluster)
            cluster = [run] if run else []
    return best


# kallsyms (fast path)
def find_tokens(img):
    """Locate kallsyms_token_table.

    Digits are stored as their own tokens, so "0\\0" "1\\0" ... "9\\0" marks
    entry 0x30. The table is confirmed against kallsyms_token_index.
    Returns (table start, index end, tokens) or None.
    """
    digits = b''.join(bytes([c, 0]) for c in b'0123456789')
    pos = img.find(digits)
    while pos >= 0:
        start = pos - 1
        for _ in range(0x30):
            start = img.rfind(b'\0', max(0, start - 64), start)
            if start < 0:
                break
        start += 1
        tokens, index, p = [], [], start
        while start > 0 and len(tokens) < 256:
            end = img.find(b'\0', p, p + 64)
            if end < 0:
                break
            index.append(p - start)
            tokens.append(img[p:end])
            p = end + 1
        if len(tokens) == 256:
            packed = struct.pack('<256H', *index)
            for at in (align(p, 2), align(p, 4), align(p, 8)):
                if img[at:at + 512] == packed:
                    return start, at + 512, tokens
        pos = img.find(digits, pos + 1)
    return None


def walk_names(img, p, count, out=None):
    """Skip count length-prefixed entries of kallsyms_names; return the end."""
    for _ in range(count):
        n = img[p]
        p += 1
        if n & 0x80:                     # two-byte length (kernel >= 6.1)
            n = (n & 0x7f) | img[p] << 7
            p += 1
        if out is not None:
            out.append(img[p:p + n])
        p += n
    return p


def parse_kallsyms(img):
    """Return (names, image_offsets) or None. Little-endian, unsigned relative offsets."""
    found = find_tokens(img)
    if not found:
        return None
    token_start, index_end, tokens = found
    for p in range(align(token_start, 8) - 8, max(0, token_start - (12 << 20)), -8):
        count = struct.unpack_from('<I', img, p)[0]
        if not 5000 < count < 2000000 or img[p + 4:p + 8] != b'\0\0\0\0':
            continue
        try:
            first = walk_names(img, p + 8, 256) - (p + 8)
            markers = img.find(struct.pack('<II', 0, first), p + 8 + first, token_start)
            if markers < 0 or markers - (p + 8) < count * 2:
                continue
            raw = []
            if not 0 <= markers - walk_names(img, p + 8, count, raw) < 16:
                continue
        except IndexError:
            continue
        table = tokens.__getitem__
        names = [b''.join(map(table, r))[1:] for r in raw]   # drop the type letter
        # kallsyms_offsets follows token_index on 6.4+, precedes num_syms before.
        for at in (align(index_end, 8), align(index_end, 4), p - 8 - align(count * 4, 8)):
            if at < 0 or at + count * 4 > len(img):
                continue
            offs = struct.unpack_from(f'<{count}I', img, at)
            if all(a <= b for a, b in zip(offs, offs[1:])) and b'_text' in names:
                text = offs[names.index(b'_text')]
                return names, [o - text for o in offs]
    return None


def from_kallsyms(img, st, syms):
    """Read the tables between the __start/__stop___ksymtab symbols (PREL32 only)."""
    names, offs = syms
    addr = dict(zip(names, offs))
    bounds = []
    for suffix in (b'', b'_gpl'):
        a, b = addr.get(b'__start___ksymtab' + suffix), addr.get(b'__stop___ksymtab' + suffix)
        if a is not None and b is not None and b > a:
            bounds.append((a, b))
    if not bounds or not all(0 <= a < b <= len(img) for a, b in bounds):
        return None
    for stride in (12, 8):
        cluster = []
        for a, b in bounds:
            run = []
            for off in range(a, b, stride):
                if (b - a) % stride:
                    break
                name_off = off + 4 + struct.unpack_from('<i', img, off + 4)[0]
                name = st.get(name_off)
                if not name or (run and name <= run[-1]['name']):
                    break
                ent = dict(off=off, name=name, name_off=name_off, ns=b'', ns_off=None)
                if stride == 12:
                    rel = struct.unpack_from('<i', img, off + 8)[0]
                    if rel:
                        ent['ns_off'] = off + 8 + rel
                        ent['ns'] = st.ns(ent['ns_off'])
                        if ent['ns'] is None:
                            break
                run.append(ent)
            if len(run) * stride != b - a:
                break
            cluster.append(run)
        if len(cluster) == len(bounds):
            return sum(map(len, cluster)), f'prel32/{stride}', stride, cluster
    return None


def cross_check(img, entries, syms):
    """Return exports whose value address has a different name in kallsyms."""
    values = [e['off'] + struct.unpack_from('<i', img, e['off'])[0] for e in entries]
    wanted, at = set(values), {}
    for name, off in zip(*syms):
        if off in wanted:
            at.setdefault(off, []).append(name)
    bad = []
    for ent, value in zip(entries, values):
        n = ent['name']
        if not any(x == n or x.startswith((n + b'.', n + b'$')) for x in at.get(value, ())):
            bad.append(n.decode())
    return bad


# CRC table
def read_crcs(img, start, count, mode, endian):
    """Read count CRCs at start, or None if the data does not look like CRCs.

    mode: u32 (plain), u64 (stored as unsigned long), rel32 (relative offsets).
    """
    size = 8 if mode == 'u64' else 4
    if start < 0 or start + count * size > len(img):
        return None
    if mode == 'u32':
        out = list(struct.unpack_from(f'{endian}{count}I', img, start))
        small = sum(1 for v in out if v < 1 << 24 or v > 0xffffffff - (1 << 24))
        if small > max(2, count * 0.05):
            return None
    elif mode == 'u64':
        out = list(struct.unpack_from(f'{endian}{count}Q', img, start))
        if any(v >> 32 for v in out):
            return None
    else:  # CONFIG_MODULE_REL_CRCS (4.14 - 5.18)
        out = []
        for i, rel in enumerate(struct.unpack_from(f'{endian}{count}i', img, start)):
            t = start + i * 4 + rel
            if not rel or not 0 <= t <= len(img) - 4:
                return None
            out.append(struct.unpack_from(endian + 'I', img, t)[0])
    # Identical prototypes (e.g. tracepoints) share a CRC, so duplicates are normal.
    # Mostly-equal or zero values are not.
    if len(set(out)) < count * 0.3 or out.count(0) > max(1, count * 0.01):
        return None
    return out


def find_crcs(img, table_end, strings_start, count, endian, allow_unanchored):
    """Find the CRC table that belongs to the export tables.

    Linker layout:
        __ksymtab[_gpl] | __kcrctab[_gpl] | [__kflagstab] | __ksymtab_strings

    "Anchored" means the candidate also ends at __ksymtab_strings.
    """
    candidates = []
    for mode in ('rel32', 'u32', 'u64'):
        size = 8 if mode == 'u64' else 4
        for start in sorted({align(table_end, 4), align(table_end, 8)}):
            values = read_crcs(img, start, count, mode, endian)
            if values is None:
                continue
            gap = strings_start - (start + count * size)
            flags = None
            if 0 <= gap < 8:
                anchored = True
            elif count <= gap < count + 8 and set(img[start + count * size:start + count * size + count]) <= {0, 1}:
                anchored, flags = True, img[start + count * size:start + count * size + count]
            else:
                anchored = False
            candidates.append((anchored, mode, start, values, flags))
    anchored = [c for c in candidates if c[0]]
    if anchored:
        c = anchored[0]
        return dict(confidence='high', mode=c[1], start=c[2], values=c[3], flags=c[4])
    if candidates and allow_unanchored:
        c = candidates[0]
        return dict(confidence='low', mode=c[1], start=c[2], values=c[3], flags=None)
    if candidates:
        raise ToolError('A CRC candidate exists but does not abut __ksymtab_strings, so the mapping is '
                        'unproven. Use --allow-unanchored, then you MUST verify with --ko.')
    raise ToolError('__kcrctab not found: unsupported layout, or the kernel lacks CONFIG_MODVERSIONS. CRCs cannot be generated.')


def extract(img, elf_base, forced_base, allow_unanchored, use_kallsyms=True):
    st = Strings(img)
    work, endian, base, relocs = img, '<', None, 0
    syms = parse_kallsyms(img) if use_kallsyms else None
    fast = from_kallsyms(img, st, syms) if syms else None
    if fast:
        log('kallsyms found, jumping straight to the export tables')
        total, layout, stride, cluster = fast
    else:
        log('scanning for PREL32 export tables ...')
        total, layout, stride, cluster = best_cluster(scan_prel32(img, st))
    if total < 200:
        log('no PREL32 tables, trying absolute pointers ...')
        options = []
        if elf_base is not None:
            options = [(img, elf_base, b, e) for b, e in ((64, '<'), (32, '<'), (64, '>'), (32, '>'))]
        else:
            patched, rbase, relocs = apply_rela(img, forced_base)
            if rbase:
                options.append((patched, rbase, 64, '<'))
            for bits in (64, 32):
                b = forced_base or guess_base(img, bits, '<')
                if b:
                    options.append((img, b, bits, '<'))
        for data, b, bits, e in options:
            found = best_cluster(scan_absolute(data, Strings(data), b, bits, e))
            if found[0] > total:
                total, layout, stride, cluster = found
                work, endian, base = data, e, b
    if total < MIN_RUN:
        raise ToolError('Export tables not found (encrypted kernel, CONFIG_MODULES=n, or wrong --base).')
    entries = [e for run in cluster for e in run]
    table_end = entries[-1]['off'] + stride
    targets = [e['name_off'] for e in entries] + [e['ns_off'] for e in entries if e['ns_off'] is not None]
    crc = find_crcs(work, table_end, min(targets), total, endian, allow_unanchored)

    warnings = []
    if crc['flags'] is not None and len(cluster) == 1:        # __kflagstab, bit 0 = GPL
        gpl = [bool(f & 1) for f in crc['flags']]
    else:
        gpl = [i > 0 for i, run in enumerate(cluster) for _ in run]
        if len(cluster) != 2:
            warnings.append(f'{len(cluster)} tables found (normally 2); check the EXPORT_SYMBOL/_GPL column.')
    rows = {}
    for ent, value, is_gpl in zip(entries, crc['values'], gpl):
        name = ent['name'].decode()
        if name in rows:
            raise ToolError(f'duplicate symbol "{name}": parse result cannot be trusted')
        rows[name] = (value, 'vmlinux', 'EXPORT_SYMBOL_GPL' if is_gpl else 'EXPORT_SYMBOL', ent['ns'].decode())
    if 'module_layout' not in rows:
        warnings.append('module_layout is missing from the table (unusual for CONFIG_MODVERSIONS).')
    check = dict(status='unavailable')
    if syms and layout.startswith('prel32'):
        bad = cross_check(img, entries, syms)
        if len(bad) > len(entries) * 0.01:
            raise ToolError(f'kallsyms cross-check failed for {len(bad)} of {len(entries)} exports, e.g. {bad[:5]}')
        addr = dict(zip(*syms))
        expected = addr.get(b'__start___kcrctab')
        if expected is not None and expected != crc['start']:
            raise ToolError('CRC table position disagrees with __start___kcrctab')
        check = dict(status='passed' if not bad else 'partial', symbols=len(syms[0]),
                     matched=len(entries) - len(bad), mismatched=bad[:20],
                     crc_table_confirmed=expected is not None)
    meta = dict(method='kallsyms' if fast else 'scan', kallsyms_check=check, layout=layout, base=hex(base) if base else None, relocations_applied=relocs,
                tables=[len(r) for r in cluster], table_offset=hex(entries[0]['off']),
                crc_mode=crc['mode'], crc_offset=hex(crc['start']), confidence=crc['confidence'],
                exports=len(rows))
    return rows, meta, warnings


# .ko modules
def ko_files(paths):
    for p in paths:
        if p.is_dir():
            yield from sorted(x for x in p.rglob('*') if x.name.endswith(KO_SUFFIXES))
        else:
            yield p


def path_modules(paths):
    """Yield (name, data) from .ko files, directories or Android images."""
    for path in ko_files(paths):
        d = path.read_bytes()
        if d.startswith((b'ANDROID!', b'VNDRBOOT')):
            ramdisk = split_image(d)[1]
            yield from ramdisk_modules(ramdisk)
        else:
            yield path.name, d


def open_ko(name, d):
    if name.endswith('.gz'):
        d = gzip.decompress(d)
    elif name.endswith('.xz'):
        d = lzma.decompress(d)
    elif name.endswith('.zst'):
        d = external(['zstd', '-dcq'], d)
    return Elf(d)


def parse_modules(blobs):
    """Parse each module once. Return (modules, errors)."""
    mods, errors = [], []
    for name, data in blobs:
        try:
            elf = open_ko(name, data)
            m = re.search(rb'vermagic=(\d+)\.(\d+)', elf.data(elf.by_name('.modinfo')))
            mods.append(dict(name=name, exports=ko_exports(elf, name.split('.ko')[0]),
                             imports=ko_imports(elf),
                             version=(int(m[1]), int(m[2])) if m else None))
        except (ToolError, OSError, struct.error, IndexError, ValueError, lzma.LZMAError) as e:
            errors.append(f'{name}: {e}')
    return mods, errors


def partial_rows(mods):
    """Build rows from modules alone.

    Module exports are complete. An import that no given module exports is
    listed under vmlinux, although a missing module may be its real owner.
    Its export type is not recorded in the importer, so EXPORT_SYMBOL is used.
    Symbols with conflicting CRCs are left out.
    """
    rows, seen, conflicts = {}, {}, []
    for m in mods:
        rows.update(m['exports'])
        for sym, crc in m['imports'].items():
            seen.setdefault(sym, set()).add(crc)
    for sym, crcs in seen.items():
        if sym in rows:
            crcs = crcs | {rows[sym][0]}
        if len(crcs) > 1:
            conflicts.append(sym)
            rows.pop(sym, None)
        elif sym not in rows:
            rows[sym] = (next(iter(crcs)), 'vmlinux', 'EXPORT_SYMBOL', '')
    return rows, sorted(conflicts)


def ko_imports(elf):
    """CRCs the module expects, from __versions or __version_ext_*."""
    out = {}
    d, ps = elf.data(elf.by_name('__versions')), elf.bits // 8
    for p in range(0, len(d) - 63, 64):
        crc = int.from_bytes(d[p:p + ps], 'little' if elf.e == '<' else 'big')
        out[d[p + ps:p + 64].split(b'\0')[0].decode('latin1')] = crc & 0xffffffff
    crcs = elf.data(elf.by_name('__version_ext_crcs'))
    names = elf.data(elf.by_name('__version_ext_names')).split(b'\0')
    for i in range(len(crcs) // 4):
        out[names[i].decode('latin1')] = struct.unpack_from(elf.e + 'I', crcs, i * 4)[0]
    return out


def ko_exports(elf, module):
    """Symbols the module itself exports, as Module.symvers rows."""
    syms = list(elf.symbols())
    by_name = {n: (s, v) for n, s, v in syms}
    strs = elf.data(elf.by_name('__ksymtab_strings'))
    rows = {}
    for name, shn, val in syms:
        if not name.startswith('__ksymtab_') or not 0 < shn < len(elf.sections):
            continue
        sym, sec = name[len('__ksymtab_'):], elf.sections[shn]['name']
        crc_sym = by_name.get('__crc_' + sym)
        if not crc_sym:
            continue
        cshn, cval = crc_sym
        if cshn == 0xfff1:                       # SHN_ABS (older kernels)
            crc = cval & 0xffffffff
        else:
            data = elf.data(elf.sections[cshn])
            if cval + 4 > len(data):
                continue
            crc = struct.unpack_from(elf.e + 'I', data, cval)[0]
        flags = by_name.get('__flags_' + sym)
        gpl = '_gpl' in sec or bool(flags and elf.data(elf.sections[flags[0]])[flags[1]] & 1)
        ns = ''
        nsym = by_name.get('__kstrtabns_' + sym)
        if nsym:
            ns = strs[nsym[1]:].split(b'\0')[0].decode('latin1')
        rows[sym] = (crc, module, 'EXPORT_SYMBOL_GPL' if gpl else 'EXPORT_SYMBOL', ns)
    return rows


def verify(rows, mods, errors):
    """Compare the imported CRCs of every module with the extracted ones."""
    result = dict(modules=len(mods), checked=0, matched=0, mismatched=[], unresolved=set(), errors=errors)
    modrows = {}
    for m in mods:
        modrows.update(m['exports'])
    for m in mods:
        for sym, crc in m['imports'].items():
            ref = rows.get(sym)
            if ref is None:
                if sym not in modrows:
                    result['unresolved'].add(sym)
                continue
            result['checked'] += 1
            if ref[0] == crc:
                result['matched'] += 1
            else:
                result['mismatched'].append(f"{m['name']}: {sym} image=0x{ref[0]:08x} module=0x{crc:08x}")
    result['unresolved'] = sorted(result['unresolved'])
    return result, modrows


def parse_symvers(path):
    out = {}
    for line in path.read_text().splitlines():
        f = line.split('\t')
        if len(f) >= 2 and f[0].startswith('0x'):
            out[f[1]] = int(f[0], 16)
    return out


def print_report(r):
    """Print the report as a short log."""
    def ok(msg):
        print(f'[+] {msg}')
    i, k, sc = r.get('input', {}), r.get('kernel', {}), r.get('scan')
    if i.get('container', '').startswith('android-boot'):
        ok(f"Android boot image, header version {i['header_version']}, kernel size {i['kernel_size']} bytes")
    if i.get('compression') not in (None, 'none', 'unknown'):
        ok(f"Kernel successfully decompressed ({i['compression']})")
    if i.get('image_size'):
        ok(f"Kernel image size: 0x{i['image_size']:08x}")
    if 'banner' in k:
        ok(f"Version string: {k['banner']}")
    if 'vermagic' in k:
        ok(f"Vermagic: {k['vermagic']}")
    if 'CONFIG_MODVERSIONS' in k:
        ok(f"CONFIG_MODVERSIONS: {'y' if k['CONFIG_MODVERSIONS'] else 'n'}")
    if sc:
        c = sc['kallsyms_check']
        if 'symbols' in c:
            ok(f"Found kallsyms: {c['symbols']} symbols")
        ok(f"Export tables at file offset 0x{int(sc['table_offset'], 16):08x} ({sc['layout']}, via {sc['method']})")
        ok(f"CRC table at file offset 0x{int(sc['crc_offset'], 16):08x} ({sc['crc_mode']}, confidence {sc['confidence']})")
        ok(f"Exported symbols: {sc['exports']} (tables: {' + '.join(map(str, sc['tables']))})")
        if c['status'] == 'unavailable':
            print('[!] Kallsyms cross-check not available')
        else:
            ok(f"Kallsyms cross-check: {c['matched']}/{sc['exports']} matched ({c['status']})")
    for w in r.get('warnings', []):
        print(f'[!] {w}')
    v = r.get('verification')
    if v:
        ok(f"Modules read: {v['modules']}, CRCs checked: {v['checked']}, matched: {v['matched']}, "
           f"mismatched: {v['mismatch_count']}, unresolved: {v['unresolved_count']}")
        for line in v['mismatched'][:10] + v['errors'][:10]:
            print(f'[!] {line}')
    c = r.get('compare')
    if c:
        ok(f"Reference compare: {c['common']} common, {c['crc_different']} CRC differences, "
           f"{c['only_in_reference']} only in reference, {c['only_in_image']} only in image")
    if 'error' in r:
        print(f"[!] Error: {r['error']}")
        return
    if r['status'] == 'partial_from_modules':
        print(f"[!] PARTIAL file built from {r['modules']} modules only: symbols no module uses are missing, "
              'and vmlinux export types are unknown')
    elif r['status'] == 'VERIFICATION_FAILED' or r['output'].endswith('.UNVERIFIED'):
        print('[!] CRC MISMATCH: either the module was built for a different kernel, or the extraction is wrong')
    elif r['status'] != 'verified_against_modules':
        print('[!] CRCs not yet verified against real modules (use --ko)')
    ok(f"Successfully wrote {r['rows']} symbols to {r['output']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description='boot.img/Image/vmlinux -> Module.symvers')
    ap.add_argument('input', type=Path, nargs='+',
                    help='Image, zImage, vmlinux ELF, boot, init_boot or vendor_boot image')
    ap.add_argument('-o', '--out', type=Path, default=Path('Module.symvers'), help='output file')
    ap.add_argument('--ko', type=Path, action='append', default=[], help='.ko, folder or Android image from the same device (verification)')
    ap.add_argument('--add-module-exports', action='store_true', help='add module exports to the output')
    ap.add_argument('--compare', type=Path, help='compare against a reference Module.symvers')
    ap.add_argument('--base', type=lambda s: int(s, 0), help='image start virtual address (absolute-pointer kernels)')
    ap.add_argument('--allow-unanchored', action='store_true', help='accept CRC tables whose position is not fully proven')
    ap.add_argument('--no-kallsyms', action='store_true', help='ignore kallsyms and scan the whole image')
    ap.add_argument('--json', action='store_true', help='print the report as JSON')
    ap.add_argument('--no-namespace', action='store_true', help='force 4 columns (automatic for kernels < 5.4)')
    ap.add_argument('--dump', type=Path, help='folder to save Image and kernel.config')
    args = ap.parse_args(argv)
    report = {'status': 'failed'}
    tmp = None
    try:
        tmp = tempfile.TemporaryDirectory(prefix='boot2symvers-')
        kernel, blobs, warnings = None, [], []
        for path in map(find_input, args.input):
            data, ramdisk, meta = split_image(stage_input(path, tmp.name).read_bytes())
            meta['input'] = str(path)
            if data:
                if kernel:
                    raise ToolError('more than one input contains a kernel')
                kernel = (data, meta)
            if ramdisk:
                try:
                    found = list(ramdisk_modules(ramdisk))
                    blobs += found
                    log(f'{path.name}: {len(found)} modules in ramdisk')
                except (ToolError, ValueError, zlib.error, lzma.LZMAError, OSError, IndexError) as e:
                    warnings.append(f'{path.name}: cannot read ramdisk: {e}')
        blobs += path_modules(args.ko)
        mods, errors = parse_modules(blobs)
        status, code, version = 'extracted_not_verified', 0, None

        if kernel:
            img, elf_base, report['input'] = load_kernel(*kernel)
            info, config = kernel_info(img)
            report['kernel'] = info
            if args.dump:
                args.dump.mkdir(parents=True, exist_ok=True)
                (args.dump / 'Image').write_bytes(img)
                if config:
                    (args.dump / 'kernel.config').write_bytes(config)
            if info.get('CONFIG_MODVERSIONS') is False:
                raise ToolError('IKCONFIG: CONFIG_MODVERSIONS is disabled. This kernel stores no CRCs.')
            rows, report['scan'], found = extract(img, elf_base, args.base, args.allow_unanchored,
                                                  not args.no_kallsyms)
            report['warnings'] = warnings + found
            m = re.match(r'Linux version (\d+)\.(\d+)', info.get('banner', ''))
            version = (int(m[1]), int(m[2])) if m else None
            if blobs:
                log('verifying against modules ...')
                v, modrows = verify(rows, mods, errors)
                report['verification'] = dict(v, mismatched=v['mismatched'][:30], mismatch_count=len(v['mismatched']),
                                              unresolved=v['unresolved'][:30], unresolved_count=len(v['unresolved']))
                if v['mismatched']:
                    status, code = 'VERIFICATION_FAILED', 3
                elif v['matched']:
                    status = 'verified_against_modules'
                if args.add_module_exports:
                    for k, r in modrows.items():
                        rows.setdefault(k, r)
        else:
            if not mods:
                raise ToolError('No kernel and no readable .ko modules in the input. init_boot often has '
                                'none; add vendor_boot.img or boot.img.' + ''.join(f' {e}' for e in warnings + errors[:3]))
            rows, conflicts = partial_rows(mods)
            if not rows:
                raise ToolError('The modules carry no CRCs (CONFIG_MODVERSIONS disabled?).')
            if conflicts:
                warnings.append(f'{len(conflicts)} symbols left out for conflicting CRCs, e.g. {conflicts[:5]}')
            report['warnings'] = warnings + errors[:10]
            report['modules'] = len(mods)
            status = 'partial_from_modules'
            version = next((m['version'] for m in mods if m['version']), None)

        if args.compare:
            ref = parse_symvers(args.compare)
            common = set(ref) & set(rows)
            bad = sorted(k for k in common if ref[k] != rows[k][0])
            report['compare'] = dict(common=len(common), crc_different=len(bad), examples=bad[:20],
                                     only_in_reference=len(set(ref) - set(rows)),
                                     only_in_image=len(set(rows) - set(ref)))
            if bad:
                code = 3
        out = args.out
        if status == 'partial_from_modules' and code == 0:
            out = out.with_name(out.name + '.PARTIAL')
        if code == 3:       # keep a failed result off the real file name
            out = out.with_name(out.name + '.UNVERIFIED')
        four_columns = args.no_namespace or bool(version and version < (5, 4))
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('w', newline='\n') as f:
            for name, (crc, mod, exp, ns) in sorted(rows.items()):
                tail = '' if four_columns else f'\t{ns}'
                f.write(f'0x{crc:08x}\t{name}\t{mod}\t{exp}{tail}\n')
        report.update(status=status, output=str(out), rows=len(rows))
    except (ToolError, OSError, struct.error, IndexError, zlib.error, lzma.LZMAError) as e:
        report['error'] = str(e)
        code = 2
    finally:
        if tmp:
            tmp.cleanup()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return code


if __name__ == '__main__':
    sys.exit(main())
