import hashlib
import os
import struct
import sys


def inspect(path):
    size = os.path.getsize(path)
    with open(path, "rb") as file:
        header = file.read(64)
        assert header[:6] == b"\x7fELF\x02\x01", "not ELF64 little-endian"
        assert struct.unpack_from("<H", header, 18)[0] == 62, "not x86-64"
        phoff, shoff = struct.unpack_from("<QQ", header, 32)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", header, 54)
        assert phentsize == 56 and shentsize == 64 and shstrndx < shnum
        assert phoff + phentsize * phnum <= size and shoff + shentsize * shnum <= size
        file.seek(phoff)
        phdrs = [struct.unpack("<IIQQQQQQ", file.read(56)) for _ in range(phnum)]
        file.seek(shoff)
        shdrs = [struct.unpack("<IIQQQQIIQQ", file.read(64)) for _ in range(shnum)]
        names_entry = shdrs[shstrndx]
        assert names_entry[4] + names_entry[5] <= size
        file.seek(names_entry[4])
        names = file.read(names_entry[5])
        sections = []
        for sh in shdrs:
            assert sh[0] < len(names)
            end = names.find(b"\0", sh[0])
            assert end != -1
            name = names[sh[0]:end].decode("utf-8")
            sections.append((name, sh))
    return header, phdrs, sections


original, stripped = sys.argv[1:]
head_a, ph_a, sections_a = inspect(original)
head_b, ph_b, sections_b = inspect(stripped)
assert ph_a == ph_b, "program headers changed"
assert head_a[:40] == head_b[:40] and head_a[48:60] == head_b[48:60], "unexpected ELF header change"
assert all(not name.startswith(".debug_") for name, _ in sections_b), "debug section remains"
allowed = []
for name, sh in sections_a:
    if name.startswith(".debug_") and sh[2] & 2:
        assert name == ".debug_gdb_scripts", "unexpected allocated debug section"
        start, length = sh[4], sh[5]
        assert length > 0
        containers = [ph for ph in ph_a if ph[0] == 1 and ph[2] <= start and start + length <= ph[2] + ph[5]]
        assert len(containers) == 1 and not (containers[0][1] & 1), "debug data in executable segment"
        with open(stripped, "rb") as file:
            file.seek(start)
            remaining = length
            while remaining:
                chunk = file.read(min(remaining, 1024 * 1024))
                assert chunk and not any(chunk), "removed debug bytes are not zero"
                remaining -= len(chunk)
        allowed.append((start, start + length))
allowed.extend([(40, 48), (60, 64)])
loads = [ph for ph in ph_a if ph[0] == 1]
assert loads and any(ph[1] & 1 for ph in loads), "missing executable PT_LOAD"
with open(original, "rb") as a, open(stripped, "rb") as b:
    for ph in loads:
        offset, remaining = ph[2], ph[5]
        a.seek(offset)
        b.seek(offset)
        digest_a, digest_b = hashlib.sha256(), hashlib.sha256()
        while remaining:
            n = min(remaining, 1024 * 1024)
            x, y = bytearray(a.read(n)), bytearray(b.read(n))
            assert len(x) == n and len(y) == n, "truncated PT_LOAD"
            for start, end in allowed:
                lo, hi = max(start, offset), min(end, offset + n)
                if lo < hi:
                    x[lo - offset:hi - offset] = bytes(hi - lo)
                    y[lo - offset:hi - offset] = bytes(hi - lo)
            digest_a.update(x)
            digest_b.update(y)
            offset += n
            remaining -= n
        assert digest_a.digest() == digest_b.digest(), "unexpected loadable segment mismatch"
        print("verified PT_LOAD flags", ph[1], "SHA256", digest_a.hexdigest())
print("verified allowed changes: ELF section metadata and zeroed non-executable .debug_gdb_scripts")
