"""Check StriveLabs' layout assumptions against GGST's actual x64 code.

Usage: python tools/verify_game_layout.py --exe PATH [--pid GAME_PROCESS_ID]
Steam encrypts .text on disk; use --pid with the game running for that build.
Only reads process memory. No third-party Python packages are needed.
"""
import argparse
import ctypes
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
GAME_FRAME_OFFSET = int(re.search(r'GameFrameOffset\s*=\s*(0x[0-9A-Fa-f]+)',
                                 (ROOT / 'include/game/arcsys.h').read_text(encoding='utf-8'))[1], 16)


def u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def mapped_image(path, pid):
    file = path.read_bytes()
    nt = u32(file, 0x3c)
    if file[:2] != b'MZ' or file[nt:nt + 4] != b'PE\0\0':
        raise ValueError('Not a PE executable')
    optional = nt + 24
    size = u32(file, optional + 56)
    headers = u32(file, optional + 60)
    image = bytearray(size)
    image[:headers] = file[:headers]
    sections = []
    table = optional + struct.unpack_from('<H', file, nt + 20)[0]
    for i in range(struct.unpack_from('<H', file, nt + 6)[0]):
        at = table + 40 * i
        virtual_size, rva, raw_size, raw_at = struct.unpack_from('<IIII', file, at + 8)
        image[rva:rva + raw_size] = file[raw_at:raw_at + raw_size]
        if u32(file, at + 36) & 0x20000000:
            sections.append((rva, rva + virtual_size))
    if pid:
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        psapi = ctypes.WinDLL('psapi', use_last_error=True)
        kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        psapi.EnumProcessModules.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_ulong, ctypes.c_void_p]
        handle = kernel.OpenProcess(0x410, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            modules = (ctypes.c_void_p * 1024)()
            needed = ctypes.c_ulong()
            if not psapi.EnumProcessModules(handle, modules, ctypes.sizeof(modules), ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
            base = modules[0]
            for lo, hi in sections:
                buffer = ctypes.create_string_buffer(hi - lo)
                read = ctypes.c_size_t()
                if not kernel.ReadProcessMemory(handle, base + lo, buffer, hi - lo, ctypes.byref(read)):
                    raise ctypes.WinError(ctypes.get_last_error())
                if read.value != hi - lo:
                    raise ValueError('Incomplete executable-section read')
                image[lo:hi] = buffer.raw
        finally:
            kernel.CloseHandle(handle)
    return image, sections


def scans(relative, marker):
    text = (ROOT / relative).read_text(encoding='utf-8')
    text = text[text.index(marker):]
    return [(bytes.fromhex(m[1].replace('\\x', '')), m[2]) for m in re.finditer(
        r'\.scan\(\s*"((?:\\x[0-9a-fA-F]{2})+)"\s*,\s*"([x?]+)"', text)]


def matches(image, sections, signature):
    data, mask = signature
    if len(data) != len(mask):
        raise ValueError('Signature/mask length mismatch')
    pattern = b''.join(b'.' if c == '?' else re.escape(bytes([v])) for v, c in zip(data, mask))
    return [lo + m.start() for lo, hi in sections for m in re.finditer(pattern, image[lo:hi], re.S)]


def unique(image, sections, signature):
    hits = matches(image, sections, signature)
    if len(hits) != 1:
        raise ValueError(f'Expected one native signature match, got {len(hits)}; '
                         'Steam builds need --pid to read decrypted code')
    return hits[0]


def guard(image, sections):
    signatures = scans('src/game/arcsys.cpp', 'void ASWValidateLayout()')[:4]
    walker, model, save, frame = [unique(image, sections, sig) for sig in signatures]
    if (u32(image, walker + 3) != 0x1338 or u32(image, model + 3) != 0x43f0
            or image[save + 0x1c:save + 0x1f] != b'\x48\x69\xf0'
            or u32(image, save + 0x1f) != 0x8760
            or u32(image, frame + 2) != GAME_FRAME_OFFSET):
        raise ValueError('Unsupported native layout')
    return walker, model, save, frame


def verify(image, sections):
    walker, model, save, frame = guard(image, sections)
    print('PASS startup guard: script cursor 0x1338, model link 0x43F0, slot stride 0x8760')
    print(f'PASS native frame increment: GameFrame at 0x{GAME_FRAME_OFFSET:X}')
    replay = scans('src/core/replay_manager.cpp', 'void initialize(GameState&')
    # SaveBackup, Rollback, cleanup call site, five link functions, danger show/hide,
    # key mapper and replay manager getter must each resolve unambiguously.
    addresses = [unique(image, sections, signature) for signature in replay[:12]]
    rollback = addresses[1]
    if b'\x4c\x69\xf0\x60\x87\x00\x00' not in image[rollback:rollback + 0x80]:
        raise ValueError('Rollback does not use 0x8760 slots')
    if (image[save + 0xa8:save + 0xab] != b'\x48\x8b\x96'
            or u32(image, save + 0xab) != 0x3eb0
            or u32(image, save + 0xbe) != 0x3eb8):
        raise ValueError('Snapshot buffer pointers moved')
    link_fx = addresses[3]
    if b'\x48\x89\x86\x18\x44\x00\x00' not in image[link_fx:link_fx + 0x400]:
        raise ValueError('Native effect link is not 0x4418')
    print('PASS native rollback, snapshot pointers, effect/model links and repair signatures')
    flag_sites = matches(image, sections, replay[12])
    if not flag_sites:
        raise ValueError('Native key mapper flag call sites missing')
    getters = {site + 5 + struct.unpack_from('<i', image, site + 1)[0] for site in flag_sites}
    if len(getters) != 1:
        raise ValueError('Key mapper call sites resolve different getters')
    getter = getters.pop()
    if image[getter:getter + 3] != b'\x0f\xb6\x05' or image[getter + 7] != 0xc3:
        raise ValueError('Flag getter has changed')
    flag = getter + 7 + struct.unpack_from('<i', image, getter + 3)[0]
    print(f'PASS key mapper flag: {len(flag_sites)} call sites agree on RVA 0x{flag:X}')
    for name, at, old in [('script cursor', walker + 3, 0x12e8),
                           ('model link', model + 3, 0x43a0), ('slot stride', save + 0x1f, 0x8750),
                           ('frame counter', frame + 2, 0x3e7c)]:
        original = image[at:at + 4]
        struct.pack_into('<I', image, at, old)
        try:
            try:
                guard(image, sections)
            except ValueError:
                pass
            else:
                raise AssertionError(f'Guard accepted stale {name}')
        finally:
            image[at:at + 4] = original
    print('PASS regression: startup guard rejects stale script, model, slot and frame-counter layouts')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--pid', type=int)
    args = parser.parse_args()
    image, sections = mapped_image(args.exe, args.pid)
    verify(image, sections)


if __name__ == '__main__':
    main()
