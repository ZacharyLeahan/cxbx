"""Read-only snapshots of a controlled CXBX probe's own Windows child process."""
import ctypes as c
from pathlib import Path
import struct
import psutil
from symbolize import resolve, symbols


def read(handle, address, length):
    data = c.create_string_buffer(length)
    if c.windll.kernel32.ReadProcessMemory(handle, c.c_void_p(address), data, length, None):
        return data.raw
    return b''


def thread_state(thread_id):
    k = c.windll.kernel32
    thread = k.OpenThread(0x4a, False, thread_id)
    if not thread:
        return {}
    try:
        ctx = (c.c_uint32 * 179)()
        ctx[0] = 0x10003
        if k.SuspendThread(thread) == -1:
            return {}
        try:
            if not k.Wow64GetThreadContext(thread, ctx):
                return {}
        finally:
            k.ResumeThread(thread)
        return {name: f'{value:08x}' for name, value in zip(
            'edi esi ebx edx ecx eax ebp eip cs eflags esp ss'.split(), ctx[39:])}
    finally:
        k.CloseHandle(thread)


def gpu(handle, child):
    # Find the private CXBX DLL register table by its slot stride and MMIO keys.
    values = {}
    for mapping in child.memory_maps(grouped=False):
        if Path(mapping.path).name.lower() != 'cxbx.dll' or 'w' not in mapping.perms:
            continue
        start = int(mapping.addr,16)
        data = read(handle, start, mapping.rss)
        for offset in (0x100, 0x140, 0x2080, 0x2100, 0x2140, 0x8100, 0x9100, 0x400100, 0x400140, 0x600100, 0x600140, 0x600800):
            key = struct.pack('<I', 0xfd000000+offset)
            for i in range(0, len(data), 1):
                i = data.find(key, i)
                if i < 0 or i+12 > len(data):
                    break
                if data[i+8:i+12] == b'\1\0\0\0':
                    values[f'{offset:06x}'] = data[i+4:i+8][::-1].hex()
                    break
                break
    return values


def capture(proc, index):
    child, = psutil.Process(proc.pid).children()
    k = c.windll.kernel32
    handle = k.OpenProcess(0x410, False, child.pid)
    if not handle:
        raise c.WinError()
    try:
        states = {}
        for thread in child.threads():
            regs = thread_state(thread.id)
            if not regs:
                continue
            regs['symbol'] = resolve(index, int(regs['eip'], 16))
            stack = read(handle, int(regs['esp'],16), 1024)
            candidates = []
            for value, in struct.iter_unpack('<I', stack):
                if index[1][0] <= value < index[0]:
                    code = read(handle, value-6, 6)
                    if len(code) == 6 and (code[1]==232 or code[:2]==b'\xff\x15' or code[4]==255):
                        candidates.append([hex(value), resolve(index, value)])
            regs['possible_returns'] = candidates[:12]
            states[hex(thread.id)] = regs
        return dict(threads=states, gpu=gpu(handle, child))
    finally:
        k.CloseHandle(handle)

