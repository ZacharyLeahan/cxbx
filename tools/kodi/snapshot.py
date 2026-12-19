"""Read-only snapshots of a controlled CXBX probe's own Windows child process."""
import ctypes as c
from pathlib import Path
import struct
import subprocess
import psutil
from symbolize import resolve, symbols


def read(handle, address, length):
    data = c.create_string_buffer(length)
    if c.windll.kernel32.ReadProcessMemory(handle, c.c_void_p(address), data, length, None):
        return data.raw
    return b''


def read_stack(handle, esp, limit=16384):
    """Read up to limit bytes, stopping at the end of the committed stack."""
    data = b''
    while len(data) < limit:
        size = min(4096-((esp+len(data)) & 4095), limit-len(data))
        part = read(handle, esp+len(data), size)
        if not part:
            break
        data += part
    return data[:len(data) & ~3]


def host_names(child, addresses, symbolizer):
    """Name Cxbx.dll return addresses using its PDB. Offsets only without LLVM."""
    base, path = None, None
    for mapping in child.memory_maps(grouped=False):
        if Path(mapping.path).name.lower() == 'cxbx.dll':
            start = int(mapping.addr, 16)
            if base is None or start < base:
                base, path = start, mapping.path
    if base is None:
        return {}
    ours = sorted(a for a in addresses if 0 <= a-base < 0x4000000)
    names = {a: f'Cxbx.dll+0x{a-base:x}' for a in ours}
    if symbolizer and ours:
        text = subprocess.run([symbolizer, '--relative-address', '--no-inlines', '--basenames',
                               '--output-style=GNU', '-f', '-C', f'--obj={path}'],
                              input='\n'.join(hex(a-base-1) for a in ours)+'\n',
                              capture_output=True, text=True).stdout.splitlines()
        for a, function, line in zip(ours, text[::2], text[1::2]):
            if function != '??':
                names[a] = f'{function} {line}'
    return names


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


def capture(proc, index, symbolizer=None):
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
            esp = int(regs['esp'], 16)
            candidates, host = [], []
            for position, (value,) in enumerate(struct.iter_unpack('<I', read_stack(handle, esp))):
                guest = index[1][0] <= value < index[0]
                if not guest and not 0x10000000 <= value < 0x14000000:
                    continue
                code = read(handle, value-6, 6)
                if len(code) == 6 and (code[1]==232 or code[:2]==b'\xff\x15' or code[4]==255):
                    if guest:
                        candidates.append([hex(value), resolve(index, value)])
                    else:
                        host.append(value)
            # A thread parked on an SRW lock keeps the lock address in EDI. Show the
            # lock word and the first wait block, which tells held from lost wakeup.
            lock = read(handle, int(regs['edi'], 16), 4)
            if len(lock) == 4:
                word, = struct.unpack('<I', lock)
                block = read(handle, word & ~15, 32) if word & 2 else b''
                regs['edi_lock'] = [hex(word)]+[hex(x) for x, in struct.iter_unpack('<I', block)]
            regs['host_returns'] = host[:16]
            regs['possible_returns'] = candidates[:12]
            states[hex(thread.id)] = regs
        names = host_names(child, {a for r in states.values() for a in r['host_returns']}, symbolizer)
        for regs in states.values():
            regs['host_returns'] = [names.get(a) for a in regs['host_returns'] if a in names]
        return dict(threads=states, gpu=gpu(handle, child))
    finally:
        k.CloseHandle(handle)
