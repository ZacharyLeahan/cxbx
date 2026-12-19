// Policy for selecting the safe LDT-less FS content-swap mode.
#pragma once

#include <cstddef>
#include <cstring>

inline bool EmuFsContentSwapEnabledByOverride(const char* overrideValue)
{
    return overrideValue == nullptr ||
           overrideValue[0] != '0' ||
           overrideValue[1] != '\0';
}

// KPCR.Irql shares fs:[0x24] with the host TEB's ClientId.UniqueThread. Windows
// wakes SRW-lock and address waiters by that thread id, so clearing its low byte
// for the guest loses wakeups: any contended host lock taken in the guest role,
// including ntdll's own vectored-handler lock on an MMIO fault, can block its
// thread forever. Pay that price only for a title that reads the field.
// Matches fs-prefixed instructions with the absolute operand 0x24.
inline bool EmuCodeReadsKpcrIrql(const unsigned char* code, std::size_t size)
{
    static const unsigned char operand[] = { 0x24, 0, 0, 0 };
    for(std::size_t i = 2; i + sizeof(operand) <= size; ++i)
    {
        if(code[i] != operand[0] || std::memcmp(code + i, operand, sizeof(operand)) != 0)
            continue;
        const unsigned char* end = code + i;
        // mov al/eax, fs:[0x24]
        if((end[-1] == 0xA0 || end[-1] == 0xA1) &&
           (end[-2] == 0x64 || (i >= 3 && end[-2] == 0x66 && end[-3] == 0x64)))
            return true;
        // Any other instruction: ModRM selects a bare disp32 operand.
        if((end[-1] & 0xC7) != 0x05)
            continue;
        for(std::size_t back = 3; back <= 5 && back <= i; ++back)
        {
            if(end[-static_cast<std::ptrdiff_t>(back)] == 0x64)
                return true;
        }
    }
    return false;
}
