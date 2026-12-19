#pragma once

#include <cstdint>
#include <cstring>

namespace cxbx::mmio
{

// Register order follows the x86 encoding: EAX ECX EDX EBX ESP EBP ESI EDI.
struct Cpu
{
    std::uint32_t reg[8];
    std::uint32_t eflags;
    std::uint32_t eip;
};

inline constexpr std::uint32_t CF = 1, PF = 4, AF = 0x10, ZF = 0x40, SF = 0x80, OF = 0x800;

[[nodiscard]] inline std::uint32_t Mask(unsigned size) noexcept
{
    return size == 4 ? 0xFFFFFFFFu : size == 2 ? 0xFFFFu
                                               : 0xFFu;
}

[[nodiscard]] inline std::uint32_t ReadRegister(const Cpu& cpu, unsigned index, unsigned size) noexcept
{
    if(size == 1 && index >= 4)
        return (cpu.reg[index - 4] >> 8) & 0xFF;
    return cpu.reg[index] & Mask(size);
}

inline void WriteRegister(Cpu& cpu, unsigned index, unsigned size, std::uint32_t value) noexcept
{
    if(size == 1 && index >= 4)
        cpu.reg[index - 4] = (cpu.reg[index - 4] & ~0xFF00u) | ((value & 0xFF) << 8);
    else
        cpu.reg[index] = (cpu.reg[index] & ~Mask(size)) | (value & Mask(size));
}

inline void SetResultFlags(Cpu& cpu, std::uint32_t result, unsigned size, std::uint32_t extra) noexcept
{
    result &= Mask(size);
    std::uint32_t parity = result & 0xFF;
    parity ^= parity >> 4;
    parity ^= parity >> 2;
    parity ^= parity >> 1;
    cpu.eflags &= ~(CF | PF | AF | ZF | SF | OF);
    cpu.eflags |= extra | ((parity & 1) ? 0 : PF) | (result ? 0 : ZF) |
                  ((result >> (size * 8 - 1)) ? SF : 0);
}

// Group-1 numbering: ADD OR ADC SBB AND SUB XOR CMP.
inline std::uint32_t Alu(Cpu& cpu, unsigned op, std::uint32_t a, std::uint32_t b, unsigned size) noexcept
{
    const std::uint32_t mask = Mask(size);
    const unsigned top = size * 8 - 1;
    a &= mask;
    b &= mask;
    if(op == 1 || op == 4 || op == 6)
    {
        const std::uint32_t r = op == 1 ? a | b : op == 4 ? a & b
                                                          : a ^ b;
        SetResultFlags(cpu, r, size, 0);
        return r;
    }
    const bool add = op == 0 || op == 2;
    const std::uint64_t carry = (op == 2 || op == 3) ? cpu.eflags & CF : 0;
    const std::uint64_t wide = add ? std::uint64_t(a) + b + carry : std::uint64_t(a) - b - carry;
    const std::uint32_t r = static_cast<std::uint32_t>(wide) & mask;
    const std::uint32_t overflow = add ? ~(a ^ b) & (a ^ r) : (a ^ b) & (a ^ r);
    SetResultFlags(cpu, r, size,
                   ((wide >> (size * 8)) & 1 ? CF : 0) | (((a ^ b ^ r) & 0x10) ? AF : 0) |
                       (((overflow >> top) & 1) ? OF : 0));
    return r;
}

// Execute one instruction whose memory operand faulted on a device address.
// Only forms with a single device operand are accepted; anything else returns
// false with the CPU untouched, so the caller can report it. Read and Write
// take (address, size[, value]); Push stores a dword on the guest stack.
template <typename Read, typename Write, typename Push>
bool Execute(Cpu& cpu, const std::uint8_t* code, std::uint32_t fault,
             Read read, Write write, Push push)
{
    Cpu next = cpu;
    const std::uint8_t* p = code;
    bool word = false;
    if(*p == 0x66)
    {
        word = true;
        ++p;
    }
    const unsigned wide = word ? 2 : 4;
    const auto imm = [&p](unsigned size)
    {
        std::uint32_t value = 0;
        std::memcpy(&value, p, size);
        p += size;
        return value;
    };
    const auto finish = [&]
    {
        next.eip = cpu.eip + static_cast<std::uint32_t>(p - code);
        cpu = next;
        return true;
    };

    const std::uint8_t op = *p++;
    if(op >= 0xA0 && op <= 0xA3) // mov with an absolute offset
    {
        const unsigned size = (op & 1) ? wide : 1;
        if(imm(4) != fault)
            return false;
        if(op < 0xA2)
            WriteRegister(next, 0, size, read(fault, size));
        else
            write(fault, size, ReadRegister(cpu, 0, size));
        return finish();
    }

    const bool two = op == 0x0F;
    const std::uint8_t sub = two ? *p++ : 0;
    const std::uint8_t modrm = *p++;
    const unsigned mod = modrm >> 6, r = (modrm >> 3) & 7, rm = modrm & 7;
    if(mod == 3)
        return false;
    std::uint32_t address = 0;
    if(rm == 4)
    {
        const std::uint8_t sib = *p++;
        const unsigned index = (sib >> 3) & 7, base = sib & 7;
        address = (mod == 0 && base == 5) ? imm(4) : cpu.reg[base];
        if(index != 4)
            address += cpu.reg[index] << (sib >> 6);
    }
    else
        address = (mod == 0 && rm == 5) ? imm(4) : cpu.reg[rm];
    if(mod == 1)
        address += static_cast<std::uint32_t>(static_cast<std::int8_t>(*p++));
    else if(mod == 2)
        address += imm(4);
    if(address != fault)
        return false;

    if(two)
    {
        if(sub == 0xB6 || sub == 0xB7 || sub == 0xBE || sub == 0xBF) // movzx, movsx
        {
            const unsigned size = (sub & 1) ? 2 : 1;
            std::uint32_t value = read(fault, size) & Mask(size);
            if(sub >= 0xBE && (value >> (size * 8 - 1)))
                value |= ~Mask(size);
            WriteRegister(next, r, wide, value);
            return finish();
        }
        if(sub == 0xBA && r >= 4) // bt, bts, btr, btc with an immediate bit
        {
            const std::uint32_t bit = 1u << (imm(1) & (wide * 8 - 1));
            const std::uint32_t value = read(fault, wide);
            next.eflags = (next.eflags & ~CF) | ((value & bit) ? CF : 0);
            if(r != 4)
                write(fault, wide, r == 5 ? value | bit : r == 6 ? value & ~bit
                                                                 : value ^ bit);
            return finish();
        }
        return false;
    }

    const unsigned size = (op & 1) ? wide : 1;
    if(op < 0x40 && (op & 7) < 4) // ALU between memory and register
    {
        const unsigned kind = op >> 3;
        const std::uint32_t memory = read(fault, size), value = ReadRegister(cpu, r, size);
        const bool toRegister = (op & 2) != 0;
        const std::uint32_t result = toRegister ? Alu(next, kind, value, memory, size)
                                                : Alu(next, kind, memory, value, size);
        if(kind != 7)
        {
            if(toRegister)
                WriteRegister(next, r, size, result);
            else
                write(fault, size, result);
        }
        return finish();
    }
    switch(op)
    {
        case 0x80:
        case 0x81:
        case 0x83:
        {
            const std::uint32_t value = op == 0x81
                                            ? imm(wide)
                                            : static_cast<std::uint32_t>(static_cast<std::int8_t>(imm(1)));
            const std::uint32_t result = Alu(next, r, read(fault, size), value, size);
            if(r != 7)
                write(fault, size, result);
            return finish();
        }
        case 0x84:
        case 0x85:
            Alu(next, 4, read(fault, size), ReadRegister(cpu, r, size), size);
            return finish();
        case 0x86:
        case 0x87:
        {
            const std::uint32_t value = read(fault, size);
            write(fault, size, ReadRegister(cpu, r, size));
            WriteRegister(next, r, size, value);
            return finish();
        }
        case 0x88:
        case 0x89:
            write(fault, size, ReadRegister(cpu, r, size));
            return finish();
        case 0x8A:
        case 0x8B:
            WriteRegister(next, r, size, read(fault, size));
            return finish();
        case 0xC6:
        case 0xC7:
            if(r != 0)
                return false;
            write(fault, size, imm(size));
            return finish();
        case 0xF6:
        case 0xF7:
            if(r == 0)
            {
                const std::uint32_t value = imm(size);
                Alu(next, 4, read(fault, size), value, size);
                return finish();
            }
            if(r == 2) // not
            {
                write(fault, size, ~read(fault, size) & Mask(size));
                return finish();
            }
            return false;
        case 0xFE:
        case 0xFF:
            if(r < 2) // inc and dec keep CF
            {
                const std::uint32_t result = Alu(next, r ? 5 : 0, read(fault, size), 1, size);
                next.eflags = (next.eflags & ~CF) | (cpu.eflags & CF);
                write(fault, size, result);
                return finish();
            }
            if(op == 0xFF && r == 6 && !word)
            {
                next.reg[4] -= 4;
                push(next.reg[4], read(fault, 4));
                return finish();
            }
            return false;
        default:
            return false;
    }
}

} // namespace cxbx::mmio
