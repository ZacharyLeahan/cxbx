#include "core/mmio_instruction.h"

#include <cstdio>
#include <initializer_list>

int main()
{
    using namespace cxbx::mmio;
    unsigned failures = 0;
    std::uint32_t device = 0, pushed = 0, stack = 0;
    unsigned reads = 0, writes = 0;
    constexpr std::uint32_t base = 0xFED00000, port = base + 0x54;
    Cpu cpu{};
    const auto run = [&](std::initializer_list<std::uint8_t> bytes, std::uint32_t fault)
    {
        std::uint8_t code[16]{};
        unsigned i = 0;
        for(auto b : bytes)
            code[i++] = b;
        reads = writes = 0;
        cpu.eip = 0x1000;
        return Execute(cpu, code, fault, [&](std::uint32_t, unsigned size)
                       { ++reads; return device & Mask(size); }, [&](std::uint32_t, unsigned size, std::uint32_t v)
                       { ++writes; device = v & Mask(size); }, [&](std::uint32_t at, std::uint32_t v)
                       { stack = at; pushed = v; });
    };
    const auto check = [&](bool ok, const char* name)
    {
        if(!ok)
        {
            std::fprintf(stderr, "FAIL: %s\n", name);
            ++failures;
        }
    };

    cpu.reg[0] = base;
    cpu.reg[4] = 0x8000;
    cpu.reg[7] = 0;
    device = 0x00010101;
    check(run({ 0xFF, 0x74, 0xB8, 0x54 }, port) && pushed == 0x00010101 && stack == 0x7FFC &&
              cpu.reg[4] == 0x7FFC && cpu.eip == 0x1004,
          "push indexed port status");
    check(run({ 0xF7, 0x44, 0xB8, 0x54, 0, 0, 1, 0 }, port) && !(cpu.eflags & ZF) &&
              cpu.eip == 0x1008 && !writes,
          "test imm32 clears ZF");
    check(run({ 0xF7, 0x44, 0xB8, 0x54, 0, 0, 2, 0 }, port) && (cpu.eflags & ZF), "test imm32 sets ZF");
    check(run({ 0xC7, 0x44, 0xB8, 0x54, 0x10, 0, 0, 0 }, port) && device == 0x10 && !reads, "store imm32 does not read");
    cpu.reg[3] = 0x00001200;
    device = 0;
    check(run({ 0x88, 0x78, 0x54 }, port) && device == 0x12, "store high byte register");
    device = 0x80;
    check(run({ 0x0F, 0xBE, 0x48, 0x54 }, port) && cpu.reg[1] == 0xFFFFFF80, "movsx byte");
    check(run({ 0x0F, 0xB6, 0x48, 0x54 }, port) && cpu.reg[1] == 0x80, "movzx byte");
    device = 0xFFFFFFFF;
    cpu.eflags = CF;
    check(run({ 0xFF, 0x40, 0x54 }, port) && device == 0 && (cpu.eflags & (CF | ZF)) == (CF | ZF), "inc keeps CF");
    device = 5;
    check(run({ 0x83, 0x78, 0x54, 0xFF }, port) && (cpu.eflags & CF) && !writes, "cmp with sign-extended immediate");
    device = 0x7FFFFFFF;
    check(run({ 0x83, 0x40, 0x54, 1 }, port) && device == 0x80000000 && (cpu.eflags & OF) && (cpu.eflags & SF), "add overflow");
    device = 0x12345678;
    cpu.reg[2] = 0xAAAA0000;
    check(run({ 0x66, 0x8B, 0x50, 0x54 }, port) && cpu.reg[2] == 0xAAAA5678 && cpu.eip == 0x1004, "16-bit load keeps high half");
    device = 8;
    check(run({ 0x0F, 0xBA, 0x70, 0x54, 3 }, port) && device == 0 && (cpu.eflags & CF), "btr clears bit");
    device = 0x1234;
    check(run({ 0xFF, 0x35, 0x54, 0, 0xD0, 0xFE }, port) && pushed == 0x1234 && cpu.eip == 0x1006, "push absolute");
    const Cpu before = cpu;
    check(!run({ 0xFF, 0x74, 0xB8, 0x58 }, port) && !reads && cpu.reg[4] == before.reg[4], "address mismatch leaves state");
    check(!run({ 0xFF, 0x50, 0x54 }, port) && !reads, "call through a device register is refused");
    std::printf("mmio instruction: %u failures\n", failures);
    return failures ? 1 : 0;
}
