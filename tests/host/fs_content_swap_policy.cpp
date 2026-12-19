// Host regression coverage for the LDT-less FS content-swap default.
#include "fs_content_swap_policy.h"

#include <array>
#include <cstdio>

namespace
{

struct PolicyCase
{
    const char* overrideValue;
    bool expectedEnabled;
    const char* description;
};

} // namespace

int main()
{
    constexpr std::array cases = {
        PolicyCase{ nullptr, true, "unset defaults to safe content-swap" },
        PolicyCase{ "", true, "empty override keeps the safe default" },
        PolicyCase{ "0", false, "zero selects legacy mode" },
        PolicyCase{ "1", true, "one enables content-swap" },
        PolicyCase{ "00", true, "only an exact zero selects legacy mode" },
    };

    for(const PolicyCase& policyCase : cases)
    {
        const bool actualEnabled =
            EmuFsContentSwapEnabledByOverride(policyCase.overrideValue);
        if(actualEnabled != policyCase.expectedEnabled)
        {
            std::fprintf(stderr, "FS content-swap policy failed: %s\n",
                         policyCase.description);
            return 1;
        }
    }

    struct CodeCase
    {
        std::array<unsigned char, 10> code;
        bool reads;
        const char* description;
    };
    constexpr std::array codeCases = {
        CodeCase{ { 0x90, 0x64, 0xA0, 0x24, 0, 0, 0, 0xC3 }, true, "mov al, fs:[24h]" },
        CodeCase{ { 0x64, 0x66, 0xA1, 0x24, 0, 0, 0, 0xC3 }, true, "mov ax, fs:[24h]" },
        CodeCase{ { 0x64, 0x8A, 0x0D, 0x24, 0, 0, 0, 0xC3 }, true, "mov cl, fs:[24h]" },
        CodeCase{ { 0x64, 0x0F, 0xB6, 0x05, 0x24, 0, 0, 0, 0xC3 }, true, "movzx eax, fs:[24h]" },
        CodeCase{ { 0x64, 0xA1, 0x20, 0, 0, 0, 0xC3 }, false, "Prcb is another field" },
        CodeCase{ { 0x64, 0xA1, 0x24, 0x01, 0, 0, 0xC3 }, false, "operand 124h" },
        CodeCase{ { 0x90, 0xB8, 0x24, 0, 0, 0, 0xC3 }, false, "plain immediate" },
    };
    for(const CodeCase& codeCase : codeCases)
    {
        if(EmuCodeReadsKpcrIrql(codeCase.code.data(), codeCase.code.size()) != codeCase.reads)
        {
            std::fprintf(stderr, "KPCR.Irql scan failed: %s\n", codeCase.description);
            return 1;
        }
    }

    std::puts("FS content-swap policy: safe default and legacy opt-out verified");
    return 0;
}
