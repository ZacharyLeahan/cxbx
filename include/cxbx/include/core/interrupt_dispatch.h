#pragma once

#include <cstdint>

namespace cxbx::interrupt
{

inline constexpr std::uint8_t DispatchLevel = 2;

// PMC status describes enabled engine sources even while master delivery is
// masked. Only the hardware-enable bit permits delivery to the CPU.
[[nodiscard]] constexpr bool HardwareLineAsserted(
    std::uint32_t pending, std::uint32_t masterEnable,
    bool systemDisabled) noexcept
{
    return pending != 0 && (masterEnable & 1u) != 0 && !systemDisabled;
}

[[nodiscard]] constexpr bool CanDispatchDpc(
    std::uint8_t irql, bool dpcActive) noexcept
{
    return irql < DispatchLevel && !dpcActive;
}

// The kernel removes a DPC from the queue before invoking it. The callback can
// requeue itself or release its storage, so no completion path may clear this
// guest field again after the callback.
template <typename Dpc>
void PrepareDpcForInvocation(Dpc* dpc) noexcept
{
    dpc->Number = 0;
}

// Invoke must handle guest faults at the emulator boundary. A queued DPC may
// not run until the ISR has completed all of its mask/ack/queue operations.
template <typename Invoke, typename Drain>
void Dispatch(std::uint8_t& currentIrql, std::uint8_t serviceIrql,
              Invoke invoke, Drain drain)
{
    const auto previousIrql = currentIrql;
    currentIrql = serviceIrql;
    invoke();
    currentIrql = previousIrql;
    if(previousIrql < DispatchLevel)
        drain();
}

} // namespace cxbx::interrupt
