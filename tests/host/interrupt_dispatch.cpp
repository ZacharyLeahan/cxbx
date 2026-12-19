#include "core/interrupt_dispatch.h"

#include <cstdio>

int main()
{
    using namespace cxbx::interrupt;
    unsigned failures = 0;
    const auto check = [&failures](bool value, const char* name)
    {
        if(!value)
        {
            std::fprintf(stderr, "FAIL: %s\n", name);
            ++failures;
        }
    };

    check(!HardwareLineAsserted(0, 1, false), "no source means no ISR");
    check(!HardwareLineAsserted(0x01000000, 0, false), "PMC mask blocks ISR");
    check(!HardwareLineAsserted(0x01000000, 2, false),
          "software enable is not hardware enable");
    check(!HardwareLineAsserted(0x01000000, 1, true), "HAL mask blocks ISR");
    check(HardwareLineAsserted(0x01000000, 1, false), "PCRTC asserts line");
    check(HardwareLineAsserted(0x1000, 1, false), "PGRAPH asserts same line");

    std::uint8_t irql = 0;
    bool queued = false;
    bool isrReturned = false;
    bool event = false;
    std::uint32_t pending = 1;
    std::uint32_t enable = 1;
    Dispatch(irql, 3, [&]
             {
        check(irql == 3, "ISR observes interrupt IRQL");
        enable = 0;
        queued = true;
        check(!CanDispatchDpc(irql, false), "DPC cannot run inside ISR");
        check(!event, "event is not forced signaled");
        isrReturned = true; }, [&]
             {
        check(isrReturned && queued, "deferred work follows ISR return");
        check(irql == 0, "interrupted IRQL restored before drain");
        Dispatch(irql, DispatchLevel, [&]
        {
            check(irql == 2, "DPC observes DISPATCH_LEVEL");
            check(!CanDispatchDpc(irql, false), "DPC IRQL prevents reentry");
            pending &= ~1u; // guest W1C
            event = true;
            enable = 1; // guest, not the delivery helper, re-enables master
        }, [] {});
        check(irql == 0, "interrupted IRQL restored after DPC"); });
    check(event && pending == 0 && enable == 1, "guest completes event sequence");

    pending = 1;
    enable = 0;
    Dispatch(irql, 3, [] {}, [] {});
    check(pending == 1 && enable == 0, "delivery never forces ack or unmask");

    irql = DispatchLevel;
    unsigned drains = 0;
    Dispatch(irql, 3, [] {}, [&]
             { ++drains; });
    check(irql == DispatchLevel && drains == 0,
          "raised interrupted IRQL keeps DPC deferred");
    check(!CanDispatchDpc(0, true), "active DPC prevents reentry");
    check(!CanDispatchDpc(2, false), "dispatch level defers DPC");
    check(CanDispatchDpc(0, false), "passive level permits DPC");
    struct GuestDpc
    {
        unsigned Number = 1;
    } dpc;
    PrepareDpcForInvocation(&dpc);
    check(dpc.Number == 0, "DPC dequeued before invocation");
    Dispatch(irql, DispatchLevel, [&]
             {
                 dpc.Number = 1; // callback queues itself again
             },
             [] {});
    check(dpc.Number == 1, "completion preserves callback requeue");

    auto* released = new GuestDpc;
    PrepareDpcForInvocation(released);
    Dispatch(irql, DispatchLevel, [&]
             {
        delete released; // callback can release its own storage
        released = nullptr; }, [] {});
    check(released == nullptr, "completion does not touch released DPC storage");

    GuestDpc a, b, c;
    DpcQueue<GuestDpc, 2> queue;
    check(queue.Push(&a) && queue.Push(&b) && !queue.Push(&c),
          "second interrupt source does not replace the first");
    check(queue.Pop() == &a && queue.Push(&c), "queue preserves order across wrap");
    check(queue.Remove(&b) && !queue.Remove(&b) && queue.Pop() == &c && queue.Pop() == nullptr,
          "removal keeps the other calls");
    std::printf("interrupt dispatch: %u failures\n", failures);
    return failures ? 1 : 0;
}
