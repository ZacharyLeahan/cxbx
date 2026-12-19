# Attach a MinGW GDB to a running Cxbx guest process:
#   gdb -nx -p PID -x tools/kodi/attach.gdb
# Guest code runs natively at its linked addresses, so an address from the map
# or symbolize.py is a breakpoint address. "detach" lets the title carry on.
set pagination off
set confirm off
# The attach itself interrupts one thread.
handle SIGINT nostop noprint nopass
# Cxbx services device registers and privileged instructions from its own
# exception handler. Both must reach it. Use "handle SIGSEGV stop print pass"
# to look at a real fault, and expect ordinary MMIO stops as well.
handle SIGSEGV nostop noprint pass
handle SIGILL nostop noprint pass
# Hardware breakpoints leave guest bytes unchanged, which the MMIO decoder and
# HLE pattern scans read. The CPU provides four, shared with watchpoints.
define xbreak
  hbreak *$arg0
end
document xbreak
xbreak 0xADDRESS: hardware breakpoint on a guest address.
end
define xwatch
  watch *(unsigned int*)$arg0
end
document xwatch
xwatch 0xADDRESS: stop after any thread changes this guest dword.
end
define xregs
  info registers
  x/6i $pc
  x/12wx $esp
end
document xregs
Registers, next instructions and the top of the guest stack.
end
