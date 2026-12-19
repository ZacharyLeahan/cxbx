# Private Kodi XBE debugging on Windows

Use Python 3.10+ from the repository root. Build the runtime from this branch or unpack the entire Windows artifact from its Kodi Windows runtime workflow. CI only builds public source. Keep the ZIP, extracted files, linker outputs, logs and frames outside all checkouts. Use a trusted ZIP containing KodiOmega/default.xbe and supply its known SHA-256 independently.

```powershell
python -B tools/kodi/test_probe.py
$zip = 'C:\private\release.zip'
$sha = 'replace-with-expected-sha256'
$exe = 'C:\runtimes\cxbx.exe'
$out = 'C:\private\run-001'
python -B tools/kodi/probe.py $zip $sha $out --run $exe --seconds 90
Get-Content "$out\report.json"
```

Choose a fresh directory for every run. Omit --run for staging and a source audit only. The probe checks extracted bytes and reads retail XBE imports. A dispatch entry can still be incomplete. Compare the runtime and XBE hashes between runs. The runtime hash covers the EXE only. The watchdog allows ten additional seconds and can terminate the launched process tree.

The probe runs batch mode, sets CXBX_DEFAULT_XBE_ON_DISC for this process to report a disc-root default.xbe to XODK, and requests NV2A traces and draw dumps for frames 0 through 3. See cxbx.log, report.json (exceptions and D: messages) and tmp\cxbx_nv2a_draw. Draw dumps may show intermediate surfaces. Vectored exceptions can be handled. Check the process exit status before attributing a failure to an exception. Attach a Windows x86 debugger to the guest process for a first-chance access violation.

Exit 1 indicates a runtime failure or watchdog stop, 2 indicates missing capture evidence. A zero exit never certifies Home. Inspect the images for readable text and repeat a controller movement to check that focus changes and returns. Compare against the same release on hardware.

## Resolve a guest code address

Add `--symbols C:\private\xbmc C:\private\matching.map` to the launch command for automatic exception lookup in report.json.

Use the original pre-conversion PE and its matching LLD map. Replace the sample address with a guest PC from your log.

```powershell
python -B tools/kodi/symbolize.py "$out\hdd\E\Apps\KodiOmega\default.xbe" C:\private\xbmc C:\private\matching.map 0x123456
```

The resolver checks PE code bytes against the XBE and looks for the entry point in the map. Results are nearest symbols. Confirm the map comes from the same link and verify suspected callers against disassembly.

## Run Home with a controller and debug it

session.py turns on the settings Kodi needs (software NV2A raster, emulated OHCI controller with interrupts, calibrated clock), plays a controller script, saves about one frame a second and watches for a stall. It needs psutil.

```powershell
$symbols = 'C:\private\xbmc', 'C:\private\matching.map'
python -B tools/kodi/session.py $zip $sha C:\private\browse-001 --run $exe --symbols @symbols --input tools/kodi/browse.txt --seconds 125
```

Exit 0 means frames kept arriving until the deadline without a fault, 1 an exception, early exit or no frame, 3 a stall. Look at the frames in tmp as well. browse.txt visits Photos and the movie folder chooser three times. Each entry is milliseconds@0xBUTTONS[,A,B,...] and entries need semicolons.

A stall saves two snapshots two seconds apart. Each thread has its registers, guest return candidates (possible_returns) and, with --symbolizer llvm-symbolizer.exe, Cxbx functions from the PDB (host_returns). A thread whose registers match in both files is blocked. EDI often holds the address of a contended Windows lock: edi_lock shows 0x0 when the lock is free, so a thread still parked on it lost its wakeup.

Add `--window` to watch live and use an XInput gamepad. The picture is in the window titled "NV2A software rasterizer"; the second Cxbx window stays blank for Kodi. There is no keyboard mapping for this controller. Ctrl+C ends a session early and reports it as failed, because it did not reach the deadline.

### GDB breakpoints and watchpoints

Guest code runs natively at its linked addresses, so an ordinary GDB can debug it. Install the MinGW GDB (`mingw-w64-x86_64-gdb` in MSYS2), start a session with `--stall 0`, and attach to the guest pid it prints.

```powershell
gdb -nx -p 1234 -x tools/kodi/attach.gdb
```

Then `xbreak 0x2e9870`, `continue`, `xregs`, `bt`, `stepi`, `xwatch 0x159e738` and `detach`. Find addresses in the map and name them with symbolize.py. There are four hardware slots in total. A watchpoint stops just after the instruction that changed the value, on whichever guest thread did it. Use hardware breakpoints, because software ones rewrite guest code. Kodi pauses while GDB holds it and continues after detach.

Threads run in parallel here. The real console has one CPU, so a race seen only in Cxbx may not exist there, and the reverse. The guest ISR and DPC threads do not exclude other guest threads that raised IRQL.

Cxbx mounts every drive letter it knows, so Kodi's folder chooser lists more drives than a console does. Screens otherwise match the other two emulators closely, including the +16 video-range offset that Kodi applies in its second register combiner stage.
