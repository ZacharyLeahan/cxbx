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
