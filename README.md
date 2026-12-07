# reac-ndisapi

Run Roland's **REAC Driver (S-RDK)** on Windows 10 and 11.

Roland's REAC ASIO driver depends on `rdeandis.sys`, a Roland build of NT Kernel's
Windows Packet Filter driver. It is an NDIS 5.x driver, and Windows 8 and later won't load it,
so REAC Panel can't find the network and nothing records.

This project replaces one file, Roland's `ndisapi.dll`, with a compatible implementation
that talks to the **current, signed Windows Packet Filter driver** from NT Kernel instead.
REAC.dll, REAC Panel and the rest of Roland's software are left untouched.

> **Status (v2.0):** working with REAC Driver 2.0 (REAC.dll 2.0.0.000) on 64-bit Windows 11,
> recording into **Reaper** and **Waves Tracks Live**.

---

## Requirements

- 64-bit Windows 10 or 11 (32-bit Windows is not supported)
- [Roland REAC Driver 2.0 (S-RDK)](https://proav.roland.com/global/products/s-rdk/)
- [NT Kernel Windows Packet Filter](https://www.ntkernel.com/windows-packet-filter/download/) 3.6.2 or later
- A wired Ethernet adapter connected to your REAC network

## Installation

### 1. Install the Roland REAC Driver

Download and install **REAC Driver Version 2.0** from Roland's S-RDK page:
<https://proav.roland.com/global/products/s-rdk/>

You must accept Roland's software licence agreement to download it.

### 2. Install the NT Kernel Windows Packet Filter driver

Download and install the **x64** Windows Packet Filter package, version **3.6.2 or later**:
<https://www.ntkernel.com/windows-packet-filter/download/>

Don't use 3.6.1: its drivers can fail to load because their signing certificate has expired.
Reboot if the installer asks you to.

### 3. Rename Roland's `ndisapi.dll`

Rename `ndisapi.dll` to `ndisapi.dll.old` in **both** of these folders:

```
C:\Program Files\Roland\REACDriver\ndisapi.dll        ->  ndisapi.dll.old
C:\Program Files (x86)\Roland\REACDriver\ndisapi.dll  ->  ndisapi.dll.old
```

### 4. Copy in the replacement DLLs

Download the latest release (or build it yourself, see [Building](#building)) and copy:

| From this repo | To |
|---|---|
| `out/x64/ndisapi.dll` | `C:\Program Files\Roland\REACDriver\` |
| `out/x86/ndisapi.dll` | `C:\Program Files (x86)\Roland\REACDriver\` |

The 64-bit DLL serves 64-bit DAWs, and the 32-bit DLL serves 32-bit hosts and REAC Panel's
32-bit components. Install both.

### 5. Start REAC Panel

Open REAC Panel, select the Ethernet adapter connected to your REAC network, and check that
the status reaches **Locked**. Then select the REAC ASIO driver in your DAW.

---

## Verifying and troubleshooting

The DLL writes diagnostics with `OutputDebugString`. To see them, run
[Sysinternals DebugView](https://learn.microsoft.com/sysinternals/downloads/debugview)
with **Capture → Capture Win32** turned on, then start REAC Panel or your DAW.

A healthy start looks like this:

```
[reac-ndisapi] [tid ...] v2.0 x64 loaded into reaper.exe (pid ...), signal-rate emulation ON, trace OFF
[reac-ndisapi] [tid ...] CNdisApi("RDEANDIS") obj ... -> \\.\NDISRD opened (err 0)
[reac-ndisapi] SetHwPacketFilter(adapter 1, 0x20) -> 1
[reac-ndisapi] SetAdapterMode(adapter 1, 0x58) -> 1
[reac-ndisapi] SetPacketEvent(adapter 1, event ...) -> 1
[reac-ndisapi] SetPacketSignalRate(adapter 1, 96) emulated
[reac-ndisapi] pump for adapter 1 started (rate 96)
[reac-ndisapi] rx 4000/s (REAC bcast 4000/s), REAC wakes ~42/s, empty .../s, pumped 4000/s, ring drops 0/s, ...
```

| What you see | What it means |
|---|---|
| No `[reac-ndisapi]` lines at all | Roland's original `ndisapi.dll` is still being loaded. Check step 3 in both folders. |
| `FAILED (err 2)` | The Windows Packet Filter driver isn't installed or isn't running. Repeat step 2. |
| `FAILED (err 5)` | Access denied. Run REAC Panel or your DAW as administrator. |
| `-> 0` after `SetAdapterMode` or `SetPacketEvent` | The adapter handle was rejected. Reselect the adapter in REAC Panel. |
| `rx` near 0/s | No packets are being delivered. Check the selected adapter and the cable. |
| `rx` normal but `REAC bcast` near 0/s | Traffic is arriving but it isn't REAC. Wrong adapter, or REAC isn't reaching this port. |
| `rx err` or `tx err` above 0 | Send the DebugView log with your bug report. |

### The DAW freezes when you select REAC

Some hosts load **every** registered ASIO driver when they build their device list, not just
the one you pick. Waves Tracks Live does this through PortAudio. If any installed ASIO driver
hangs while loading, the whole host freezes, and it looks like REAC's fault.

On the test machine, a leftover virtual sound card driver (`Digisyn-vSndCard`) hung Tracks
Live every time REAC was selected, while Reaper, which loads only the chosen driver, was fine.

1. List the registered ASIO drivers (admin Command Prompt):
   ```
   reg query HKLM\SOFTWARE\ASIO /s
   ```
2. For any driver you don't use, back up its entry and remove it from the list. The software
   stays installed; double-click the `.reg` file to restore it:
   ```
   reg export "HKLM\SOFTWARE\ASIO\<name>" "%USERPROFILE%\Desktop\<name>.reg"
   reg delete "HKLM\SOFTWARE\ASIO\<name>" /f
   ```
3. If the host still freezes, create a dump while it's frozen (Task Manager → Details →
   right-click the process → **Create dump file**) and attach it to your bug report, together
   with the DebugView log. The dump shows which driver the host is stuck loading.

Run **one REAC host at a time** (REAC Panel or one DAW). Each one registers its own packet
event on the adapter, and two of them on the same adapter can compete for the same packets.

### Roland's network driver entry

If Roland's installer added the "Roland Ethernet Audio Network Driver" to your network
adapter, it does nothing on Windows 10 or 11. You can leave it or uninstall it from the
adapter's Properties.

---

## How it works

REAC.dll imports 13 functions from `ndisapi.dll`. This DLL re-implements those 13 functions,
with the same C++ export names, on top of the stock Windows Packet Filter driver:

| | Roland stack | Stock driver (3.6.x) | What the replacement does |
|---|---|---|---|
| Device | `\\.\RDEANDIS` | `\\.\NDISRD` | Opens `NDISRD` when REAC asks for `RDEANDIS` |
| Control codes | `0x830020C0`... | Same | Passes them through |
| Adapter list, mode, event and OID structures | WinpkFilter 3.0.8 | Same layout | Passes them through |
| Frame data in the packet buffer | +0x14 (x86) / +0x1C (x64) | +0x34 | Copies each packet through a buffer in the driver's layout |
| `SetPacketSignalRate` | Roland-only control code `0x830030C0` | Doesn't exist | Emulated: wakes REAC once every N packets |
| 32-bit callers on 64-bit Windows | Converted to 64-bit structures | Same | Converts to 64-bit structures |

`SetPacketSignalRate` tells Roland's driver to wake REAC once every N packets (REAC asks for 96)
instead of on every packet. The stock driver can't do that, so the DLL runs a small high-priority
thread per adapter that moves packets from the driver into a buffer and wakes REAC once every N.
To turn this off and wake REAC on every packet, set the environment variable
`REAC_NDISAPI_SIGNALRATE=0`.

The device is opened for overlapped I/O, like Roland's DLL, so REAC's threads can use the
driver at the same time.

Set `REAC_NDISAPI_TRACE=1` to log every call. Any driver call that takes longer than 100 ms
is always logged as `SLOW IOCTL`.

Adapter handles given to REAC are small integers (1–32) that map to the driver's 64-bit
handles. The table is refreshed every time REAC lists the adapters.

## Changelog

**v2.0**
- Emulates `SetPacketSignalRate` as Roland's driver did: a per-adapter pump thread buffers
  packets and wakes REAC once every N (REAC asks for 96, about 42 wake-ups a second at 48 kHz)
  instead of on every packet.
- Opens the device for overlapped I/O like Roland's DLL, so REAC's threads can use the driver
  concurrently.
- Diagnostics: thread IDs, host process and build on load, `SLOW IOCTL` warnings,
  `REAC_NDISAPI_TRACE=1` per-call tracing, `REAC_NDISAPI_SIGNALRATE=0` to turn the emulation off.

**v1.0**
- First release: the 13 `CNdisApi` functions REAC.dll imports, on the stock Windows Packet
  Filter driver, for 32-bit and 64-bit REAC.dll.

## Related

[`reac-fakeslave`](#) is a separate Windows tool that joins a REAC network as a slave box, so
a stagebox on **M** has a complete network and can be controlled. It is built on FreeREAC's
libreac and is **GPL-3.0**, so it is kept outside this MIT-licensed repository.

## Building

The DLLs are built with mingw-w64 (on Linux or WSL):

```sh
sudo apt install gcc-mingw-w64-i686 gcc-mingw-w64-x86-64
sh build.sh
# -> out/x86/ndisapi.dll, out/x64/ndisapi.dll
```

| File | Purpose |
|---|---|
| `ndisapi_reac.c` | The implementation (one source for both architectures) |
| `ndisapi_x86.def` | 32-bit export names (MSVC `thiscall` mangling) |
| `ndisapi_x64.def` | 64-bit export names |
| `build.sh` | Builds both DLLs |

---

## Licensing and legal

**This repository contains only original code.** It does not include or redistribute any Roland
software or any NT Kernel driver. You download both yourself from their publishers and accept
their licence terms when you do.

### Roland REAC Driver (S-RDK)

S-RDK is a discontinued Roland product. REAC Driver 2.0 is offered as a free download, and it is
covered by the **Roland Software License Agreement** shown on the download page. Among other
things, that agreement:

- limits use to a single computer at a time, and allows one backup copy
- prohibits unauthorised copying, uploading to another network and distribution
- prohibits loaning, renting, leasing, sublicensing or transferring the software to a third party
- prohibits modifying, reverse engineering, decompiling or disassembling the software

**Don't add Roland's files** (REAC.dll, REACPanel.exe, REACResource.dll, Roland's `ndisapi.dll`,
`rdeandis.sys`, or the installer) to this repository or its releases.
Point users to Roland's download page instead.

### NT Kernel Windows Packet Filter

- The **driver installers** are free for non-commercial personal use, educational use and
  commercial evaluation. Commercial use and redistribution of the driver need a paid licence.
  See <https://www.ntkernel.com/windows-packet-filter/licensing/>.
- The **NDISAPI user-mode library and SDK** source
  ([github.com/wiresock/ndisapi](https://github.com/wiresock/ndisapi)) is MIT-licensed,
  © 2018 Vadim Smirnov. This project doesn't include that code. Its structure layouts and
  control codes were checked against the SDK's public `Common.h`.

Using this project for commercial work (for example, recording paid gigs) is commercial use of
the Windows Packet Filter driver under NT Kernel's terms. Check whether you need a licence.

### This project

Released under the licence in [`LICENSE`](LICENSE).

This project is not affiliated with, endorsed by, or supported by Roland Corporation or
NT Kernel. "Roland", "REAC" and "V-Mixing System" are trademarks of Roland Corporation.
"Windows Packet Filter" and "WinpkFilter" are trademarks of NT Kernel.
Use at your own risk.
