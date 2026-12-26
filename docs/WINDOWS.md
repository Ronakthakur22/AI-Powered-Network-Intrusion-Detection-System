# Running AI-NIDS on Windows (no Linux, no WSL)

You need: Windows 10 or 11 (64-bit), Python 3.10 or newer, about 500 MB of disk space.
You do **not** need a C++ compiler, Visual Studio, WSL or a virtual machine.
Replaying capture files needs no driver. Only **live** capture needs the free Npcap driver.

> **Honest status.** The Windows engine (`bin\nids_engine.exe`) was compiled for Windows from the same
> source that passes all tests on Linux, and inspected statically. It could **not be run on Windows**
> in the environment where it was built. Step 3 below checks it on your PC in under a minute; do that first.
> Live capture through Npcap is the least-tested part: see "What is verified" at the end.

## 1. Install Python
Download Python from <https://www.python.org/downloads/>. In the installer **tick "Add python.exe to PATH"**, then click Install.

## 2. Extract the project
Right-click `ai-nids.zip` → **Extract All…** into a simple folder such as `C:\ai-nids`.
(Do not run it from inside the zip viewer, and avoid OneDrive-synced folders.)

## 3. Check the engine on your PC (1 minute)
Open the folder in File Explorer, click the address bar, type `cmd` and press Enter. Then run:

```
bin\test_core.exe
```
Expected last line: `296 checks, 0 failed`. If it shows that, the engine's parser, flow tracker, rules and file reader all work on **your** Windows.

Optional integrity check (compare with `bin\SHA256SUMS.txt`):
```
certutil -hashfile bin\nids_engine.exe SHA256
```

**If Windows warns you:** the .exe is not code-signed, so SmartScreen may say "Windows protected your PC" (choose *More info → Run anyway*) and Defender may flag a packet-capture tool. If you do not want to trust a prebuilt file, build it yourself (section 9).

## 4. One-time setup
Double-click **`setup_windows.bat`**. It creates a private Python environment (`.venv`) and installs the libraries (about 2–5 minutes).

## 5. Try it (no driver needed)
In the same `cmd` window:

```
run_windows.bat doctor
run_windows.bat train --source sim
run_windows.bat replay data\demo.pcap
```
`run_windows.bat` with no arguments opens the interactive menu. Use Windows Terminal or PowerShell for the nicest dashboard; if the screen looks garbled add `--plain`.

`data\demo.pcapng` is the same demo in Wireshark's format; both work.

## 5b. Web dashboard
```
run_windows.bat web --demo --open
```
Your browser opens the dashboard (analysing the demo capture first if the database is empty). Press Ctrl+C in the window to stop it.
It listens only on your own PC. Details: `docs/WEB_DASHBOARD.md`. Not tested on Windows by the author: if it fails, send me the message.

## 6. Analyse your own Wireshark capture
Save the capture in Wireshark (*File → Save As*, either `.pcapng` or `.pcap`), then:
```
run_windows.bat replay C:\Users\you\Documents\mycapture.pcapng
```
Supported link types: Ethernet, loopback (Npcap's loopback adapter), raw IP, Linux cooked. Wi-Fi *monitor mode* captures (radiotap) are not supported; the engine tells you how many packets it had to skip.

## 7. Live capture (needs Npcap)
1. Install **Npcap** from <https://npcap.com> (free for personal use). Keep the defaults; if the installer offers *Support loopback traffic*, tick it.
2. Open Terminal / PowerShell **as Administrator** (right-click → Run as administrator) if you get a permission error.
3. Run `run_windows.bat monitor`. A numbered list of interfaces appears; type the number.
   - Windows names look like `\Device\NPF_{GUID}`; use the description (for example your Wi-Fi card) to choose.
   - The loopback adapter shows "loopback" and carries only your own computer's traffic.
4. To see something happen on loopback, open a **second** window in the project folder and run:
   ```
   .venv\Scripts\python.exe scripts\loopback_demo.py
   ```
5. Press **Ctrl+C** in the monitor to stop and save the run.

Only monitor networks you own or have permission to monitor. On a switched or Wi-Fi network you see your own PC's traffic plus broadcasts, not other devices' traffic.

## 8. Reports and alerts
```
run_windows.bat alerts
run_windows.bat evaluate
run_windows.bat report
```
Reports appear in the `reports` folder (CSV and JSON). Open them with Excel or Notepad.

## 9. Build the engine yourself (optional)
1. Install MSYS2 from <https://www.msys2.org>.
2. In the **MSYS2 UCRT64** window: `pacman -S mingw-w64-ucrt-x86_64-gcc make`
3. Add `C:\msys64\ucrt64\bin` to your Windows PATH, open a new `cmd`, and run `build_windows.bat`.
   (Or inside the MSYS2 window: `make` builds `build/nids_engine.exe`.)

## Troubleshooting

| Problem | What to do |
|---|---|
| `Python 3 was not found` | Reinstall Python and tick *Add python.exe to PATH*; open a new window |
| `Please run setup_windows.bat first` | Double-click `setup_windows.bat` |
| `bin\test_core.exe` fails or prints `FAIL` | Copy the output to me; do not continue to live capture |
| `Npcap is not installed` | Install Npcap (section 7). Replay needs no Npcap |
| `Access is denied` / permission error when capturing | Run the terminal as Administrator |
| No interfaces listed | Npcap not installed, or installed in a mode your user cannot read: reinstall Npcap |
| Antivirus deletes `nids_engine.exe` | Restore it and add the project folder to exclusions, or build it yourself |
| Dashboard characters look broken | Use Windows Terminal, or add `--plain` |
| `replay` says "unsupported link type" | The capture is Wi-Fi monitor mode; re-capture on a normal adapter |
| Alerts show nothing for HTTPS sites | Expected: encrypted payloads cannot be read by signature rules |

## How the Windows version works (for your viva)
- The C++ engine is compiled with MinGW-w64 as a fully static `.exe`; it needs only Windows' own `KERNEL32.dll` and `msvcrt.dll`.
- **Replay** uses our own `.pcap`/`.pcapng` reader (`pcap_file.cpp`), so no driver is needed.
- **Live capture** loads Npcap's `wpcap.dll` at run time (`pcap_api.cpp`), so the same `.exe` still starts on a PC without Npcap and explains what to install.
- Windows cannot send Ctrl+C to a child process the way Linux does, so the Python program stops the engine by writing `stop` to its standard input.
- Npcap's loopback adapter delivers frames with a 4-byte BSD loopback header instead of Ethernet; the parser handles it.

## What is verified (and what is not)
Verified in the build environment (Linux): the same C++ source passes 296 unit checks; the file reader gives results identical to libpcap on classic pcap and on pcapng files produced by Wireshark's own tools (`editcap`, `tshark`); the Windows `.exe` compiles with no warnings and imports only `KERNEL32.dll` and `msvcrt.dll`.

**Not verified:** running any `.exe` on real Windows or under Wine (Wine would not start in the build environment), the Windows-only code paths (Npcap loading, console, Administrator and Npcap checks in `doctor`), the `.bat` launchers, and live capture on a real Windows adapter or Npcap's loopback adapter. Your section 3 test is the first real Windows run. If anything fails, send me the exact message.
