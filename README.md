# Kali Recon & Tool Launcher

A lightweight, zero-dependency Python CLI utility for Kali Linux that indexes installed security tools and executes safe Nmap reconnaissance profiles without invoking a system subshell.

## Key Features

- **3 Interactive Modes (`m` to switch):**
     - **Nmap Recon Profiles:** Pre-configured Nmap commands (Quick Scan, Service/Script Enum, Full TCP Port Scan, NSE Vulnerability Scan) with safe target input handling.
     - **Kali Desktop Applications:** Parses XDG `.desktop` entries across `/usr/share/kali-menu/applications` and `/usr/share/applications`.
     - **System `$PATH` Executables:** Indexes all executable binaries available in the user's `$PATH`.
- **Command Injection Prevention:** Strips XDG field codes (`%f`, `%u`, `%F`, etc.) and parses commands with `shlex.split()`, passing explicit `argv` lists directly to `subprocess` (`shell=False`).
- **Process Isolation:** Launches GUI and external terminal tools in detached sessions (`start_new_session=True`) while suppressing noisy GTK/Java stderr logs.

## Requirements

- Linux (tested on Kali Linux)
- Python 3.10+ (uses standard library only — no `pip` dependencies required)
- `nmap` installed in `$PATH`

## Installation & Usage

```bash
git clone [https://github.com/](https://github.com/)<your-username>/kali-recon-launcher.git
cd kali-recon-launcher
chmod +x kali_launcher.py
./kali_launcher.py
```

### CLI Options

```bash
# Start directly in Kali Desktop Applications mode filtered by "burp"
python3 kali_launcher.py --mode desktop --filter burp

# Browse all binaries in $PATH matching "nmap"
python3 kali_launcher.py --mode path --filter nmap
```

### Interactive Controls

| Key / Command | Action                                                             |
| :------------ | :----------------------------------------------------------------- |
| `<number>`    | Launch the selected tool or Nmap scan profile                      |
| `m`           | Cycle modes (`Nmap Profiles` -> `Desktop Apps` -> `PATH Binaries`) |
| `/<keyword>`  | Filter list by name, command, or category                          |
| `/`           | Clear active filter                                                |
| `n` / `p`     | Next / Previous page                                               |
| `h`           | Toggle hidden `.desktop` entries (`NoDisplay=true`)                |
| `q`           | Quit                                                               |

## Disclaimer

This tool is intended strictly for authorized penetration testing, educational labs, and personal workflow automation. Always obtain explicit permission before scanning any target.
