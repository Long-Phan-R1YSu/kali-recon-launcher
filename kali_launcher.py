#!/usr/bin/env python3
"""Kali Security Tool Launcher & Nmap Quick-Runner.

A lightweight, dependency-free CLI launcher for Kali Linux tools and
safe Nmap reconnaissance workflows without invoking a subshell.
"""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

PAGE_PAD = 9
FIELD_CODES = set("fFuUdDnNickvm")

NMAP_PROFILES = [
    {
        "name": "Nmap: Quick Top-1000 Ports",
        "command": "nmap -T4 -F <target>",
        "args": ["nmap", "-T4", "-F"],
        "needs_target": True,
    },
    {
        "name": "Nmap: Service Version & Default Scripts",
        "command": "nmap -sC -sV -T4 <target>",
        "args": ["nmap", "-sC", "-sV", "-T4"],
        "needs_target": True,
    },
    {
        "name": "Nmap: Full TCP Port Scan (-p-)",
        "command": "nmap -p- --min-rate 1000 -T4 <target>",
        "args": ["nmap", "-p-", "--min-rate", "1000", "-T4"],
        "needs_target": True,
    },
    {
        "name": "Nmap: NSE Vulnerability Scan",
        "command": "nmap -sV --script=vuln <target>",
        "args": ["nmap", "-sV", "--script=vuln"],
        "needs_target": True,
    },
]


def app_dirs() -> list[Path]:
    home = Path.home()
    xdg_home = Path(os.environ.get("XDG_DATA_HOME", home / ".local" / "share"))
    data_dirs = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
    ordered = [Path(base) / "applications" for base in data_dirs.split(":") if base]
    ordered.extend([Path("/usr/share/kali-menu/applications"), xdg_home / "applications"])
    seen: list[Path] = []
    for directory in ordered:
        if directory not in seen:
            seen.append(directory)
    return seen


def unescape_exec(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] == "%" and i + 1 < len(text):
            code = text[i + 1]
            if code == "%":
                out.append("%")
                i += 2
                continue
            if code in FIELD_CODES:
                i += 2
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def exec_to_argv(exec_line: str) -> list[str]:
    try:
        argv = shlex.split(unescape_exec(exec_line), posix=True)
    except ValueError:
        return []
    return [part for part in argv if part]


def desktop_bool(entry: dict[str, str], key: str) -> bool:
    return entry.get(key, "").strip().lower() == "true"


def resolve_argv(argv: list[str]) -> list[str] | None:
    if not argv:
        return None
    exe = argv[0]
    if os.path.sep not in exe:
        found = shutil.which(exe)
        if not found:
            return None
        exe = found
    elif not os.access(exe, os.X_OK):
        return None
    return [exe, *argv[1:]]


def parse_desktop(path: Path, include_hidden: bool) -> dict[str, object] | None:
    entry: dict[str, str] = {}
    in_entry = False
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_entry = line == "[Desktop Entry]"
            continue
        if not in_entry or "=" not in line:
            continue
        key, value = line.split("=", 1)
        entry[key.strip()] = value.strip()

    if entry.get("Type", "Application") != "Application":
        return None
    if desktop_bool(entry, "Hidden"):
        return None
    if desktop_bool(entry, "NoDisplay") and not include_hidden:
        return None
    name = entry.get("Name", "").strip()
    argv = exec_to_argv(entry.get("Exec", ""))
    if not name or not argv or resolve_argv(argv) is None:
        return None
    return {
        "name": name,
        "argv": argv,
        "command": shlex.join(argv),
        "terminal": "yes" if desktop_bool(entry, "Terminal") else "no",
        "comment": entry.get("Comment", "").replace("\t", " "),
        "categories": entry.get("Categories", "").strip(";"),
        "needs_target": False,
    }


def load_desktop(include_hidden: bool) -> list[dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    for directory in app_dirs():
        if not directory.is_dir():
            continue
        try:
            files = sorted(directory.glob("*.desktop"))
        except OSError:
            continue
        for path in files:
            program = parse_desktop(path, include_hidden)
            if program:
                found[path.name] = program
    programs = list(found.values())
    programs.sort(key=lambda item: str(item["name"]).casefold())
    return programs


def load_nmap_profiles() -> list[dict[str, object]]:
    profiles: list[dict[str, object]] = []
    for p in NMAP_PROFILES:
        profiles.append(
            {
                "name": p["name"],
                "argv": p["args"],
                "command": p["command"],
                "terminal": "yes",
                "comment": "Nmap reconnaissance profile",
                "categories": "Network;Recon",
                "needs_target": True,
            }
        )
    return profiles


def load_path() -> list[dict[str, object]]:
    seen: set[str] = set()
    programs: list[dict[str, object]] = []
    for directory in os.environ.get("PATH", "").split(":"):
        folder = Path(directory)
        if not directory or not folder.is_dir():
            continue
        try:
            children = list(folder.iterdir())
        except OSError:
            continue
        for child in children:
            name = child.name
            if not name or name in seen or name.startswith("."):
                continue
            try:
                if not child.is_file() or not os.access(child, os.X_OK):
                    continue
            except OSError:
                continue
            seen.add(name)
            programs.append(
                {
                    "name": name,
                    "argv": [str(child)],
                    "command": str(child),
                    "terminal": "yes",
                    "comment": "",
                    "categories": "",
                    "needs_target": False,
                }
            )
    programs.sort(key=lambda item: str(item["name"]).casefold())
    return programs


def matches(program: dict[str, object], needle: str) -> bool:
    if not needle:
        return True
    haystack = " ".join(
        str(program[k]) for k in ("name", "command", "comment", "categories")
    ).casefold()
    return needle.casefold() in haystack


def term_size() -> tuple[int, int]:
    try:
        size = os.get_terminal_size()
        return size.lines, size.columns
    except OSError:
        return 24, 80


def find_terminal() -> str | None:
    for name in (
        "x-terminal-emulator",
        "qterminal",
        "xfce4-terminal",
        "gnome-terminal",
        "konsole",
        "xterm",
    ):
        found = shutil.which(name)
        if found:
            return found
    return None


def clip(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    return text[:1] if width == 1 else text[: width - 1] + "…"


def format_row(number: int, program: dict[str, object], columns: int) -> str:
    name_width = 36 if columns >= 90 else 24
    name = clip(str(program["name"]), name_width)
    mark = "N" if program.get("needs_target") else ("T" if program["terminal"] == "yes" else "G")
    prefix = f"{number:>4}  {mark}  {name:<{name_width}}  "
    return prefix + clip(str(program["command"]), max(12, columns - len(prefix) - 1))


def print_page(
    programs: list[dict[str, object]], page: int, page_size: int, needle: str, mode: str
) -> None:
    _lines, columns = term_size()
    total = len(programs)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(max(0, page), pages - 1)
    start = page * page_size
    end = min(start + page_size, total)
    if sys.stdout.isatty():
        os.system("clear")
    mode_titles = {
        "nmap": "Nmap Recon Profiles",
        "desktop": "Kali Desktop Applications",
        "path": "System PATH Executables",
    }
    filt = needle if needle else "(none)"
    print("=== Kali Recon & Tool Launcher ===")
    print(f"Mode: {mode_titles[mode]}  |  Items: {total}  |  Filter: {filt}")
    print(f"Page {page + 1}/{pages}  |  [N] Nmap Profile  [T] Terminal  [G] GUI")
    print("-" * min(columns, 92))
    if total == 0:
        print("No matching items found.")
    else:
        for number, program in enumerate(programs[start:end], start + 1):
            print(format_row(number, program, columns))
    print("-" * min(columns, 92))
    print("[number] run | [n/p] page | [/text] filter | [/] clear | [m] mode | [h] hidden | [q] quit")


def launch(program: dict[str, object], target: str | None = None) -> str | None:
    raw_argv = list(program["argv"])  # type: ignore[arg-type]
    if program.get("needs_target"):
        if not target:
            return "Target IP/hostname is required for Nmap scans."
        raw_argv.append(target)

    argv = resolve_argv(raw_argv)
    if argv is None:
        return f"Not executable or not installed: {raw_argv[0]}"

    if program.get("needs_target"):
        print(f"\n[*] Executing safely (no shell): {shlex.join(argv)}\n")
        try:
            subprocess.run(argv, check=False)
        except OSError as exc:
            return f"Execution error: {exc}"
        input("\nPress Enter to return to launcher...")
        return None

    if program["terminal"] == "yes":
        term = find_terminal()
        if term is None:
            return "No terminal emulator found. Run manually: " + shlex.join(argv)
        try:
            subprocess.Popen([term, "-e", *argv], start_new_session=True)
        except OSError as exc:
            return f"Could not open terminal: {exc}"
        return None

    try:
        subprocess.Popen(
            argv,
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        return str(exc)
    return None


def interactive(mode: str, include_hidden: bool, needle: str) -> int:
    modes = ["nmap", "desktop", "path"]
    cache: dict[str, list[dict[str, object]]] = {
        "nmap": load_nmap_profiles(),
        "desktop": load_desktop(include_hidden),
        "path": [],
    }
    page = 0
    message = ""

    while True:
        if mode == "path" and not cache["path"]:
            cache["path"] = load_path()
        shown = [item for item in cache[mode] if matches(item, needle)]
        lines, _columns = term_size()
        page_size = max(5, lines - PAGE_PAD)
        pages = max(1, (len(shown) + page_size - 1) // page_size)
        page = min(page, pages - 1)

        print_page(shown, page, page_size, needle, mode)
        if message:
            print(f"[!] {message}")
            message = ""

        try:
            choice = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if not choice:
            continue
        lowered = choice.casefold()

        if lowered in {"q", "quit", "exit"}:
            return 0
        if lowered in {"n", "next"}:
            if page < pages - 1:
                page += 1
            continue
        if lowered in {"p", "prev", "b", "back"}:
            if page > 0:
                page -= 1
            continue
        if lowered == "m":
            mode = modes[(modes.index(mode) + 1) % len(modes)]
            page = 0
            continue
        if lowered == "h":
            include_hidden = not include_hidden
            cache["desktop"] = load_desktop(include_hidden)
            page = 0
            message = f"Hidden desktop entries: {'ON' if include_hidden else 'OFF'}"
            continue
        if choice.startswith("/"):
            needle = choice[1:].strip()
            page = 0
            continue
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(shown):
                selected = shown[idx]
                target = None
                if selected.get("needs_target"):
                    try:
                        target = input("Enter target IP / domain: ").strip()
                    except (EOFError, KeyboardInterrupt):
                        print()
                        continue
                err = launch(selected, target)
                if err:
                    message = err
                else:
                    message = f"Launched: {selected['name']}"
            else:
                message = "Invalid item number."
            continue

        message = "Unknown command. Enter a number, /filter, m, n, p, or q."


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lightweight Kali Linux tool launcher & safe Nmap runner."
    )
    parser.add_argument(
        "--mode",
        choices=["nmap", "desktop", "path"],
        default="nmap",
        help="Initial view mode (default: nmap)",
    )
    parser.add_argument("--filter", default="", help="Initial search filter")
    parser.add_argument("--hidden", action="store_true", help="Include NoDisplay desktop apps")
    args = parser.parse_args()
    return interactive(args.mode, args.hidden, args.filter)


if __name__ == "__main__":
    raise SystemExit(main())