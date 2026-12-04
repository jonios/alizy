#!/usr/bin/env python3
"""Alizy's NSIS template = Tauri's built-in template with one change.

Tauri's installer runs the previous version's uninstaller before installing
when the user keeps the default "uninstall before installing" choice, and
passes `/UPDATE` to it only in updater mode. Alizy's uninstall hook removes
the service and the kill switch unless it sees `/UPDATE`, so a manual upgrade
would drop protection while files are replaced. Because an installer always
installs right after running the old uninstaller, Alizy's template always
passes `/UPDATE` there.

The template is taken from the installed @tauri-apps/cli native module so it
always matches the bundler that renders it.

  nsis-template.py           write src-tauri/windows/installer.nsi
  nsis-template.py --check   fail if the committed file differs (CI)
"""
import glob
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
OUT = ROOT / "src-tauri/windows/installer.nsi"
START = b"Unicode true\nManifestDPIAware true"
END = b'  !insertmacro SetLnkAppUserModelId "$DESKTOP\\${PRODUCTNAME}.lnk"\nFunctionEnd\n'
OLD = b'      ${IfThen} $UpdateMode = 1 ${|} StrCpy $R1 "$R1 /UPDATE" ${|} ; append /UPDATE\n'
NEW = (
    b"      ; Alizy: an installer always installs right after running the old\n"
    b"      ; uninstaller, so it is an upgrade: keep the service and kill switch.\n"
    b'      StrCpy $R1 "$R1 /UPDATE" ; append /UPDATE\n'
)


def template() -> bytes:
    mods = sorted(glob.glob(str(ROOT / "node_modules/@tauri-apps/cli-*/*.node")))
    if not mods:
        sys.exit("nsis-template: @tauri-apps/cli native module not found (run npm ci)")
    blob = pathlib.Path(mods[0]).read_bytes()
    if blob.count(START) != 1:
        sys.exit(f"nsis-template: template start not found exactly once in {mods[0]}")
    s = blob.index(START)
    e = blob.find(END, s)
    if e < 0:
        sys.exit("nsis-template: template end not found (Tauri changed its template?)")
    t = blob[s : e + len(END)]
    if t.count(OLD) != 1:
        sys.exit("nsis-template: the /UPDATE line to patch was not found exactly once; review Tauri's new template")
    return t.replace(OLD, NEW)


def main() -> None:
    t = template()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_bytes() != t:
            sys.exit(f"nsis-template: {OUT.relative_to(ROOT)} is stale; run scripts/release/windows/nsis-template.py")
        print("nsis-template: up to date")
        return
    OUT.write_bytes(t)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(t)} bytes)")


if __name__ == "__main__":
    main()
