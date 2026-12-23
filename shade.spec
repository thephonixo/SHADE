# -*- mode: python ; coding: utf-8 -*-
# ---------------------------------------------------------------------------
# S.H.A.D.E -> Windows EXE  (PyInstaller 6.x, one command, no code changes needed)
#
# Build (on Windows, inside this folder):
#     python -m PyInstaller --clean --noconfirm shade.spec
#   or simply double-click  build_exe.bat
#
# DEFAULT: ONEFILE  ->  dist\SHADE.exe   (a single app file, like normal software;
#                        user data still lives in shade_data\ next to it)
# OLD LAYOUT:       set SHADE_ONEDIR=1  before building to get dist\SHADE\SHADE.exe
#                   plus its _internal folder (slightly faster start, for troubleshooting)
# ---------------------------------------------------------------------------
import os

ONE_DIR = os.environ.get("SHADE_ONEDIR") == "1"

a = Analysis(
    ["start.py"],
    pathex=["."],
    binaries=[],
    datas=[
        ("shade/ui.html", "shade"),          # the whole web UI, served from the bundle
        ("default_tracker.txt", "."),        # shipped tracker codes (a copy next to the exe wins)
        ("default_bridges.txt", "."),        # shipped bridges (a copy next to the exe wins)
    ],
    hiddenimports=[],
    excludes=["tkinter", "unittest", "pydoc_data", "lib2to3"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe_kwargs = dict(
    name="SHADE",
    console=True,        # keeps today's behavior: shows the LAN codes + "keep this window open"
    icon="app_icon.ico", # user artwork, multi-size (16..256) - crisp in Explorer/taskbar/desktop
    version="version.txt",
    upx=False,           # UPX makes AV false-positives much more likely - stay clean
)

if ONE_DIR:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **exe_kwargs)
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="SHADE")
else:
    # onefile: everything (binaries + datas) goes INSIDE the exe
    exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], **exe_kwargs)
