# Skynet Transparency Grid

Standalone Windows edition. Preview a layout, tile floating VS Code editors, or restore their previous positions. The preview does not move windows.

1. Install VS Code Insiders or a compatible VS Code 1.110+ build and Python 3.10+ for Windows. The py launcher must be on PATH, or specify the executable in Transparency Grid: Python Executable.
2. Select Install from VSIX in Extensions and choose skynet-transparency-grid-3.4.9.vsix.
3. Run Transparency Grid Panel from the Command Palette. Select files, tile count and starting side, then select Apply Layout or Restore / Undo.
4. If you have the full Skynet extension, use its built-in grid instead. Do not enable both in one profile.

This edition does not include the Skynet worker backend, Gemini relay, or automatic workbench placement.

## 3.4.9

All detected displays are included. Restore verifies the actual window state and measured rectangle instead of reporting success when geometry differs. The standalone edition never moves non-owned applications or an ambient workbench; it reports partly covered tiles rather than lowering unrelated windows. The package uses the included proprietary license; public download does not grant an open-source license.
