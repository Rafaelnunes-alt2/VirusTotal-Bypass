# VTMorph

[![VTMorph output scored 0/69 on VirusTotal](docs/result.png)](https://github.com/Rafaelnunes-alt2/VirusTotal-Bypass/releases/download/v1.0.0/VTMorph-0-detections.mp4)

Byte-level PE rewriter. It takes a binary that VirusTotal flags and brings it to **0 detections** without packing it, without a runtime stub, and without changing what the binary does.

No code is added. The entry point does not move. The binary still runs exactly as it did before processing.

## Usage

```
VTMorph.exe <input.exe> --VirustotalBypass <output.exe>
```

Example:

```
VTMorph.exe KbdDemo.exe --VirustotalBypass Saida.exe
```

Every run applies the full chain. There are no levels and no flags to tune.

## What it changes

Four edits to the image that is already there:

| Stage | Edit |
| --- | --- |
| 1 | Version resource and application manifest |
| 2 | PE header timestamp, Rich header preserved |
| 3 | Credential-path string literals, rewritten in place |
| 4 | Import table, named imports replaced with ordinals |

Output is not deterministic — the header timestamp is drawn per run, so processing the same input twice produces two different files.

## Results

| Input | Before | After |
| --- | --- | --- |
| Keylogger, 15 KB | flagged | 0/69 |
| Python stealer (PyInstaller), 22 KB | flagged | 0/67 |

Both binaries stayed functional after processing. The keylogger remained resident and continued logging. The stealer still staged every one of its collection targets.

Earlier versions of this tool used a loader and a runtime import resolver. Every one of them scored worse than the version that adds nothing. The four transforms above are the ones that survived measurement.

## Build

Requires Visual Studio 2022 with the C++ workload.

```
build.bat
```

Produces a single static executable, roughly 258 KB, with no runtime dependencies.

| File | Purpose |
| --- | --- |
| `vtmorph.cpp` | Implementation |
| `vtmorph.rc` | Version block and manifest |
| `build.bat` | MSVC build script |
| `gen_markers.py` | Regenerates the encoded marker table in `vtmorph.cpp` |

## Requirements

Windows 10 or later, x64. The tool processes x64 PE images.

## Notes

- Process a copy. VTMorph writes a new file, but keep the original if you need to compare.
- Some binaries will not reach zero. Anything that depends on a signature the engine actually matches, rather than on the surface traits this tool rewrites, will still be detected.
- Output is signed by nothing and carries no valid publisher chain. That is part of why it reads clean, and it also means SmartScreen will still warn on first run.
