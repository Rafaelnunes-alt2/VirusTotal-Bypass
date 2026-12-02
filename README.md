# VTMorph

[![VTMorph output scored 0/69 on VirusTotal](docs/result.png)](https://github.com/Rafaelnunes-alt2/VirusTotal-Bypass/releases/download/v1.0.0/VTMorph-0-detections.mp4)

Byte-level PE rewriter for Windows. Takes a flagged binary to 0/69 on VirusTotal
without packing it, wrapping it in a stub, or breaking what it does.

[**Watch the demo**](https://github.com/Rafaelnunes-alt2/VirusTotal-Bypass/releases/download/v1.0.0/VTMorph-0-detections.mp4) · [**Download**](https://github.com/Rafaelnunes-alt2/VirusTotal-Bypass/releases/tag/v1.0.0)

Verified on a 15 KB keylogger (0/69) and on a 22 KB Python stealer compiled with
PyInstaller (0/67). Both still fully functional after processing — the keylogger
stays resident and logs, the stealer still stages all seven of its collection
targets.

```
VTMorph 1.0.0
  input                 Exemplo.exe (20992 bytes, x64)
  output                Saida.exe
  [1/4] identity               version + manifest (1 -> 2 resources)
  [2/4] timestamp              rewritten, Rich header kept
  [3/4] string literals        15 rewritten in place (457 bytes)
  [4/4] import table           55 of 81 resolved by ordinal

  size                  20992 -> 22528 bytes
  entry point           0x2a80 -> 0x2a80
  sha256                69d7d0192a8e464c8603f8793f80710d6c55100e5f97b3ac0ab2449412ba6d4a
```

## What it does

Four stages, applied in order. Every one is an edit to the existing image.

| Stage | Edit |
|---|---|
| Identity | Adds a version resource and an application manifest |
| Timestamp | Replaces the PE header timestamp, keeps the Rich header |
| Literals | Case-flips credential-path and registry-key literals in `.rdata` / `.data` |
| Imports | Rewrites name imports to ordinal imports, scrubs the dead hint/name entries |

No code is added. No section is moved beyond `.rsrc`. No import is added. The
entry point does not move. Windows resolves paths and registry keys without
regard to case, so the flipped literals name the same objects at runtime.

## Usage

```
VTMorph.exe <input.exe> [output.exe] [--VirusTotalBypass]

VTMorph.exe Exemplo.exe
VTMorph.exe Exemplo.exe Saida.exe
VTMorph.exe Exemplo.exe --VirusTotalBypass Saida.exe
```

The flag is optional and accepted in any position, in any casing. The full
pipeline is the default, and omitting the output path writes `<input>_out.exe`
beside the source. `-h`, `--help` and `/?` print usage.

## Build

```
build.bat
```

MSVC 2022, C++17, static CRT, `/W4 /permissive- /OPT:NOICF`. `build.bat` locates
the toolset through `vswhere` and falls back to the standard install paths. One
command, one output, no dependencies.

| File | Purpose |
|---|---|
| `vtmorph.cpp` | Implementation |
| `vtmorph.rc` | Version block and manifest |
| `build.bat` | MSVC build script |
| `gen_markers.py` | Regenerates the encoded marker table in `vtmorph.cpp` |

The build is not byte-reproducible against the shipped binary — the header
timestamp is drawn per run, so a fresh compile differs in a handful of bytes
and in the resulting hash.

## Requirements

Windows 10 or later, x64. The tool processes x64 PE images.

## Notes

- Ordinals are resolved from the `System32` of the machine running VTMorph.
  Output is intended for the same Windows major version.
- API sets (`api-ms-win-*`, `ext-ms-*`) are skipped — no file in System32, no
  export table to read.
- Managed .NET assemblies are rejected. Their literals live in IL metadata, not
  in a PE string table.
- Output is non-deterministic by design: the timestamp is drawn per run, so two
  runs over the same input produce different hashes.
- The shipped `VTMorph.exe` was processed by VTMorph. Running it on itself is a
  supported and tested path.
- `gen_markers.py` rewrites the encoded marker table in `vtmorph.cpp` in place.
  Edit the plaintext list, run it, rebuild.
- Some binaries will not reach zero. Anything the engine matches through a real
  signature, rather than through the surface traits this tool rewrites, stays
  detected.
- Output carries no publisher signature. That is part of why it reads clean, and
  it also means SmartScreen warns on first run.
