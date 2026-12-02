@echo off
rem Builds VTMorph as a single native executable.
rem
rem /MT links the static CRT, so the result has no VC++ redistributable
rem dependency and no import of vcruntime140.dll or msvcp140.dll - two of the
rem names that make a packaged payload look like a packaged payload.
rem
rem /MANIFEST:NO because vtmorph.rc supplies the manifest; letting the linker
rem also embed one produces two RT_MANIFEST entries and Windows refuses the
rem image with a side-by-side error.
rem
rem /OPT:NOICF is deliberate. Identical code folding makes MSVC emit chained
rem UNWIND_INFO entries, which several PE parsers fail to walk. The 13 KB it
rem costs buys a clean exception directory, and a clean exception directory is
rem the whole point of this program.

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"

if exist "!VSWHERE!" (
    for /f "usebackq tokens=*" %%i in (`"!VSWHERE!" -latest -products * ^
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 ^
        -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" (
            set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
        )
    )
)

if not defined VCVARS (
    for %%d in (
        "%ProgramFiles%\Microsoft Visual Studio\2022\Community"
        "%ProgramFiles%\Microsoft Visual Studio\2022\Professional"
        "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise"
        "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools"
    ) do (
        if exist "%%~d\VC\Auxiliary\Build\vcvars64.bat" (
            set "VCVARS=%%~d\VC\Auxiliary\Build\vcvars64.bat"
        )
    )
)

if not defined VCVARS (
    echo error: no Visual Studio installation with the C++ toolset was found
    echo        install "Desktop development with C++" or run this from a
    echo        Developer Command Prompt
    exit /b 1
)

call "!VCVARS!" >nul 2>&1
if errorlevel 1 (
    echo error: vcvars64.bat failed
    exit /b 1
)

rc /nologo /fo vtmorph.res vtmorph.rc
if errorlevel 1 exit /b 1

cl /nologo /O2 /std:c++17 /EHsc /MT /W4 /permissive- /utf-8 ^
   vtmorph.cpp vtmorph.res ^
   /Fe:VTMorph.exe ^
   /link /SUBSYSTEM:CONSOLE /DYNAMICBASE /NXCOMPAT /OPT:REF /OPT:NOICF ^
         /MANIFEST:NO /INCREMENTAL:NO
if errorlevel 1 exit /b 1

del /q vtmorph.obj vtmorph.res 2>nul
echo.
for %%f in (VTMorph.exe) do echo built %%~nxf  %%~zf bytes
