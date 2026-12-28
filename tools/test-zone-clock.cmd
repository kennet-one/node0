@echo off
setlocal
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT exit /b 2
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
pushd "%~dp0.." || exit /b 1
if not exist build mkdir build
cl /nologo /std:c11 /W4 /WX tools\zone-clock-test.c /Fo:build\ /Fe:build\zone-clock-test.exe
if errorlevel 1 (popd & exit /b 1)
build\zone-clock-test.exe
set "RESULT=%errorlevel%"
popd
exit /b %RESULT%
