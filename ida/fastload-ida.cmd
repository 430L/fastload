@echo off
rem Opens a file in IDA with fastload, without installing it: drop an exe or dll on this file, or pass its path.
rem Your IDA folder has to be in the IDADIR environment variable, for example (once, then open a new window):
rem   setx IDADIR "C:\Program Files\IDA Professional 9.3"
if not defined IDADIR (
    echo Set the IDADIR environment variable to your IDA folder first. See the top of this file.
    pause
    exit /b 1
)
rem Before IDA 9.0, 64-bit files need ida64.exe.
set "IDA=%IDADIR%\ida64.exe"
if not exist "%IDA%" set "IDA=%IDADIR%\ida.exe"
if not exist "%IDA%" (
    echo There is no ida.exe in "%IDADIR%".
    pause
    exit /b 1
)
if not defined IDAUSR set "IDAUSR=%APPDATA%\Hex-Rays\IDA Pro"
set "IDAUSR=%~dp0.;%IDAUSR%"
start "" "%IDA%" %*
