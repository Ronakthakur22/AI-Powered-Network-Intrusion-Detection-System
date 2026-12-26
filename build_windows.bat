@echo off
rem OPTIONAL: rebuild bin\nids_engine.exe yourself. Needs g++ (MinGW-w64), for example from MSYS2.
rem Most people do not need this: a prebuilt bin\nids_engine.exe is included.
cd /d "%~dp0"
where g++ >nul 2>nul
if errorlevel 1 goto nogpp
if not exist bin mkdir bin
g++ -std=c++17 -O2 -Wall -Wextra -Icpp\third_party\pcap -static -pthread -o bin\nids_engine.exe cpp\src\main.cpp cpp\src\pcap_api.cpp cpp\src\parser.cpp cpp\src\flow_table.cpp cpp\src\signature.cpp cpp\src\behavior.cpp cpp\src\pcap_file.cpp -Wl,--whole-archive -lpthread -Wl,--no-whole-archive -lws2_32
if errorlevel 1 goto failed
g++ -std=c++17 -O2 -Wall -Wextra -Icpp\third_party\pcap -Icpp\src -static -pthread -o bin\test_core.exe cpp\tests\test_core.cpp cpp\src\parser.cpp cpp\src\flow_table.cpp cpp\src\signature.cpp cpp\src\behavior.cpp cpp\src\pcap_file.cpp -Wl,--whole-archive -lpthread -Wl,--no-whole-archive -lws2_32
if errorlevel 1 goto failed
echo Built bin\nids_engine.exe and bin\test_core.exe
echo Check it with:  bin\test_core.exe
exit /b 0

:nogpp
echo g++ was not found. Either use the prebuilt bin\nids_engine.exe, or install MSYS2 from https://www.msys2.org
echo then in the "MSYS2 UCRT64" window run:  pacman -S mingw-w64-ucrt-x86_64-gcc
echo and add C:\msys64\ucrt64\bin to your PATH.
exit /b 1

:failed
echo Build failed. Copy the error message above and ask for help.
exit /b 1
