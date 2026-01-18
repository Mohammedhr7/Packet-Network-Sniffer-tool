@echo off
echo Network Packet Sniffer - Educational Tool
echo NOTE: This script must be run as Administrator to capture packets
echo.
echo Press any key to start the packet sniffer...
pause > nul

python packet_sniffer.py

echo.
echo Packet sniffing stopped.
echo Press any key to exit...
pause > nul