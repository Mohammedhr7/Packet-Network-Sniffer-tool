# Network Packet Sniffer

This is an educational network packet sniffer tool written in Python. It captures and analyzes network packets passing through your network interface.

## Description

The packet sniffer captures raw network packets and displays detailed information about their structure, including:
- Ethernet frame details (MAC addresses, protocol)
- IPv4 packet information (source/destination IPs, TTL, protocol)
- Transport layer details for TCP, UDP, and ICMP protocols
- Raw data payload

## Requirements

- Python 3.x
- Administrator privileges (required to create raw sockets for packet capture)
- Windows: Raw sockets have limitations compared to Linux/Mac

## How to Run

**On Linux/Mac:**
```bash
sudo python packet_sniffer.py
```

**On Windows:**
Run Command Prompt or PowerShell as Administrator, then:
```cmd
python packet_sniffer.py
```

**Note for Windows users:** Due to Windows limitations, the packet sniffer may not capture all network traffic. Some network adapters may have restrictions on raw socket usage.

## Important Notes

⚠️ **Legal Disclaimer:** This tool is intended for educational purposes only. Only use it on networks you own or have explicit permission to test. Unauthorized packet capture may violate privacy laws and network policies.

- The script requires administrator privileges to capture packets
- Captured data may include sensitive information
- Use responsibly and ethically
- Be aware of local laws and regulations regarding network monitoring

## Features

- Real-time packet capture and analysis
- Support for Ethernet, IPv4, TCP, UDP, and ICMP protocols
- Detailed packet header information
- Formatted display of packet contents