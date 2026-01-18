#!/usr/bin/env python3
"""
Network Packet Sniffer - Educational Tool

This script demonstrates how to capture and analyze network packets using Python.
It's intended for educational purposes to understand network protocols and traffic.
"""

import socket
import struct
import textwrap

def format_multi_line(prefix, string, size=80):
    """Format a string with a prefix and wrap it to the specified size."""
    size -= len(prefix)
    if isinstance(string, bytes):
        string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
        if size % 2:
            size -= 1
    return '\n'.join([prefix + line for line in textwrap.wrap(string, size)])

def ethernet_frame(data):
    """Unpack Ethernet frame."""
    dest_mac, src_mac, proto = struct.unpack('! 6s 6s H', data[:14])
    return get_mac_addr(dest_mac), get_mac_addr(src_mac), socket.htons(proto), data[14:]

def get_mac_addr(bytes_addr):
    """Format MAC address."""
    bytes_str = map('{:02x}'.format, bytes_addr)
    return ':'.join(bytes_str).upper()

def ipv4_packet(data):
    """Unpack IPv4 packet."""
    version_header_length = data[0]
    version = version_header_length >> 4
    header_length = (version_header_length & 15) * 4
    ttl, proto, src, dest = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
    return version, header_length, ttl, proto, ipv4_addr(src), ipv4_addr(dest), data[header_length:]

def ipv4_addr(addr):
    """Format IP address."""
    return '.'.join(map(str, addr))

def icmp_packet(data):
    """Unpack ICMP packet."""
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    return icmp_type, code, checksum, data[4:]

def tcp_segment(data):
    """Unpack TCP segment."""
    (src_port, dest_port, sequence, acknowledgment, offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
    offset = (offset_reserved_flags >> 12) * 4
    flag_urg = (offset_reserved_flags & 32) >> 5
    flag_ack = (offset_reserved_flags & 16) >> 4
    flag_psh = (offset_reserved_flags & 8) >> 3
    flag_rst = (offset_reserved_flags & 4) >> 2
    flag_syn = (offset_reserved_flags & 2) >> 1
    flag_fin = offset_reserved_flags & 1
    
    return src_port, dest_port, sequence, acknowledgment, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data[offset:]

def udp_segment(data):
    """Unpack UDP segment."""
    src_port, dest_port, size, checksum = struct.unpack('! H H H H', data[:8])
    return src_port, dest_port, size, checksum, data[8:]

def main():
    """Main function to start packet sniffing."""
    print("Network Packet Sniffer - Educational Tool")
    print("Press Ctrl+C to stop capturing...")
    print()
    
    # Create raw socket to capture packets
    # Note: On Windows, raw sockets have limitations and may not capture all traffic
    try:
        # Use AF_INET for Windows compatibility
        conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        
        # Get local IP address
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        
        # Bind to local IP
        conn.bind((local_ip, 0))
        
        # Enable promiscuous mode on Windows (requires admin rights)
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        
    except PermissionError:
        print("ERROR: Need administrator privileges to run this script.")
        print("On Linux/Mac: Run with 'sudo python packet_sniffer.py'")
        print("On Windows: Run PowerShell/CMD as Administrator")
        print("Right-click on Command Prompt or PowerShell and select 'Run as administrator'")
        return
    except OSError as e:
        print(f"OS Error creating socket: {e}")
        print("Raw sockets on Windows may require specific network adapter permissions.")
        print("On Linux/Mac: Use 'sudo python packet_sniffer.py'")
        print("On Windows: Make sure you're running as Administrator")
        return
    except Exception as e:
        print(f"Error creating socket: {e}")
        return

    try:
        while True:
            raw_data, addr = conn.recvfrom(65536)
            dest_mac, src_mac, eth_proto, data = ethernet_frame(raw_data)
            
            print('\n' + '-' * 60)
            print('Ethernet Frame:')
            print(f'Destination: {dest_mac}, Source: {src_mac}, Protocol: {eth_proto}')
            
            # IPv4
            if eth_proto == 8:
                print('IPv4 Packet:')
                (version, header_length, ttl, proto, src, dest, data) = ipv4_packet(data)
                
                print(f'Version: {version}, Header Length: {header_length}, TTL: {ttl}')
                print(f'Protocol: {proto}, Source: {src}, Destination: {dest}')
                
                # ICMP
                if proto == 1:
                    icmp_type, code, checksum, data = icmp_packet(data)
                    print('ICMP Packet:')
                    print(f'Type: {icmp_type}, Code: {code}, Checksum: {checksum}')
                    print('Data:')
                    print(format_multi_line('\t\t', data))
                
                # TCP
                elif proto == 6:
                    src_port, dest_port, sequence, acknowledgment, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data = tcp_segment(data)
                    print('TCP Segment:')
                    print(f'Source Port: {src_port}, Destination Port: {dest_port}')
                    print(f'Sequence: {sequence}, Acknowledgment: {acknowledgment}')
                    print('Flags:')
                    print(f'\tURG: {flag_urg}, ACK: {flag_ack}, PSH: {flag_psh}, RST: {flag_rst}, SYN: {flag_syn}, FIN: {flag_fin}')
                    print('Data:')
                    print(format_multi_line('\t\t', data))
                
                # UDP
                elif proto == 17:
                    src_port, dest_port, size, checksum, data = udp_segment(data)
                    print('UDP Segment:')
                    print(f'Source Port: {src_port}, Destination Port: {dest_port}, Length: {size}')
                    print('Data:')
                    print(format_multi_line('\t\t', data))
                
                # Other protocols
                else:
                    print('Other IPv4 Protocol')
                    print('Data:')
                    print(format_multi_line('\t\t', data))
            
            # Other protocols (ARP, etc.)
            else:
                print('Other Protocol')
                print('Data:')
                print(format_multi_line('\t\t', data))
    
    except KeyboardInterrupt:
        print("\n\nPacket capture stopped by user.")
        try:
            # Disable promiscuous mode on Windows
            conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        except:
            pass  # Ignore errors when disabling promiscuous mode
        conn.close()
        print("Socket closed.")

if __name__ == '__main__':
    main()