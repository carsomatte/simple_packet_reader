# Simple Packet Sniffer (Scapy)

This small project is a lightweight packer sniffer built in Python using Scapy. 
It captures live network traffic and inspects packets at multiple layers with optinal filtering and verbose output.

## What I Learned
Building this sniffer significantly improved my understanding of networking:

- Packet layering: Seeing Ethernet, IP, and transport-layer headers reinforced how protocols are stacked and encapsulated.
- Protocol identifcation: Seeing how protocol numbers are mapped to their actual protocol
- TCP behavior: Inspecting sequence numbers, acknowledgements, and flags helped clarify concepts 
- Handling ICMP: The ICMP types and codes showed the broadness of ICMP error reporting


## Features

- Captures live packets using Scapy's `AsyncSniffer`
- Parses and displays:
    * Ethernet headers (MAC addresses, EtherType)
    * IPv4 headers (source/destination IP, protocol)
    * ICMP (type and code, including destination unreachable details)
    * TCP (ports, sequence/ack numbers, flags)
    * UDP (ports)
    * Raw paylaod data
 - Protocol, IP, and port filtering
 - Verbose and non-verbose modes
 - Runtime statistics summary on exit

## Usage
Run with root privilges (required for packet capture):
```bash
sudo python3 packet_sniffer.py [options]
# Filtering Options


