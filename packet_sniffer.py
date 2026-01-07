from scapy.all import *
from functools import partial
import ipaddress
import argparse
import time

# mapping of protocols
proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
icmp_map = {0: "ECHO REPLY", 8: "ECHO REQUEST", 3: "DESTINATION UNREACHABLE"}
dst_unreachable_map = {0: "network unreachable", 1: "host unreachable", 3: "port unreachable", 4: "fragmentation needed", 5: "source route failed", 6: "destination network unknown", 7: "destination host unknown"}

# summary variables
stats = {"total":0, "tcp":0, "udp":0, "icmp":0}

def sniff_packet(packet, verbose):
    stats["total"] += 1

    # non-verbose only updates statistics
    if not verbose:
        update_stats(packet)
        return
    
    if packet.haslayer(Ether):
        print("##ETHERNET##")

        src_mac = packet[Ether].src
        dst_mac = packet[Ether].dst
 
        eth_type = packet[Ether].type
        eth_type_mapped = ETHER_TYPES[eth_type]
        
        print(
            f"dst = {dst_mac}\n"
            f"src = {src_mac}\n"
            f"type: {eth_type_mapped}"
        )
       
    if packet.haslayer(IP):
        print("  ##IPv4##")

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        proto = packet[IP].proto
        proto_mapped = proto_map.get(proto, "OTHER")
        
        print(
            f"  dst = {dst_ip}\n"
            f"  src = {src_ip}\n"
            f"  proto = {proto_mapped}"
        )

    if packet.haslayer(ICMP):
        stats["icmp"] += 1

        print("    ##ICMP##")

        icmp_type = packet[ICMP].type
        icmp_type_mapped = icmp_map.get(icmp_type)

        print(f"    type = {icmp_type_mapped}")

        if  icmp_type == 3:
            icmp_code = packet[ICMP].code
            icmp_code_mapped = dst_unreachable_map.get(icmp_code, icmp_code)
            print(f"    code = {icmp_code_mapped}")
           
    if packet.haslayer(TCP):
        stats["tcp"] += 1

        print("    ##TCP##")

        sport = packet[TCP].sport
        dport = packet[TCP].dport
        seq = packet[TCP].seq
        ack = packet[TCP].ack
        flag = packet[TCP].flags
        
        print(
            f"    source port = {sport}\n"
            f"    destination port = {dport}\n"
            f"    sequence = {seq}, acknowledgement = {ack}\n"
            f"    flag = {flag}"
        )
    
    if packet.haslayer(UDP):
        stats["udp"] += 1

        print("    ##UDP##")

        sport = packet[UDP].sport
        dport = packet[UDP].dport 
         
        print(
            f"    source port = {sport}\n"
            f"    destination port = {dport}"
        )

    if packet.haslayer(Raw):
        print("      ##RAW##")


        # We want to save computional performance if verbose is set to off
        raw_data = packet[Raw].load
        dump = hexdump(raw_data, dump=True)
        
        indent = "      "
        for line in dump.splitlines():
            print(indent + line)
    print("--------------------------")


'''
Update statistics without dealing with print statements in sniff_packet(packet)
Used when --no-verbose flag is set
'''
def update_stats(pkt):
    if pkt.haslayer(ICMP):
        stats["icmp"] += 1
    if pkt.haslayer(TCP):
        stats["tcp"] += 1
    if pkt.haslayer(UDP):
        stats["udp"] += 1

'''
Check for valid TCP/UDP port to be used as a filter
'''
def valid_port(value):
    port = int(value)
    if not (0 < port <= 65535):
        raise argparse.ArgumentTypeError("Port must be 1–65535")
    return port

'''
Check for valid IP address to be used as a filter
'''
def valid_ip(ip_str):
    try:
        ipaddress.IPv4Address(ip_str)
        return ip_str
    except ipaddress.AddressValueError:
        raise argparse.ArgumentTypeError("Invalid IP address")

'''
Create a filter with options for protocol, ip address, and port
'''
def create_filter(protocol, ip, port):
    filters = []
    
    if protocol:
        filters.append(protocol)
    if ip:
        filters.append(f"host {ip}")
    if port:
        filters.append(f"port {port}")
    return " and ".join(filters)


'''
Print simple statistics after receiving Ctrl+C
'''
def summary(amt_of_ports_shown = 2):
    print(f"Packets Captured: {stats["total"]}")

    if stats["tcp"] > 0:
        print(f"TCP: {round(stats["tcp"]/stats["total"]*100)}%")
    if stats["udp"] > 0:
        print(f"UDP: {round(stats["udp"]/stats["total"]*100)}%")
    if stats["icmp"] > 0:
        print(f"ICMP: {round(stats["icmp"]/stats["total"]*100)}%")


def main():
    parser = argparse.ArgumentParser(description="Packet Capture")
    parser.add_argument('--protocol', '--proto', type=str.lower, choices=['tcp','udp','icmp'], help='Filter by protocol')
    parser.add_argument('--ip', type=valid_ip, help='Filter by source or destination IP')
    parser.add_argument('--port', '--p', type=valid_port, help='Filter by TCP/UDP port')
    parser.add_argument('--no-verbose', action='store_false', dest='verbose', default=True, help="Disable verbose output")

    args = parser.parse_args()
    
    fil = create_filter(args.protocol, args.ip, args.port)
    
    sniffer = AsyncSniffer(iface="", filter=fil, prn=partial(sniff_packet, verbose=args.verbose), store=False)
    try: 
        print("Sniffing... Ctrl+C to stop")
        time.sleep(1)
        sniffer.start()
        while True:
            pass
    except KeyboardInterrupt:
            pass
    finally:
            sniffer.stop()
            summary()
        
if __name__=='__main__':
    main()
