import pyshark
import hashlib
from datetime import datetime
import traceback
import asyncio
loop = asyncio.ProactorEventLoop()
asyncio.set_event_loop(loop)

def analyze_pcap(pcap_file):
    suspicious_packets = []
    try:
        capture = pyshark.FileCapture(pcap_file,eventloop=loop)
        for packet in capture:
            # Check for large packets (potential data exfiltration)
            if hasattr(packet, 'tcp'):
                try:
                    if int(packet.tcp.flags, 16) & 0x02 and not int(packet.tcp.flags, 16) & 0x10:
                        suspicious_packets.append((packet.number, "Possible SYN Flood", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))
                except Exception:
                    pass        
            if int(packet.length) > 1990:
                suspicious_packets.append((packet.number, "Large Packet Detected", "none", "none", "none", "none"))
            
            # Check for unusual protocols or ports
            if 'IP' in packet:
                ip_packet = packet.ip
                if hasattr(packet, 'udp'):
                    if ip_packet.proto == '17' and int(packet.udp.dstport) > 1023:
                        suspicious_packets.append((packet.number, "Suspicious UDP Tarffic", packet.ip.src, packet.ip.dst, packet.udp.srcport, packet.udp.dstport))
                if hasattr(packet, 'proto'):
                    if ip_packet.proto == '6':
                        if int(packet.tcp.dstport) not in [21, 22, 23, 80, 443, 3389]:
                            suspicious_packets.append((packet.number, "Suspicious TCP Tarffic", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))

            # Check for HTTP traffic with potentially malicious content
            if 'HTTP' in packet:
                http_packet = packet.http
                if hasattr(http_packet, 'file_data'):
                  file_hash = hashlib.sha256(http_packet.file_data.raw_value.encode()).hexdigest()
                  suspicious_packets.append((packet.number, "HTTP File Attack", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))
        if suspicious_packets:
            print("Suspicious Packets Detected:")
            print("----------------------------")
            print("Packet #\tDescription\tSource IP\tDestination IP\tSource Port\tDestination Port")
            print("----------------------------")
        for packet_data in suspicious_packets:
            print(f"{packet_data[0]}\t\t{packet_data[1]}\t{packet_data[2]}\t{packet_data[3]}\t{packet_data[4] if len(packet_data) > 4 else 'N/A'}\t{packet_data[5] if len(packet_data) > 5 else 'N/A'}")
    except Exception:
        pass

if __name__ == "__main__":
    pcap_file_path = "SYN.pcap" # Replace with your pcap file path
    analyze_pcap(pcap_file_path)
