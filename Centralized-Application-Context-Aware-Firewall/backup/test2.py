import pyshark
import sys
import asyncio
loop = asyncio.ProactorEventLoop()
asyncio.set_event_loop(loop)

def analyze_pcap(pcap_file):
    try:
        capture = pyshark.FileCapture(pcap_file,eventloop=loop)
    except FileNotFoundError:
        print(f"Error: File not found: {pcap_file}")
        sys.exit(1)
    except Exception as e:
         print(f"An error occurred while opening the pcap file: {e}")
         sys.exit(1)

    suspicious_packets = []
    
    for packet in capture:
        if hasattr(packet, 'tcp'):
            if int(packet.tcp.flags, 16) & 0x02 and not int(packet.tcp.flags, 16) & 0x10:
                suspicious_packets.append((packet.number, "Possible SYN Flood", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))
            elif int(packet.tcp.flags, 16) & 0x10 and not int(packet.tcp.flags, 16) & 0x02:
                  suspicious_packets.append((packet.number, "Possible ACK Scan", packet.ip.src, packet.ip.dst, packet.tcp.srcport, packet.tcp.dstport))
        elif hasattr(packet, 'dns'):
            if packet.dns.flags_response == '0':
                suspicious_packets.append((packet.number, "DNS Query without Response", packet.ip.src, packet.ip.dst))
    
    if suspicious_packets:
        print("Suspicious Packets Detected:")
        print("----------------------------")
        print("Packet #\tDescription\tSource IP\tDestination IP\tSource Port\tDestination Port")
        print("----------------------------")
        for packet_data in suspicious_packets:
          print(f"{packet_data[0]}\t\t{packet_data[1]}\t{packet_data[2]}\t{packet_data[3]}\t{packet_data[4] if len(packet_data) > 4 else 'N/A'}\t{packet_data[5] if len(packet_data) > 5 else 'N/A'}")

    else:
        print("No suspicious packets detected.")

if __name__ == "__main__":    
    
    pcap_file = 'SYN.pcap'
    analyze_pcap(pcap_file)
