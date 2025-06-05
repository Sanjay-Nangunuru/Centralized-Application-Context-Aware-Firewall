import pyshark
import hashlib
import traceback
import asyncio
loop = asyncio.ProactorEventLoop()
asyncio.set_event_loop(loop)

def analyze_pcap(pcap_file):
    """
    Analyzes a pcap file for suspicious activity.
    
    Args:
        pcap_file (str): Path to the pcap file.
    """
    try:
        capture = pyshark.FileCapture(pcap_file,eventloop=loop)
        for packet in capture:
            # Check for large packets (potential data exfiltration)
            if int(packet.length) > 1990:
                print(f"Large packet detected: Length={packet.length}, Timestamp={packet.sniff_timestamp}")
            
            # Check for unusual protocols or ports
            if 'IP' in packet:
                ip_packet = packet.ip
                if hasattr(packet, 'udp'):
                    if ip_packet.proto == '17' and int(packet.udp.dstport) > 1023:
                        print(f"Suspicious UDP traffic: Source={ip_packet.src}, Destination={ip_packet.dst}, Dst Port={packet.udp.dstport}, Timestamp={packet.sniff_timestamp}")
                if hasattr(packet, 'proto'):
                    if ip_packet.proto == '6':
                        if hasattr(packet, 'tcp'):
                            if int(packet.tcp.dstport) not in [21, 22, 23, 80, 443, 3389]:
                                print(f"Suspicious TCP traffic: Source={ip_packet.src}, Destination={ip_packet.dst}, Dst Port={packet.tcp.dstport}, Timestamp={packet.sniff_timestamp}")

            # Check for HTTP traffic with potentially malicious content
            if 'HTTP' in packet:
                http_packet = packet.http
                if hasattr(http_packet, 'file_data'):
                  file_hash = hashlib.sha256(http_packet.file_data.raw_value.encode()).hexdigest()
                  print(f"HTTP file data detected, SHA256 hash: {file_hash}, Timestamp={packet.sniff_timestamp}")

    except FileNotFoundError:
        print(traceback.format_exc())
    except Exception as e:
        print(traceback.format_exc())
    finally:
        if 'capture' in locals():
            capture.close()

if __name__ == "__main__":
    pcap_file_path = "fuzz-2006-06-26-2594.pcap" # Replace with your pcap file path
    analyze_pcap(pcap_file_path)
