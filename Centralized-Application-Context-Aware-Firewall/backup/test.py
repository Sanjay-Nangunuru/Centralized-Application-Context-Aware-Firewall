import pyshark
import re
import asyncio
loop = asyncio.ProactorEventLoop()
asyncio.set_event_loop(loop)

def detect_malicious_patterns(packet_stream):
    patterns = [
        (re.compile(r'GET /(?:\.\./\w+)+', re.IGNORECASE), 'Directory Traversal Attack'),
        (re.compile(r'(?:\%3C|\x3C)[\w\s]*?(?:\%2F|\x2F)[\w\s]*?(?:\%3E|\x3E)', re.IGNORECASE), 'Cross-site Scripting (XSS) Attack'),
        (re.compile(r'[\w\.\-_]+@[\w\.\-_]+\.\w+', re.IGNORECASE), 'Email Address Harvesting'),
        (re.compile(r'(?:\%27|\x27|\'|\%2527|%5C)(?:\%45|\x45|E)(?:\%58|\x58|X)(?:\%50|\x50|R)', re.IGNORECASE), 'SQL Injection Attack')
    ]

    for packet in packet_stream:
        if 'TCP' in packet:
            payload = packet.payload
            for pattern, attack_name in patterns:
                if pattern.search(payload):
                    print(f"Malicious pattern detected! Attack type: {attack_name}, Packet: {packet}")
                
    

capture = pyshark.FileCapture("fuzz-2006-06-26-2594.pcap", eventloop=loop, display_filter="tcp")

detect_malicious_patterns(capture)
