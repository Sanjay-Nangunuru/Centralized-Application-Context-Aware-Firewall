from django.shortcuts import render
from django.contrib import messages
from django.http import HttpResponse
import os
import pymysql
from datetime import date, datetime
import hashlib
import asyncio
import pyshark
import traceback
import itertools # Import itertools for efficient slicing

# Removed the global loop setup as it caused "event loop already running" error
# loop = asyncio.ProactorEventLoop()
# asyncio.set_event_loop(loop)

global uname

MISINFORMATION_CLASSIFIER = None
FACT_CHECKER = None

TRUSTED_KNOWLEDGE_BASE = [
    "Vaccines are tested in clinical trials and are effective at reducing severe disease in most populations.",
    "Climate change is primarily driven by human greenhouse gas emissions, especially carbon dioxide.",
    "Elections are administered through official election commissions and results are audited through established legal processes.",
    "Public health guidance should be validated through peer-reviewed studies and trusted health agencies.",
    "AI-generated images and videos can be manipulated, so source verification is required before sharing claims.",
]


def load_misinformation_models():
    from transformers import pipeline
    global MISINFORMATION_CLASSIFIER
    global FACT_CHECKER

    if MISINFORMATION_CLASSIFIER is None:
        MISINFORMATION_CLASSIFIER = pipeline(
            "text-classification",
            model="hamzab/roberta-fake-news-classification",
            truncation=True,
        )

    if FACT_CHECKER is None:
        FACT_CHECKER = pipeline(
            "zero-shot-classification",
            model="facebook/bart-large-mnli",
            truncation=True,
        )


def score_claim_with_ai(user_text):
    load_misinformation_models()
    claim_output = MISINFORMATION_CLASSIFIER(user_text)[0]

    evidence_scores = []
    for evidence in TRUSTED_KNOWLEDGE_BASE:
        nli_result = FACT_CHECKER(
            user_text,
            candidate_labels=["supported", "contradicted"],
            hypothesis_template=f"This claim is related to this trusted evidence: {evidence}",
            multi_label=False,
        )
        evidence_scores.append(
            {
                "evidence": evidence,
                "label": nli_result["labels"][0],
                "score": float(nli_result["scores"][0]),
            }
        )

    evidence_scores.sort(key=lambda item: item["score"], reverse=True)
    top_evidence = evidence_scores[:3]

    misinformation_probability = 0.0
    if claim_output["label"].lower() in ["fake", "label_1"]:
        misinformation_probability = float(claim_output["score"])
    else:
        misinformation_probability = 1.0 - float(claim_output["score"])

    risk = "Low"
    if misinformation_probability >= 0.75:
        risk = "High"
    elif misinformation_probability >= 0.45:
        risk = "Medium"

    return {
        "claim": user_text,
        "model_label": claim_output["label"],
        "model_confidence": round(float(claim_output["score"]) * 100, 2),
        "misinformation_probability": round(misinformation_probability * 100, 2),
        "risk": risk,
        "evidence": top_evidence,
    }

def analyze_pcap(pcap_file, packet_limit=1000): # Added packet_limit parameter
    suspicious_packets = []
    # Manage asyncio event loop for each pyshark capture to prevent RuntimeError
    current_loop = None
    try:
        # Get the current running loop, or create a new one if none exists in this thread
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(current_loop)

        # Initialize pyshark FileCapture with the managed event loop
        capture = pyshark.FileCapture(pcap_file, eventloop=current_loop)

        # Iterate through packets, limiting to packet_limit for faster processing
        # Use itertools.islice for efficient iteration up to the limit
        for packet in itertools.islice(capture, packet_limit):
            # --- ORIGINAL ANALYSIS RULES (NOW ACTIVE) ---

            # Check for large packets (potential data exfiltration or DDoS)
            # Threshold for large packets: 1990 bytes (common for unusually large frames)
            if hasattr(packet, 'length') and packet.length is not None:
                try:
                    if int(packet.length) > 1990:
                        src_ip = packet.ip.src if hasattr(packet, 'ip') and hasattr(packet.ip, 'src') else "N/A"
                        dst_ip = packet.ip.dst if hasattr(packet, 'ip') and hasattr(packet.ip, 'dst') else "N/A"
                        src_port = "N/A"
                        dst_port = "N/A"
                        if hasattr(packet, 'tcp'):
                            src_port = packet.tcp.srcport if hasattr(packet.tcp, 'srcport') else "N/A"
                            dst_port = packet.tcp.dstport if hasattr(packet.tcp, 'dstport') else "N/A"
                        elif hasattr(packet, 'udp'):
                            src_port = packet.udp.srcport if hasattr(packet.udp, 'srcport') else "N/A"
                            dst_port = packet.udp.dstport if hasattr(packet.udp, 'dstport') else "N/A"

                        suspicious_packets.append(
                            (str(packet.number), "Large Packet Detected", src_ip, dst_ip, src_port, dst_port)
                        )
                except Exception as e:
                    print(f"Error processing packet length or attributes: {e}")
                    traceback.print_exc()

            # Check for possible SYN Flood (TCP SYN flag set, ACK flag not set)
            # This pattern is characteristic of SYN flood attacks or port scans.
            if hasattr(packet, 'tcp'):
                try:
                    if int(packet.tcp.flags, 16) & 0x02 and not (int(packet.tcp.flags, 16) & 0x10):
                        src_ip = packet.ip.src if hasattr(packet, 'ip') and hasattr(packet.ip, 'src') else "N/A"
                        dst_ip = packet.ip.dst if hasattr(packet, 'ip') and hasattr(packet.ip, 'dst') else "N/A"
                        src_port = packet.tcp.srcport if hasattr(packet.tcp, 'srcport') else "N/A"
                        dst_port = packet.tcp.dstport if hasattr(packet.tcp, 'dstport') else "N/A"
                        suspicious_packets.append(
                            (str(packet.number), "Possible SYN Flood", src_ip, dst_ip, src_port, dst_port)
                        )
                except Exception as e:
                    print(f"Error checking TCP flags: {e}")
                    traceback.print_exc()

            # Check for unusual protocols or ports (UDP and TCP)
            if hasattr(packet, 'ip'):
                ip_packet = packet.ip
                # Suspicious UDP Traffic: Destination ports above 1023 (unprivileged ports)
                if hasattr(packet, 'udp'):
                    if ip_packet.proto == '17' and hasattr(packet.udp, 'dstport'):
                        try:
                            if int(packet.udp.dstport) > 1023:
                                src_ip = ip_packet.src if hasattr(ip_packet, 'src') else "N/A"
                                dst_ip = ip_packet.dst if hasattr(ip_packet, 'dst') else "N/A"
                                src_port = packet.udp.srcport if hasattr(packet.udp, 'srcport') else "N/A"
                                dst_port = packet.udp.dstport if hasattr(packet.udp, 'dstport') else "N/A"
                                suspicious_packets.append(
                                    (str(packet.number), "Suspicious UDP Traffic", src_ip, dst_ip, src_port, dst_port)
                                )
                        except ValueError as e:
                            print(f"Error converting UDP destination port to int: {e}")
                            traceback.print_exc()
                # Suspicious TCP Traffic: Destination ports not in common list
                if hasattr(packet, 'tcp') and hasattr(ip_packet, 'proto') and ip_packet.proto == '6':
                    if hasattr(packet.tcp, 'dstport'):
                        try:
                            # Common TCP ports: FTP, SSH, Telnet, HTTP, HTTPS, RDP
                            common_tcp_ports = [21, 22, 23, 80, 443, 3389]
                            if int(packet.tcp.dstport) not in common_tcp_ports:
                                src_ip = ip_packet.src if hasattr(ip_packet, 'src') else "N/A"
                                dst_ip = ip_packet.dst if hasattr(ip_packet, 'dst') else "N/A"
                                src_port = packet.tcp.srcport if hasattr(packet.tcp, 'srcport') else "N/A"
                                dst_port = packet.tcp.dstport if hasattr(packet.tcp, 'dstport') else "N/A"
                                suspicious_packets.append(
                                    (str(packet.number), "Suspicious TCP Traffic", src_ip, dst_ip, src_port, dst_port)
                                )
                        except ValueError as e:
                            print(f"Error converting TCP destination port to int: {e}")
                            traceback.print_exc()

            # Check for HTTP traffic with potentially malicious content (any file transfer over HTTP)
            if 'HTTP' in packet:
                http_packet = packet.http
                if hasattr(http_packet, 'file_data') and hasattr(http_packet.file_data, 'raw_value') and http_packet.file_data.raw_value:
                    try:
                        file_hash = hashlib.sha256(http_packet.file_data.raw_value.encode('utf-8', errors='ignore')).hexdigest()
                        src_ip = packet.ip.src if hasattr(packet, 'ip') and hasattr(packet.ip, 'src') else "N/A"
                        dst_ip = packet.ip.dst if hasattr(packet, 'ip') and hasattr(packet.ip, 'dst') else "N/A"
                        src_port = packet.tcp.srcport if hasattr(packet.tcp) and hasattr(packet.tcp, 'srcport') else "N/A"
                        dst_port = packet.tcp.dstport if hasattr(packet.tcp) and hasattr(packet.tcp, 'dstport') else "N/A"
                        suspicious_packets.append(
                            (str(packet.number), "HTTP File Transfer Detected (Possible Attack)", src_ip, dst_ip, src_port, dst_port)
                        )
                    except Exception as e:
                        print(f"Error hashing HTTP file data: {e}")
                        traceback.print_exc()
    except Exception as e:
        print(f"Error during pyshark capture or iteration: {e}")
        traceback.print_exc()
    finally:
        # Ensure the pyshark capture object is closed
        if 'capture' in locals() and capture:
            capture.close()
        # Close the event loop if it was newly created and not already running
        if current_loop and not current_loop.is_running() and not current_loop.is_closed():
            current_loop.close()

    return suspicious_packets

def AnalyzeTrafficAction(request):
    if request.method == 'POST':
        if 't1' not in request.FILES:
            messages.error(request, "No file uploaded.")
            return render(request, 'UserScreen.html', {'data': "<p style='color:red;'>No file uploaded.</p>"})

        uploaded_file = request.FILES['t1']
        filename = uploaded_file.name
        file_path = os.path.join("FirewallApp", "static", filename)

        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        try:
            with open(file_path, "wb") as file:
                for chunk in uploaded_file.chunks():
                    file.write(chunk)
            print(f"File saved to: {file_path}")
        except IOError as e:
            messages.error(request, f"Error saving file: {e}")
            return render(request, 'UserScreen.html', {'data': f"<p style='color:red;'>Error saving file: {e}</p>"})

        # Call analyze_pcap with a packet limit (e.g., 1000 packets)
        # You can adjust this limit as needed for performance vs. depth of analysis
        suspicious = analyze_pcap(file_path, packet_limit=1000)

        output = '<table border=1 align=center>'
        output += '<tr><th><font size=3 color=black>Packet No</font></th>'
        output += '<th><font size=3 color=black>Description</font></th>'
        output += '<th><font size=3 color=black>Source IP</font></th>'
        output += '<th><font size=3 color=black>Destination IP</font></th>'
        output += '<th><font size=3 color=black>Source Port</font></th>'
        output += '<th><font size=3 color=black>Destination Port</font></th></tr>'

        if not suspicious:
            output += '<tr><td colspan="6"><font size=3 color=black>No suspicious packets found.</font></td></tr>'
        else:
            for data in suspicious:
                output += '<tr>'
                for item in data:
                    output += f'<td><font size=3 color=black>{str(item)}</font></td>'
                output += '</tr>'
        output += "</table><br/><br/><br/><br/>"

        context = {'data': output}
        return render(request, 'UserScreen.html', context)
    return HttpResponse("This view only accepts POST requests.", status=405)


def AnalyzeTraffic(request):
    if request.method == 'GET':
        return render(request, 'AnalyzeTraffic.html', {})
    return HttpResponse("This view only accepts GET requests.", status=405)


def MisinformationTool(request):
    if request.method == 'GET':
        return render(request, 'MisinformationTool.html', {})
    return HttpResponse("This view only accepts GET requests.", status=405)


def MisinformationToolAction(request):
    if request.method == 'POST':
        claim = request.POST.get('claim', '').strip()
        if len(claim) < 20:
            context = {
                'result': None,
                'error': 'Please enter at least 20 characters so the AI models can evaluate enough context.'
            }
            return render(request, 'MisinformationTool.html', context)

        try:
            result = score_claim_with_ai(claim)
            context = {'result': result, 'error': None}
        except Exception as e:
            context = {
                'result': None,
                'error': f'Unable to run AI inference right now: {e}. Please verify the model dependencies and internet access for first-time model download.'
            }
            traceback.print_exc()

        return render(request, 'MisinformationTool.html', context)
    return HttpResponse("This view only accepts POST requests.", status=405)

def UserLogin(request):
    if request.method == 'GET':
        return render(request, 'UserLogin.html', {})

def index(request):
    if request.method == 'GET':
        return render(request, 'index.html', {})

def Register(request):
    if request.method == 'GET':
        return render(request, 'Register.html', {})


def UserLoginAction(request):
    if request.method == 'POST':
        global uname
        username = request.POST.get('username')
        password = request.POST.get('password')
        page = "UserLogin.html"
        status = "Invalid login"

        con = None
        try:
            con = pymysql.connect(host='127.0.0.1', port=3306, user='root', password='mysql', database='firewall', charset='utf8')
            with con.cursor() as cur:
                cur.execute("SELECT username, password FROM register")
                rows = cur.fetchall()
                for row in rows:
                    if row[0] == username and password == row[1]:
                        uname = username
                        status = "Welcome " + username
                        page = "UserScreen.html"
                        break
        except pymysql.Error as e:
            status = f"Database error: {e}"
            print(f"Database error in UserLoginAction: {e}")
            traceback.print_exc()
        finally:
            if con:
                con.close()

        context = {'data': status}
        return render(request, page, context)
    return HttpResponse("This view only accepts POST requests.", status=405)

def RegisterAction(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        contact = request.POST.get('contact')
        email = request.POST.get('email')
        address = request.POST.get('address')
        output = "none"

        con = None
        try:
            con = pymysql.connect(host='127.0.0.1', port=3306, user='root', password='mysql', database='firewall', charset='utf8')
            with con.cursor() as cur:
                cur.execute("SELECT username FROM register WHERE username = %s", (username,))
                existing_user = cur.fetchone()

                if existing_user:
                    output = username + " Username already exists"
                else:
                    sql_query = "INSERT INTO register (username, password, contact_no, email, address) VALUES(%s, %s, %s, %s, %s)"
                    db_cursor = con.cursor()
                    db_cursor.execute(sql_query, (username, password, contact, email, address))
                    con.commit()
                    print(db_cursor.rowcount, "Record Inserted")
                    if db_cursor.rowcount == 1:
                        output = 'Signup Process Completed'
        except pymysql.Error as e:
            output = f"Database error: {e}"
            print(f"Database error in RegisterAction: {e}")
            traceback.print_exc()
        finally:
            if con:
                con.close()

        context = {'data': output}
        return render(request, 'Register.html', context)
    return HttpResponse("This view only accepts POST requests.", status=405)
