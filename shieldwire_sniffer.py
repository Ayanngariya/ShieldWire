from scapy.all import sniff, IP, TCP, UDP, DNS, Raw, ARP
import pandas as pd
from datetime import datetime
import threading
from collections import defaultdict
import math
import requests
import time

class ShieldWire:
    def __init__(self, virustotal_api_key=None):
        self.packets = []
        self.alerts = []
        self.port_scan_tracker = defaultdict(set)  # IP -> set of ports
        self.connection_tracker = defaultdict(int)  # IP -> connection count
        self.virustotal_api_key = virustotal_api_key
        self.vt_cache = {}  # Cache VT results to avoid rate limits
        
    def check_virustotal(self, ip_address):
        """Check IP reputation via VirusTotal API"""
        if not self.virustotal_api_key:
            return None, "No API key"
        
        # Check cache first
        if ip_address in self.vt_cache:
            return self.vt_cache[ip_address]
        
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
            headers = {"x-apikey": self.virustotal_api_key}
            
            response = requests.get(url, headers=headers, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                result = {
                    'malicious': malicious,
                    'suspicious': suspicious,
                    'clean': stats.get('harmless', 0)
                }
                self.vt_cache[ip_address] = result
                return result, "Success"
            else:
                return None, f"API Error: {response.status_code}"
        except Exception as e:
            return None, f"Error: {str(e)}"
    
    def calculate_entropy(self, data):
        """Calculate Shannon entropy of packet payload"""
        if not data:
            return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(bytes([x]))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy
    
    def analyze_packet(self, packet):
        """AI-powered threat analysis"""
        risk_score = 0
        threats = []
        vt_result = None
        
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            # VirusTotal check (only for external IPs, not local network)
            if not src_ip.startswith(('192.168.', '10.', '172.16.', '127.')):
                vt_result, vt_status = self.check_virustotal(src_ip)
                if vt_result and (vt_result['malicious'] > 0 or vt_result['suspicious'] > 0):
                    risk_score += 50
                    threats.append(f"VT_MALICIOUS({vt_result['malicious']})")
            
            # ARP spoofing detection
            if ARP in packet:
                # In real scenario, you'd track ARP table changes
                if packet[ARP].op == 2:  # is-at (ARP reply)
                    risk_score += 15
                    threats.append("ARP_ACTIVITY")
            
            # Port scan detection
            if TCP in packet:
                dst_port = packet[TCP].dport
                self.port_scan_tracker[src_ip].add(dst_port)
                
                # Flag if single IP hits 20+ ports in session
                if len(self.port_scan_tracker[src_ip]) > 20:
                    risk_score += 40
                    threats.append(f"PORT_SCAN({len(self.port_scan_tracker[src_ip])}ports)")
                
                # Check for common attack ports
                dangerous_ports = [22, 23, 3389, 445, 1433, 3306]
                if dst_port in dangerous_ports:
                    risk_score += 10
                    threats.append(f"SENSITIVE_PORT({dst_port})")
            
            # Connection flood detection
            self.connection_tracker[src_ip] += 1
            if self.connection_tracker[src_ip] > 100:
                risk_score += 30
                threats.append(f"CONN_FLOOD({self.connection_tracker[src_ip]})")
            
            # Entropy analysis for encrypted malware
            if Raw in packet:
                payload = bytes(packet[Raw].load)
                entropy = self.calculate_entropy(payload)
                
                # High entropy = likely encrypted/obfuscated
                if entropy > 7.5:
                    risk_score += 25
                    threats.append(f"HIGH_ENTROPY({entropy:.2f})")
                
                # Check for plaintext credentials (HTTP POST)
                if b'POST' in payload:
                    if b'password' in payload.lower() or b'pwd' in payload.lower():
                        risk_score += 50
                        threats.append("PLAINTEXT_CREDS")
                    
                # Check for SQL injection patterns
                sql_patterns = [b'SELECT', b'UNION', b'DROP TABLE', b"' OR '1'='1"]
                if any(pattern in payload.upper() for pattern in sql_patterns):
                    risk_score += 35
                    threats.append("SQL_INJECTION_ATTEMPT")
            
            # DNS analysis
            if DNS in packet and packet.haslayer(DNS):
                if packet[DNS].qd:
                    query = packet[DNS].qd.qname.decode('utf-8', errors='ignore')
                    # Flag suspiciously long domain names (DGA malware)
                    if len(query) > 50:
                        risk_score += 20
                        threats.append("SUSPICIOUS_DNS_LENGTH")
                    
                    # Check for known malicious TLDs
                    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
                    if any(query.endswith(tld) for tld in suspicious_tlds):
                        risk_score += 15
                        threats.append("SUSPICIOUS_TLD")
        
        return min(risk_score, 100), threats, vt_result
    
    def packet_handler(self, packet):
        """Process each captured packet"""
        if IP in packet:
            risk_score, threats, vt_result = self.analyze_packet(packet)
            
            protocol = "OTHER"
            if TCP in packet:
                protocol = "TCP"
            elif UDP in packet:
                protocol = "UDP"
            elif DNS in packet:
                protocol = "DNS"
            elif ARP in packet:
                protocol = "ARP"
            
            packet_info = {
                'timestamp': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                'src_ip': packet[IP].src,
                'dst_ip': packet[IP].dst,
                'protocol': protocol,
                'length': len(packet),
                'risk_score': risk_score,
                'threats': ', '.join(threats) if threats else 'Clean',
                'vt_malicious': vt_result['malicious'] if vt_result else 0,
                'summary': packet.summary()[:100]
            }
            
            self.packets.append(packet_info)
            
            # Keep only last 1000 packets to avoid memory issues
            if len(self.packets) > 1000:
                self.packets = self.packets[-1000:]
            
            # Generate alert for high-risk packets
            if risk_score > 50:
                self.alerts.append(packet_info)
                print(f"🚨 ALERT: {packet_info['src_ip']} → {packet_info['dst_ip']} | Risk: {risk_score} | {threats}")
    
    def start_sniffing(self, packet_count=100, interface=None):
        """Start capturing packets"""
        print("🛡️ ShieldWire started. Monitoring network traffic...")
        print(f"Capturing {packet_count} packets...")
        try:
            sniff(prn=self.packet_handler, count=packet_count, store=False, iface=interface)
            print("✅ Capture complete!")
        except Exception as e:
            print(f"❌ Error: {e}")
            print("💡 Try running with administrator/sudo privileges")