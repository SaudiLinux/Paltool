import struct
import socket
import time
import re
import base64
from scapy.all import *
from scapy.layers.inet import TCP, UDP, IP
from config import *

class PaltalkProtocolAnalyzer:
    def __init__(self, target_ip):
        self.target_ip = target_ip
        self.paltalk_packets = []
        self.user_sessions = {}
        self.room_data = {}
        
    def analyze_paltalk_protocol(self, packet):
        """تحليل بروتوكول البالتوك المخصص"""
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            
            # محاولة التعرف على أنماط بروتوكول البالتوك
            self.identify_paltalk_commands(payload)
            self.extract_user_credentials(payload)
            self.extract_room_metadata(payload)
            
    def identify_paltalk_commands(self, payload):
        """التعرف على أوامر بروتوكول البالتوك"""
        # أنماط محتملة لأوامر البالتوك
        commands = {
            b'LOGIN': 'Login Request',
            b'LOGOUT': 'Logout Request', 
            b'JOIN': 'Join Room',
            b'LEAVE': 'Leave Room',
            b'MSG': 'Message',
            b'PRIVMSG': 'Private Message',
            b'USERLIST': 'User List Request',
            b'ROOMLIST': 'Room List Request',
            b'WHOIS': 'User Info Request',
            b'KICK': 'Kick User',
            b'BAN': 'Ban User',
            b'TOPIC': 'Room Topic Change',
            b'AWAY': 'Away Status',
            b'PING': 'Ping/Pong',
            b'PONG': 'Ping Response'
        }
        
        for cmd, description in commands.items():
            if cmd in payload:
                print(f"  [+] Detected {description}: {cmd}")
                self.log_protocol_event(cmd, description, payload)
                
    def extract_user_credentials(self, payload):
        """استخراج بيانات اعتماد المستخدمين"""
        try:
            # أنماط مختلفة لبيانات الاعتماد
            credential_patterns = [
                (rb'user["\']?\s*[:=]\s*["\']([^"\']+)["\'].*?pass["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Username+Password'),
                (rb'login["\']?\s*[:=]\s*["\']([^"\']+)["\'].*?pwd["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Login+Password'),
                (rb'email["\']?\s*[:=]\s*["\']([^"\']+@[^"\']+)["\']', 'Email'),
                (rb'nick["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Nickname'),
                (rb'uid["\']?\s*[:=]\s*["\']([0-9]+)["\']', 'User ID'),
            ]
            
            for pattern, cred_type in credential_patterns:
                matches = re.findall(pattern, payload)
                for match in matches:
                    if isinstance(match, tuple):
                        credential = f"{match[0].decode('utf-8', errors='ignore')}:{match[1].decode('utf-8', errors='ignore')}" if len(match) > 1 else match[0].decode('utf-8', errors='ignore')
                    else:
                        credential = match.decode('utf-8', errors='ignore')
                    
                    print(f"  [+] Found {cred_type}: {credential[:20]}...")
                    self.log_credential_discovery(cred_type, credential)
                    
        except Exception as e:
            pass
            
    def extract_room_metadata(self, payload):
        """استخراج بيانات الغرف والمعلومات الوصفية"""
        try:
            # أنماط بيانات الغرف
            room_patterns = [
                (rb'roomname["\']?\s*[:=]\s*["\']([^"\']+)["\'].*?topic["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Room+Topic'),
                (rb'channel["\']?\s*[:=]\s*["\']([^"\']+)["\'].*?desc["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Channel+Description'),
                (rb'roomid["\']?\s*[:=]\s*["\']([0-9]+)["\']', 'Room ID'),
                (rb'maxusers["\']?\s*[:=]\s*["\']([0-9]+)["\']', 'Max Users'),
                (rb'currentusers["\']?\s*[:=]\s*["\']([0-9]+)["\']', 'Current Users'),
                (rb'roomtype["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Room Type'),
                (rb'isprivate["\']?\s*[:=]\s*["\'](true|false)["\']', 'Private Status'),
                (rb'password["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Room Password'),
            ]
            
            for pattern, data_type in room_patterns:
                matches = re.findall(pattern, payload)
                for match in matches:
                    if isinstance(match, tuple):
                        room_data = f"{match[0].decode('utf-8', errors='ignore')} - {match[1].decode('utf-8', errors='ignore')}" if len(match) > 1 else match[0].decode('utf-8', errors='ignore')
                    else:
                        room_data = match.decode('utf-8', errors='ignore')
                    
                    print(f"  [+] Found {data_type}: {room_data}")
                    self.log_room_discovery(data_type, room_data)
                    
        except Exception as e:
            pass
            
    def decode_paltalk_packet(self, payload):
        """فك ترميز حزم البالتوك المشفرة"""
        try:
            # محاولة فك التشفير البسيط أو الترميز
            # هذا قد يكون XOR أو Base64 أو ترميز مخصص
            
            # محاولة Base64
            import base64
            try:
                decoded = base64.b64decode(payload)
                print(f"  [+] Base64 decoded data found: {decoded[:50]}...")
                return decoded
            except:
                pass
                
            # محاولة XOR مع مفاتيح شائعة
            xor_keys = [b'paltalk', b'PAL', b'123', b'key', b'x']
            for key in xor_keys:
                try:
                    decoded = bytes([b ^ key[i % len(key)] for i, b in enumerate(payload)])
                    if b'user' in decoded.lower() or b'room' in decoded.lower():
                        print(f"  [+] XOR decoded data found with key '{key.decode()}': {decoded[:50]}...")
                        return decoded
                except:
                    continue
                    
        except Exception as e:
            pass
            
        return payload
        
    def log_protocol_event(self, command, description, payload):
        """تسجيل أحداث البروتوكول"""
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.ctime()}] PROTOCOL EVENT: {description} ({command})\n")
            f.write(f"Payload preview: {payload[:100]}...\n")
            f.write("-" * 50 + "\n")
            
    def log_credential_discovery(self, cred_type, credential):
        """تسجيل اكتشاف بيانات الاعتماد"""
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.ctime()}] CREDENTIAL FOUND: {cred_type}\n")
            f.write(f"Credential: {credential[:50]}...\n")
            f.write("-" * 50 + "\n")
            
    def log_room_discovery(self, data_type, room_data):
        """تسجيل اكتشاف بيانات الغرف"""
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.ctime()}] ROOM DATA: {data_type}\n")
            f.write(f"Data: {room_data}\n")
            f.write("-" * 50 + "\n")
            
    def start_protocol_analysis(self, duration=60):
        """بدء تحليل البروتوكول الشامل"""
        print(f"[*] Starting Paltalk protocol analysis for {duration} seconds...")
        
        def packet_handler(packet):
            if packet.haslayer(IP) and packet[IP].dst == self.target_ip:
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    decoded_payload = self.decode_paltalk_packet(payload)
                    self.analyze_paltalk_protocol(packet)
        
        try:
            # التقاط الحزم مع تحليلها مباشرة
            sniff(filter=f"host {self.target_ip}", prn=packet_handler, timeout=duration, count=500)
            print("[+] Protocol analysis completed.")
            
        except Exception as e:
            print(f"[!] Error during protocol analysis: {e}")
            
    def generate_protocol_report(self):
        """إنشاء تقرير تحليل البروتوكول"""
        report = f"""
=== Paltalk Protocol Analysis Report ===
Generated: {time.ctime()}
Target IP: {self.target_ip}

=== Protocol Commands Detected ===
The analysis searched for common Paltalk protocol commands including:
- Authentication commands (LOGIN, LOGOUT)
- Room management (JOIN, LEAVE, TOPIC)
- Messaging (MSG, PRIVMSG)
- User management (USERLIST, WHOIS, KICK)
- Connection management (PING, PONG)

=== Security Recommendations ===
1. Monitor for unencrypted authentication packets
2. Check for room password transmission
3. Verify user privilege escalation attempts
4. Monitor for administrative command abuse

=== Analysis Complete ===
"""
        
        with open(LOG_FILE, "a") as f:
            f.write(report)
            
        return report