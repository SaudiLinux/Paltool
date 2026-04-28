import socket
import threading
import time
import re
from scapy.all import *
from scapy.layers.inet import TCP, UDP, IP
from config import *

class UserRoomScanner:
    def __init__(self, target_ip, ports):
        self.target_ip = target_ip
        self.ports = ports
        self.discovered_users = []
        self.discovered_rooms = []
        self.active_connections = []
        self.packet_captures = []
        
    def capture_paltalk_traffic(self, duration=30):
        """التقاط حركة مرور البالتوك لتحليل المستخدمين والغرف"""
        print(f"[*] Capturing Paltalk traffic for {duration} seconds...")
        
        # تصفية الحزم الخاصة بالبالتوك
        def packet_filter(packet):
            if packet.haslayer(IP) and packet[IP].dst == self.target_ip:
                if packet.haslayer(TCP) or packet.haslayer(UDP):
                    if packet[TCP].dport in self.ports or packet[UDP].dport in self.ports:
                        return True
            return False
        
        try:
            # التقاط الحزم
            packets = sniff(filter=f"host {self.target_ip}", timeout=duration, count=1000)
            self.analyze_captured_packets(packets)
        except Exception as e:
            print(f"[!] Error capturing traffic: {e}")
    
    def analyze_captured_packets(self, packets):
        """تحليل الحزم الملتقطة للعثور على معلومات المستخدمين والغرف"""
        print("[*] Analyzing captured packets...")
        
        for packet in packets:
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                
                # البحث عن أنماط المستخدمين
                self.extract_user_info(payload)
                
                # البحث عن أنماط الغرف
                self.extract_room_info(payload)
                
                # البحث عن معلومات الاتصال
                self.extract_connection_info(payload)
    
    def extract_user_info(self, payload):
        """استخراج معلومات المستخدمين من البيانات"""
        try:
            # أنماط مختلفة لأسماء المستخدمين في البالتوك
            user_patterns = [
                rb'user["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'nickname["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'username["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'from["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'sender["\']?\s*[:=]\s*["\']([^"\']+)["\']',
            ]
            
            for pattern in user_patterns:
                matches = re.findall(pattern, payload)
                for match in matches:
                    username = match.decode('utf-8', errors='ignore').strip()
                    if username and len(username) > 2 and username not in self.discovered_users:
                        self.discovered_users.append(username)
                        print(f"  [+] Found user: {username}")
                        
        except Exception as e:
            pass
    
    def extract_room_info(self, payload):
        """استخراج معلومات الغرف من البيانات"""
        try:
            # أنماط مختلفة لأسماء الغرف في البالتوك
            room_patterns = [
                rb'room["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'channel["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'group["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'chatroom["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                rb'roomname["\']?\s*[:=]\s*["\']([^"\']+)["\']',
            ]
            
            for pattern in room_patterns:
                matches = re.findall(pattern, payload)
                for match in matches:
                    room_name = match.decode('utf-8', errors='ignore').strip()
                    if room_name and len(room_name) > 2 and room_name not in self.discovered_rooms:
                        self.discovered_rooms.append(room_name)
                        print(f"  [+] Found room: {room_name}")
                        
        except Exception as e:
            pass
    
    def extract_connection_info(self, payload):
        """استخراج معلومات الاتصالات النشطة"""
        try:
            # البحث عن عناوين IP وموانئ الاتصال
            ip_pattern = rb'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            port_pattern = rb'\b(?:[0-9]{2,5})\b'
            
            ips = re.findall(ip_pattern, payload)
            ports = re.findall(port_pattern, payload)
            
            for ip in ips:
                ip_str = ip.decode('utf-8')
                if ip_str not in self.active_connections and ip_str != self.target_ip:
                    self.active_connections.append(ip_str)
                    
        except Exception as e:
            pass
    
    def scan_active_users(self, port=2080):
        """فحص المستخدمين النشطين عبر المنفذ المحدد"""
        print(f"[*] Scanning for active users on port {port}...")
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                # إرسال طلب للحصول على قائمة المستخدمين
                user_request = b"GET /users HTTP/1.1\r\nHost: localhost\r\n\r\n"
                sock.send(user_request)
                
                # استقبال الرد
                response = sock.recv(4096)
                self.extract_user_info(response)
                
            sock.close()
            
        except Exception as e:
            print(f"  [!] Error scanning users on port {port}: {e}")
    
    def scan_available_rooms(self, port=2081):
        """فحص الغرف المتاحة عبر المنفذ المحدد"""
        print(f"[*] Scanning for available rooms on port {port}...")
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                # إرسال طلب للحصول على قائمة الغرف
                room_request = b"GET /rooms HTTP/1.1\r\nHost: localhost\r\n\r\n"
                sock.send(room_request)
                
                # استقبال الرد
                response = sock.recv(4096)
                self.extract_room_info(response)
                
            sock.close()
            
        except Exception as e:
            print(f"  [!] Error scanning rooms on port {port}: {e}")
    
    def enumerate_users_via_udp(self, port=2081):
        """تعداد المستخدمين باستخدام بروتوكول UDP"""
        print(f"[*] Enumerating users via UDP on port {port}...")
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(TIMEOUT)
            
            # إرسال طلبات متعددة بصيغ مختلفة
            user_queries = [
                b"USER_LIST_REQUEST",
                b"GET_ONLINE_USERS",
                b"WHO_IS_ONLINE",
                b"LIST_ACTIVE_USERS"
            ]
            
            for query in user_queries:
                sock.sendto(query, (self.target_ip, port))
                
                try:
                    response, addr = sock.recvfrom(1024)
                    if response:
                        self.extract_user_info(response)
                        
                except socket.timeout:
                    continue
                    
            sock.close()
            
        except Exception as e:
            print(f"  [!] Error enumerating users via UDP: {e}")
    
    def scan_room_participants(self, room_name):
        """فحص المشاركين في غرفة معينة"""
        print(f"[*] Scanning participants in room: {room_name}...")
        
        try:
            # محاولة الاتصال بالغرفة
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(TIMEOUT)
            
            # إنشاء طلب للانضمام إلى الغرفة
            join_request = f"JOIN_ROOM {room_name}\r\n".encode()
            
            for port in self.ports:
                try:
                    result = sock.connect_ex((self.target_ip, port))
                    if result == 0:
                        sock.send(join_request)
                        response = sock.recv(4096)
                        self.extract_user_info(response)
                        break
                except:
                    continue
                    
            sock.close()
            
        except Exception as e:
            print(f"  [!] Error scanning room participants: {e}")
    
    def generate_user_report(self):
        """إنشاء تقرير شامل بالمستخدمين والغرف المكتشفة"""
        print("\n[*] Generating user and room discovery report...")
        
        report = f"""
=== Paltalk User & Room Discovery Report ===
Generated: {time.ctime()}
Target IP: {self.target_ip}

=== Discovered Users ({len(self.discovered_users)}) ===
"""
        
        for user in self.discovered_users:
            report += f"- {user}\n"
            
        report += f"\n=== Discovered Rooms ({len(self.discovered_rooms)}) ===\n"
        
        for room in self.discovered_rooms:
            report += f"- {room}\n"
            
        report += f"\n=== Active Connections ({len(self.active_connections)}) ===\n"
        
        for conn in self.active_connections:
            report += f"- {conn}\n"
            
        # حفظ التقرير
        try:
            with open(LOG_FILE, "a") as f:
                f.write(report)
            print(f"[+] User and room discovery report saved to {LOG_FILE}")
        except Exception as e:
            print(f"[!] Error saving report: {e}")
        
        return report
    
    def start_comprehensive_scan(self):
        """بدء فحص شامل للمستخدمين والغرف"""
        print("[*] Starting comprehensive user and room scan...")
        
        # 1. التقاط حركة المرور
        self.capture_paltalk_traffic(duration=30)
        
        # 2. فحص المستخدمين النشطين
        for port in self.ports:
            self.scan_active_users(port)
            
        # 3. فحص الغرف المتاحة
        for port in self.ports:
            self.scan_available_rooms(port)
            
        # 4. تعداد المستخدمين عبر UDP
        self.enumerate_users_via_udp()
        
        # 5. فحص كل غرفة مكتشفة
        for room in self.discovered_rooms[:5]:  # فحص أول 5 غرف فقط لتجنب الإفراط
            self.scan_room_participants(room)
            
        # 6. إنشاء التقرير النهائي
        return self.generate_user_report()