import socket
import random
import time
from config import *

class NetworkFuzzer:
    def __init__(self, target_ip, ports):
        self.target_ip = target_ip
        self.ports = ports
        # أنواع البيانات المشوهة (Fuzzing Payloads)
        self.payload_templates = [
            b"A" * 1024,                    # Buffer Overflow (Long Buffer)
            b"A" * 5000,                    # Large Buffer Overflow
            b"%s%n%x%d" * 10,               # Format String Vulnerability
            b"\xff" * 256,                  # Null/Max Byte Injection
            b"CHAT\x00\x01\x02\xff\xfe",    # Protocol Header Manipulation
            b"-1",                          # Integer Overflow test
            b"0" * 500 + b"\n",             # Termination character test
            b"\x00" * 100                   # Null Byte stress test
        ]

    def generate_mutated_payload(self):
        """توليد بيانات عشوائية تماماً لمحاكاة هجمات Mutation Fuzzing"""
        return bytes([random.getrandbits(8) for _ in range(random.randint(10, 2048))])

    def tcp_fuzz(self, port):
        """فحص منافذ TCP"""
        print(f"[*] Starting TCP Fuzzing on port {port}...")
        for i, payload in enumerate(self.payload_templates):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(TIMEOUT)
                    s.connect((self.target_ip, port))
                    s.sendall(payload)
                    print(f"  [+] Sent Template {i+1} to port {port}")
                    # انتظار بسيط للسماح للبرنامج بالمعالجة
                    time.sleep(0.1) 
            except (ConnectionRefusedError, TimeoutError):
                print(f"  [!] Port {port} is closed or Paltalk crashed!")
                self.log_potential_vulnerability(port, "TCP", payload)
                break
            except Exception as e:
                pass

    def udp_fuzz(self, port):
        """فحص منافذ UDP (تستخدم لنقل الصوت والفيديو في البالتوك)"""
        print(f"[*] Starting UDP Fuzzing on port {port}...")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for _ in range(MAX_ATTEMPTS_PER_PORT):
                payload = self.generate_mutated_payload()
                try:
                    s.sendto(payload, (self.target_ip, port))
                except Exception:
                    pass
            print(f"  [+] Sent {MAX_ATTEMPTS_PER_PORT} random UDP packets to {port}")

    def log_potential_vulnerability(self, port, proto, payload):
        """تسجيل أي نشاط مشبوه يشير لوجود ثغرة"""
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.ctime()}] POTENTIAL VULNERABILITY FOUND!\n")
            f.write(f"Protocol: {proto} | Port: {port}\n")
            f.write(f"Last Payload Sent: {payload[:50]}...\n")
            f.write("-" * 30 + "\n")

    def start_fuzzing(self):
        """بدء عملية الفحص الشاملة"""
        for port in self.ports:
            # معظم منافذ البالتوك تعمل بـ TCP، لكن بعضها UDP
            self.tcp_fuzz(port)
            self.udp_fuzz(port)