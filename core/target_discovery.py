import socket
import threading
import time
import subprocess
import platform
from scapy.all import *
from scapy.layers.inet import TCP, UDP, IP
from config import *

class TargetDiscovery:
    def __init__(self):
        self.discovered_targets = []
        self.paltalk_processes = []
        self.network_hosts = []
        
    def scan_local_network(self):
        """فحص الشبكة المحلية للبحث عن أهداف نشطة"""
        print("[*] Scanning local network for active targets...")
        
        # الحصول على عنوان IP المحلي
        local_ip = self.get_local_ip()
        if not local_ip:
            print("[-] Could not determine local IP address")
            return []
            
        # إنشاء نطاق IP للبحث
        network_range = self.get_network_range(local_ip)
        print(f"[*] Scanning network range: {network_range}")
        
        # فحص المضيفين النشطين
        active_hosts = self.ping_sweep(network_range)
        
        # فحص كل مضيف للبحث عن علامات البالتوك
        for host in active_hosts:
            if self.check_paltalk_signatures(host):
                self.discovered_targets.append({
                    'ip': host,
                    'type': 'network_scan',
                    'confidence': 'medium'
                })
                
        return self.discovered_targets
    
    def get_local_ip(self):
        """الحصول على عنوان IP المحلي"""
        try:
            # إنشاء اتصال وهمي للحصول على عنوان IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except Exception:
            return None
    
    def get_network_range(self, ip_address):
        """إنشاء نطاق شبكة من عنوان IP"""
        # استخراج الشبكة من عنوان IP (مثال: 192.168.1.0/24)
        parts = ip_address.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return "192.168.1.0/24"  # افتراضي
    
    def ping_sweep(self, network_range):
        """فحص المضيفين النشطين في الشبكة"""
        active_hosts = []
        import platform
        
        if platform.system().lower() == "windows":
            # Windows ping
            for i in range(1, 255):
                host = f"{network_range.split('/')[0].rsplit('.', 1)[0]}.{i}"
                try:
                    result = subprocess.run(['ping', '-n', '1', '-w', '100', host], 
                                          capture_output=True, text=True, timeout=2)
                    if result.returncode == 0:
                        active_hosts.append(host)
                except:
                    pass
        else:
            # Linux/Mac ping
            for i in range(1, 255):
                host = f"{network_range.split('/')[0].rsplit('.', 1)[0]}.{i}"
                try:
                    result = subprocess.run(['ping', '-c', '1', '-W', '1', host], 
                                          capture_output=True, text=True, timeout=2)
                    if result.returncode == 0:
                        active_hosts.append(host)
                except:
                    pass
                    
        return active_hosts
    
    def check_paltalk_signatures(self, host):
        """التحقق من وجود علامات البالتوك في المضيف"""
        try:
            # فحص الموانئ الشائعة للبالتوك
            common_ports = [2080, 2081, 2090, 2091, 5001, 8000]
            
            for port in common_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, port))
                sock.close()
                
                if result == 0:
                    print(f"  [+] Found open Paltalk port {port} on {host}")
                    return True
                    
            # محاولة التعرف على البالتوك عبر حركة المرور
            return self.analyze_traffic_signatures(host)
            
        except Exception as e:
            print(f"  [!] Error checking {host}: {e}")
            return False
    
    def analyze_traffic_signatures(self, host):
        """تحليل حركة المرور للبحث عن علامات البالتوك"""
        try:
            # التقاط عدد قليل من الحزم للتحليل
            packets = sniff(filter=f"host {host}", timeout=5, count=10)
            
            for packet in packets:
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    # البحث عن علامات البالتوك في البيانات
                    paltalk_signatures = [b'paltalk', b'PAL', b'chat', b'room']
                    for sig in paltalk_signatures:
                        if sig in payload.lower():
                            print(f"  [+] Found Paltalk signature '{sig.decode()}' in traffic from {host}")
                            return True
                            
        except Exception as e:
            print(f"  [!] Error analyzing traffic from {host}: {e}")
            
        return False
    
    def scan_running_processes(self):
        """فحص العمليات الجارية للبحث عن البالتوك"""
        print("[*] Scanning running processes for Paltalk...")
        
        try:
            import platform
            if platform.system().lower() == "windows":
                # Windows tasklist
                result = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq Paltalk.exe'], 
                                      capture_output=True, text=True)
                if 'Paltalk.exe' in result.stdout:
                    print("  [+] Found Paltalk.exe running")
                    # استخراج معلومات العملية
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if 'Paltalk.exe' in line:
                            parts = line.split()
                            if len(parts) >= 2:
                                pid = parts[1]
                                self.paltalk_processes.append({
                                    'name': 'Paltalk.exe',
                                    'pid': pid,
                                    'type': 'process'
                                })
                                
            else:
                # Linux/Mac ps
                result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
                if 'paltalk' in result.stdout.lower():
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if 'paltalk' in line.lower():
                            parts = line.split()
                            if len(parts) >= 2:
                                pid = parts[1]
                                self.paltalk_processes.append({
                                    'name': 'paltalk',
                                    'pid': pid,
                                    'type': 'process'
                                })
                                
        except Exception as e:
            print(f"  [!] Error scanning processes: {e}")
            
        return self.paltalk_processes
    
    def discover_targets_interactive(self):
        """اكتشاف الأهداف بطريقة تفاعلية"""
        print("\n[*] Starting interactive target discovery...")
        
        targets = []
        
        # 1. فحص العمليات الجارية
        processes = self.scan_running_processes()
        if processes:
            print(f"\n[+] Found {len(processes)} Paltalk processes")
            for proc in processes:
                print(f"    - Process: {proc['name']} (PID: {proc['pid']})")
                
        # 2. فحص الشبكة المحلية
        print("\n[*] Scanning local network...")
        network_targets = self.scan_local_network()
        
        if network_targets:
            print(f"\n[+] Found {len(network_targets)} potential targets on the network")
            for target in network_targets:
                print(f"    - IP: {target['ip']} (Confidence: {target['confidence']})")
                
        # 3. اقتراح الأهداف
        all_targets = []
        
        # إضافة المضيف المحلي
        local_ip = self.get_local_ip()
        if local_ip:
            all_targets.append({
                'ip': local_ip,
                'type': 'localhost',
                'confidence': 'high',
                'description': 'Local machine'
            })
            
        # إضافة أهداف الشبكة
        all_targets.extend(network_targets)
        
        # إضافة localhost
        all_targets.append({
            'ip': '127.0.0.1',
            'type': 'localhost',
            'confidence': 'high',
            'description': 'Localhost'
        })
        
        return all_targets
    
    def select_target(self, targets):
        """اختيار هدف من القائمة"""
        if not targets:
            print("[-] No targets found. Using localhost (127.0.0.1)")
            return '127.0.0.1'
            
        print("\n[*] Available targets:")
        for i, target in enumerate(targets, 1):
            print(f"{i}. {target['ip']} ({target['type']}) - {target['confidence']} confidence")
            if 'description' in target:
                print(f"   Description: {target['description']}")
                
        while True:
            try:
                choice = input(f"\nSelect target (1-{len(targets)}) or 'm' for manual entry: ").strip()
                if choice.lower() == 'm':
                    manual_ip = input("Enter target IP: ").strip()
                    if self.validate_ip(manual_ip):
                        return manual_ip
                    else:
                        print("[!] Invalid IP address")
                        continue
                        
                choice_num = int(choice)
                if 1 <= choice_num <= len(targets):
                    return targets[choice_num - 1]['ip']
                else:
                    print(f"[!] Please enter a number between 1 and {len(targets)}")
                    
            except ValueError:
                print("[!] Please enter a valid number")
                
    def validate_ip(self, ip):
        """التحقق من صحة عنوان IP"""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            for part in parts:
                if not part.isdigit():
                    return False
                num = int(part)
                if num < 0 or num > 255:
                    return False
            return True
        except:
            return False
    
    def auto_discover_target(self):
        """اكتشاف تلقائي للهدف"""
        print("[*] Auto-discovering Paltalk targets...")
        
        # محاولة اكتشاف الأهداف
        targets = self.discover_targets_interactive()
        
        if len(targets) == 1:
            # هدف واحد فقط - استخدامه تلقائياً
            target = targets[0]['ip']
            print(f"[+] Auto-selected target: {target}")
            return target
        elif len(targets) > 1:
            # عدة أهداف - اختيار الأفضل
            best_target = None
            best_confidence = 'low'
            
            confidence_levels = {'high': 3, 'medium': 2, 'low': 1}
            
            for target in targets:
                if confidence_levels[target['confidence']] > confidence_levels[best_confidence]:
                    best_target = target['ip']
                    best_confidence = target['confidence']
                    
            if best_target:
                print(f"[+] Auto-selected best target: {best_target} ({best_confidence} confidence)")
                return best_target
                
        # لا توجد أهداف - استخدام localhost
        print("[-] No targets discovered. Using localhost (127.0.0.1)")
        return '127.0.0.1'