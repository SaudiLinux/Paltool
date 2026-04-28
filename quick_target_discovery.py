#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import os
import socket
import subprocess
import time

# إضافة مسار core إلى مسار الاستيراد
sys.path.append('core')

from config import *

def get_local_ip():
    """الحصول على عنوان IP المحلي"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"

def scan_for_paltalk_processes():
    """فحص العمليات الجارية للبحث عن البالتوك"""
    print("[*] Scanning running processes for Paltalk...")
    paltalk_processes = []
    
    try:
        # Windows tasklist
        result = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq Paltalk.exe'], 
                              capture_output=True, text=True, timeout=5)
        
        if 'Paltalk.exe' in result.stdout:
            print("  [+] Found Paltalk.exe running")
            lines = result.stdout.split('\n')
            for line in lines:
                if 'Paltalk.exe' in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        pid = parts[1]
                        paltalk_processes.append({
                            'name': 'Paltalk.exe',
                            'pid': pid,
                            'type': 'process'
                        })
                        print(f"    - Process: Paltalk.exe (PID: {pid})")
        else:
            print("  [-] Paltalk.exe not found in running processes")
            
    except Exception as e:
        print(f"  [!] Error scanning processes: {e}")
        
    return paltalk_processes

def quick_network_scan():
    """فحص سريع للشبكة المحلية"""
    print("[*] Performing quick network scan...")
    
    local_ip = get_local_ip()
    if local_ip == "127.0.0.1":
        print("  [-] Cannot determine local IP, skipping network scan")
        return []
    
    # استخراج نطاق الشبكة
    parts = local_ip.split('.')
    network_base = f"{parts[0]}.{parts[1]}.{parts[2]}"
    
    print(f"  [*] Scanning network range: {network_base}.x")
    
    active_hosts = []
    
    # فحص عدد محدود من العناوين للحصول على نتائج سريعة
    for i in range(1, 50):  # فحص أول 49 عنوان فقط
        host = f"{network_base}.{i}"
        try:
            # محاولة الاتصال بمنافذ البالتوك الشائعة
            for port in [2080, 2081, 2090, 2091, 5001, 8000]:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)  # مهلة قصيرة جداً
                result = sock.connect_ex((host, port))
                sock.close()
                
                if result == 0:
                    print(f"  [+] Found open port {port} on {host}")
                    active_hosts.append({
                        'ip': host,
                        'port': port,
                        'type': 'network',
                        'confidence': 'high'
                    })
                    break  # انتقل إلى المضيف التالي
                    
        except Exception:
            pass
            
    return active_hosts

def check_localhost():
    """فحص localhost للبالتوك"""
    print("[*] Checking localhost (127.0.0.1)...")
    
    localhost_targets = []
    
    # فحص موانئ localhost
    for port in [2080, 2081, 2090, 2091, 5001, 8000]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            
            if result == 0:
                print(f"  [+] Found open port {port} on localhost")
                localhost_targets.append({
                    'ip': '127.0.0.1',
                    'port': port,
                    'type': 'localhost',
                    'confidence': 'high'
                })
                
        except Exception:
            pass
            
    return localhost_targets

def main():
    print("""
    =============================================
    [+] Paltalk Target Discovery Tool - Quick Mode
    [+] Fast Network & Process Scanner
    =============================================
    """)
    
    print(f"[*] Starting quick target discovery...")
    
    # 1. فحص العمليات
    processes = scan_for_paltalk_processes()
    
    # 2. فحص localhost
    localhost_targets = check_localhost()
    
    # 3. فحص شبكة سريع
    network_targets = quick_network_scan()
    
    # جمع جميع الأهداف
    all_targets = []
    
    # إضافة localhost كهدف افتراضي
    all_targets.append({
        'ip': '127.0.0.1',
        'type': 'localhost',
        'confidence': 'high',
        'description': 'Local machine'
    })
    
    # إضافة أهداف الشبكة
    all_targets.extend(network_targets)
    
    # إضافة أهداف localhost المكتشفة
    all_targets.extend(localhost_targets)
    
    print(f"\n[*] Target Discovery Summary:")
    print(f"[+] Found {len(processes)} Paltalk processes")
    print(f"[+] Found {len(localhost_targets)} localhost targets")
    print(f"[+] Found {len(network_targets)} network targets")
    
    if all_targets:
        print(f"\n[+] Available targets:")
        for i, target in enumerate(all_targets, 1):
            print(f"{i}. {target['ip']} ({target['type']}) - {target['confidence']} confidence")
            if 'port' in target:
                print(f"   Port: {target['port']}")
            if 'description' in target:
                print(f"   Description: {target['description']}")
                
        print(f"\n[+] Recommended target: {all_targets[0]['ip']}")
        print("[+] Ready for data extraction phase...")
        
        return all_targets[0]['ip']
    else:
        print("[-] No targets found, using localhost")
        return '127.0.0.1'

if __name__ == "__main__":
    try:
        target = main()
        print(f"\n[+] Selected target for extraction: {target}")
        
        # طباعة أوامر مقترحة
        print(f"\n[*] Suggested commands:")
        print(f"python main.py -t {target}")
        print(f"python memory_data_extractor.py")
        
    except KeyboardInterrupt:
        print("\n\n[!] Target discovery interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error during target discovery: {e}")
        sys.exit(1)