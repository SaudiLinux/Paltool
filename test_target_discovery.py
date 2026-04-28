#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import os

# إضافة مسار core إلى مسار الاستيراد
sys.path.append('core')

from target_discovery import TargetDiscovery

def main():
    print("""
    =============================================
    [+] Paltalk Target Discovery Tool
    [+] Network & Process Scanner for Paltalk Targets
    =============================================
    """)
    
    # إنشاء كائن اكتشاف الأهداف
    discovery = TargetDiscovery()
    
    print("[*] Starting target discovery process...")
    
    # اكتشاف تلقائي للأهداف
    target = discovery.auto_discover_target()
    
    print(f"\n[+] Target discovery completed.")
    print(f"[+] Selected target: {target}")
    
    # عرض ملخص الاكتشاف
    print("\n[*] Discovery Summary:")
    
    # فحص العمليات
    processes = discovery.scan_running_processes()
    if processes:
        print(f"[+] Found {len(processes)} Paltalk processes:")
        for proc in processes:
            print(f"    - {proc['name']} (PID: {proc['pid']})")
    else:
        print("[-] No Paltalk processes found")
    
    # فحص الشبكة
    print("\n[*] Scanning network for additional targets...")
    network_targets = discovery.scan_local_network()
    if network_targets:
        print(f"[+] Found {len(network_targets)} potential network targets:")
        for target in network_targets:
            print(f"    - IP: {target['ip']} (Confidence: {target['confidence']})")
    else:
        print("[-] No network targets found")
    
    print(f"\n[+] Final target selection: {target}")
    print("[+] Ready for data extraction phase...")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Target discovery interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error during target discovery: {e}")
        sys.exit(1)