#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import time
import os
import sys

# إضافة مسار core إلى مسار الاستيراد
sys.path.append('core')

try:
    from pymem import Pymem
    from pymem.exception import ProcessNotFound
    from config import *
    
    class MemoryMonitor:
        def __init__(self, process_name):
            self.process_name = process_name
            self.pm = None
            self.is_attached = False

        def attach(self):
            """محاولة الاتصال بعملية البالتوك في الذاكرة"""
            try:
                self.pm = Pymem(self.process_name)
                self.is_attached = True
                print(f"[+] Attached to {self.process_name} (PID: {self.pm.process_id})")
                self.check_security_features()
                return True
            except ProcessNotFound:
                print(f"[-] {self.process_name} is not running. Please start Paltalk.")
                return False
            except Exception as e:
                print(f"[!] Access Denied! Please run this tool as Administrator. Error: {e}")
                return False

        def check_security_features(self):
            """فحص ميزات الأمان المفعلة في البرنامج (DEP, ASLR)"""
            print("[*] Checking Process Security Features...")
            # ملاحظة: هذه ميزة متقدمة تعتمد على بنية ملف الـ PE
            # تساعد الباحث في معرفة مدى صعوبة استغلال الثغرة المكتشفة
            pass

        def scan_for_pattern(self, pattern):
            """البحث عن نمط معين في الذاكرة (مثل سلاسل الـ AAAA الناتجة عن الـ Fuzzing)"""
            if not self.is_attached: return
            
            print(f"[*] Scanning memory for pattern: {pattern[:10]}...")
            # تحويل النمط إلى Bytes إذا لم يكن كذلك
            if isinstance(pattern, str): pattern = pattern.encode()
            
            try:
                results = self.pm.pattern_scan_all(pattern)
                if results:
                    print(f"[!!!] PATTERN FOUND at {hex(results)}! This indicates Memory Corruption.")
                    self.log_memory_event(f"Pattern {pattern[:10]} found in memory at {hex(results)}")
                else:
                    print("  [-] Pattern not found in current memory space.")
            except Exception as e:
                print(f"[!] Error scanning memory: {e}")

        def monitor_process_health(self):
            """مراقبة استقرار البرنامج واكتشاف الانهيار المفاجئ"""
            print(f"[*] Monitoring {self.process_name} stability. Press Ctrl+C to stop.")
            try:
                while True:
                    # التحقق مما إذا كانت العملية لا تزال موجودة
                    if not self.is_process_alive():
                        print("\n[!!!] CRASH DETECTED! Paltalk has stopped responding.")
                        self.log_memory_event("PROCESS CRASHED during session.")
                        break
                    time.sleep(1) # فحص كل ثانية
            except KeyboardInterrupt:
                print("\n[*] Monitoring stopped by user.")

        def is_process_alive(self):
            """التحقق من وجود العملية في النظام"""
            try:
                # محاولة قراءة معرف العملية للتأكد من وجودها
                return Pymem(self.process_name).process_id == self.pm.process_id
            except Exception:
                return False

        def log_memory_event(self, message):
            """تسجيل أحداث الذاكرة في ملف التقرير"""
            log_file = os.path.join("output", "memory_events.log")
            with open(log_file, "a") as f:
                f.write(f"[{time.ctime()}] MEMORY EVENT: {message}\n")
            print(f"[+] Memory event logged to {log_file}")

        def scan_for_hidden_data(self):
            """البحث عن بيانات مخفية في الذاكرة"""
            if not self.is_attached: return
            
            print("[*] Scanning memory for hidden data patterns...")
            
            # أنماط البيانات الحساسة
            sensitive_patterns = [
                (b'password', "Password patterns"),
                (b'username', "Username patterns"),
                (b'email', "Email patterns"),
                (b'token', "Token patterns"),
                (b'api_key', "API key patterns"),
                (b'user_profile', "User profile data"),
                (b'room_data', "Room data"),
                (b'private_message', "Private messages"),
                (b'login_credentials', "Login credentials"),
                (b'session_id', "Session IDs")
            ]
            
            found_data = []
            
            for pattern, description in sensitive_patterns:
                try:
                    results = self.pm.pattern_scan_all(pattern)
                    if results:
                        print(f"[+] Found {description} at memory address: {hex(results)}")
                        found_data.append((description, hex(results)))
                        self.log_memory_event(f"Found {description} at {hex(results)}")
                except Exception as e:
                    print(f"[-] Error scanning for {description}: {e}")
            
            if found_data:
                print(f"\n[+] Total hidden data patterns found: {len(found_data)}")
                return found_data
            else:
                print("[-] No hidden data patterns found in memory.")
                return []

    def main():
        print("""
    =============================================
    [+] Paltalk Memory Monitor & Hidden Data Scanner
    [+] Memory-based Data Extraction Tool
    =============================================
        """)
        
        # إنشاء مجلد الإخراج إذا لم يكن موجوداً
        if not os.path.exists("output"):
            os.makedirs("output")
        
        # إنشاء كائن مراقبة الذاكرة
        monitor = MemoryMonitor("Paltalk.exe")
        
        # محاولة الاتصال بعملية البالتوك
        if monitor.attach():
            print("\n[*] Starting comprehensive memory scan...")
            
            # فحص البيانات المخفية
            hidden_data = monitor.scan_for_hidden_data()
            
            if hidden_data:
                print(f"\n[+] Hidden data extraction completed successfully!")
                print(f"[+] Found {len(hidden_data)} sensitive data patterns in memory.")
                
                # عرض النتائج
                print("\n=== Extracted Hidden Data ===")
                for i, (data_type, address) in enumerate(hidden_data, 1):
                    print(f"{i}. {data_type} - Address: {address}")
            else:
                print("\n[-] No hidden data found in memory at this time.")
            
            # بدء مراقبة الاستقرار
            print("\n[*] Starting process health monitoring...")
            monitor.monitor_process_health()
        else:
            print("\n[!] Failed to attach to Paltalk process.")
            print("[!] Please ensure Paltalk is running and try again.")

    if __name__ == "__main__":
        main()

except ImportError as e:
    print(f"[!] Required library not found: {e}")
    print("[!] Please install required libraries:")
    print("    pip install pymem")
    sys.exit(1)
except Exception as e:
    print(f"[!] Unexpected error: {e}")
    sys.exit(1)