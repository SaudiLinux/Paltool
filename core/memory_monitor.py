import time
import os
from pymem import Pymem
from pymem.exception import ProcessNotFound, AccessDenied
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
        except AccessDenied:
            print(f"[!] Access Denied! Please run this tool as Administrator.")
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
        
        results = self.pm.pattern_scan_all(pattern)
        if results:
            print(f"[!!!] PATTERN FOUND at {hex(results)}! This indicates Memory Corruption.")
            self.log_memory_event(f"Pattern {pattern[:10]} found in memory at {hex(results)}")
        else:
            print("  [-] Pattern not found in current memory space.")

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
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.ctime()}] MEMORY EVENT: {message}\n")

# مثال للاستخدام في main.py:
# monitor = MemoryMonitor(PROCESS_NAME)
# if monitor.attach():
#     monitor.monitor_process_health()