#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import time

# إضافة مسار core إلى مسار الاستيراد
sys.path.append('core')

from core.static_analysis import StaticAnalyzer
from config import *

def main():
    print("""
    =============================================
    [+] Paltalk Static Analyzer
    [+] Security Analysis of Paltalk Binary Files
    =============================================
    """)
    
    # إنشاء مجلد الإخراج إذا لم يكن موجوداً
    if not os.path.exists("output"):
        os.makedirs("output")
    
    # المسار الافتراضي لتثبيت البالتوك
    paltalk_paths = [
        r"C:\Program Files\Paltalk\Paltalk.exe",
        r"C:\Program Files (x86)\Paltalk\Paltalk.exe",
        r"C:\Users\%USERNAME%\AppData\Local\Paltalk\Paltalk.exe"
    ]
    
    # البحث عن ملف البالتوك
    target_path = None
    for path in paltalk_paths:
        expanded_path = os.path.expandvars(path)
        if os.path.exists(expanded_path):
            target_path = expanded_path
            break
    
    if not target_path:
        print("[!] Paltalk installation not found in standard locations.")
        custom_path = input("[?] Enter custom Paltalk path (or press Enter to skip): ").strip()
        if custom_path and os.path.exists(custom_path):
            target_path = custom_path
        else:
            print("[-] No valid Paltalk path provided. Exiting.")
            return
    
    print(f"[*] Target path: {target_path}")
    print(f"[*] Starting static analysis...")
    
    try:
        # إنشاء محلل ساكن
        analyzer = StaticAnalyzer(target_path)
        
        # تحليل الملف الأساسي
        print(f"\n[*] Analyzing main executable...")
        analyzer.analyze_binary()
        
        # المسح التكراري للمجلد بالكامل
        scan_directory = input("\n[?] Scan entire Paltalk directory? (y/n): ").lower()
        if scan_directory == 'y':
            print(f"[*] Starting recursive directory scan...")
            analyzer.scan_paltalk_directory()
        
        print(f"\n[+] Static analysis completed!")
        print(f"[+] Results saved to: {LOG_FILE}")
        
    except Exception as e:
        print(f"[!] Error during static analysis: {e}")
        return

if __name__ == "__main__":
    main()