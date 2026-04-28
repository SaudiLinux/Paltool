import pefile
import os
import time
from config import *

class StaticAnalyzer:
    def __init__(self, file_path):
        self.file_path = file_path
        self.findings = []

    def analyze_binary(self):
        """تحليل ملف EXE أو DLL واحد بحثاً عن الدوال الضعيفة"""
        if not os.path.exists(self.file_path):
            print(f"[-] File not found: {self.file_path}")
            return

        print(f"[*] Analyzing: {os.path.basename(self.file_path)}")
        
        try:
            # تحميل ملف الـ PE (Portable Executable)
            pe = pefile.PE(self.file_path)
            
            # التحقق من وجود جدول الاستيراد (Import Directory)
            if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                print("  [-] No Import Directory found.")
                return

            # فحص كافة المكتبات (DLLs) والدوال المستوردة
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8')
                
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name
                        # مقارنة اسم الدالة مع القائمة السوداء في config.py
                        if func_name in DANGEROUS_FUNCTIONS:
                            result = f"[!] VULNERABLE API FOUND: {func_name.decode()} in {dll_name}"
                            print(f"  {result}")
                            self.findings.append(result)

            # تسجيل النتائج إذا وجدت
            if self.findings:
                self.save_report()
            else:
                print("  [+] No insecure APIs detected in this file.")

        except pefile.PEFormatError:
            print(f"  [!] Error: {os.path.basename(self.file_path)} is not a valid PE file.")
        except Exception as e:
            print(f"  [!] Analysis error: {str(e)}")

    def scan_paltalk_directory(self):
        """البحث في مجلد البالتوك بالكامل وتحليل كافة ملفات الـ DLL و الـ EXE"""
        paltalk_dir = os.path.dirname(self.file_path)
        print(f"[*] Starting Recursive Scan in: {paltalk_dir}")
        
        for root, dirs, files in os.walk(paltalk_dir):
            for file in files:
                if file.lower().endswith(('.exe', '.dll', '.ocx')):
                    full_path = os.path.join(root, file)
                    self.file_path = full_path
                    self.analyze_binary()

    def save_report(self):
        """حفظ نتائج التحليل الساكن في ملف التقرير"""
        with open(LOG_FILE, "a") as f:
            f.write(f"\n--- Static Analysis Report ({time.ctime()}) ---\n")
            f.write(f"Target File/Dir: {self.file_path}\n")
            for finding in self.findings:
                f.write(finding + "\n")
            f.write("-" * 50 + "\n")
        # تفريغ النتائج بعد الحفظ لتجنب التكرار عند مسح ملفات متعددة
        self.findings = []

# يمكن استدعاؤه برمجياً من main.py كالتالي:
# analyzer = StaticAnalyzer(PALTALK_INSTALL_PATH)
# analyzer.scan_paltalk_directory()