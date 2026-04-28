#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import os
import time

# إضافة مسار core إلى مسار الاستيراد
sys.path.append('core')

try:
    from pymem import Pymem
    from pymem.exception import ProcessNotFound
    
    class UsernameExtractor:
        def __init__(self, process_name):
            self.process_name = process_name
            self.pm = None
            self.is_attached = False
            self.extracted_usernames = []

        def attach(self):
            """الاتصال بعملية البالتوك"""
            try:
                self.pm = Pymem(self.process_name)
                self.is_attached = True
                print(f"[+] Attached to {self.process_name} (PID: {self.pm.process_id})")
                return True
            except ProcessNotFound:
                print(f"[-] {self.process_name} is not running. Please start Paltalk.")
                return False
            except Exception as e:
                print(f"[!] Access Denied! Please run as Administrator. Error: {e}")
                return False

        def extract_string_at_address(self, address, max_length=100):
            """استخراج سلسلة نصية من عنوان الذاكرة"""
            try:
                data = self.pm.read_bytes(address, max_length)
                null_pos = data.find(b'\x00')
                if null_pos != -1:
                    data = data[:null_pos]
                try:
                    return data.decode('utf-8', errors='ignore')
                except:
                    return data.decode('latin-1', errors='ignore')
            except Exception as e:
                print(f"[-] Error reading memory at {hex(address)}: {e}")
                return None

        def extract_usernames_from_memory(self):
            """استخراج أسماء المستخدمين من الذاكرة"""
            print("\n[*] Scanning memory for usernames...")
            
            username_patterns = [
                (b'username', "Username"),
                (b'nickname', "Nickname"),
                (b'display_name', "Display Name"),
                (b'user_name', "User Name"),
                (b'member_name', "Member Name"),
                (b'account_name', "Account Name"),
                (b'login_name', "Login Name"),
                (b'profile_name', "Profile Name"),
                (b'handle', "Handle"),
                (b'alias', "Alias")
            ]
            
            total_usernames = 0
            
            for pattern, pattern_name in username_patterns:
                try:
                    addresses = self.pm.pattern_scan_all(pattern, return_multiple=True)
                    if addresses:
                        print(f"\n[+] Found {len(addresses)} {pattern_name} patterns")
                        
                        for addr in addresses[:20]:  # حد أقصى 20 عنوان لكل نمط
                            # استخراج البيانات المحيطة
                            string_data = self.extract_string_at_address(addr + len(pattern), 50)
                            if string_data and len(string_data) > 2:  # تصفية البيانات القصيرة
                                # تنظيف البيانات واستخراج الأسماء
                                username = self.clean_username_data(string_data)
                                if username and self.is_valid_username(username):
                                    username_data = {
                                        'type': pattern_name,
                                        'address': hex(addr),
                                        'username': username,
                                        'raw_data': string_data[:100],
                                        'extraction_time': time.ctime()
                                    }
                                    self.extracted_usernames.append(username_data)
                                    print(f"  [+] {pattern_name}: {username}")
                                    total_usernames += 1
                                    
                except Exception as e:
                    print(f"[-] Error scanning for {pattern_name}: {e}")
            
            return total_usernames

        def clean_username_data(self, data):
            """تنظيف بيانات اسم المستخدم"""
            try:
                # إزالة الأحرف الخاصة والمسافات الزائدة
                import re
                
                # البحث عن الأسماء بين علامات الاقتباس
                quoted_names = re.findall(r'["\']([^"\']{3,20})["\']', data)
                if quoted_names:
                    return quoted_names[0].strip()
                
                # البحث عن الأسماء بعد علامات التجزئة
                colon_names = re.findall(r':["\']?([^"\':\s]{3,20})["\']?', data)
                if colon_names:
                    return colon_names[0].strip()
                
                # البحث عن الأسماء التي تحتوي على أحرف وأرقام فقط
                alphanumeric_names = re.findall(r'\b([a-zA-Z0-9_]{3,20})\b', data)
                if alphanumeric_names:
                    return alphanumeric_names[0].strip()
                
                # إذا لم يتم العثور على نمط، استخدم البيانات كما هي
                cleaned = data.strip()
                if len(cleaned) >= 3 and len(cleaned) <= 20:
                    return cleaned
                    
                return None
            except:
                return data.strip() if len(data.strip()) >= 3 else None

        def is_valid_username(self, username):
            """التحقق من صحة اسم المستخدم"""
            try:
                # يجب أن يكون بين 3 و20 حرف
                if len(username) < 3 or len(username) > 20:
                    return False
                
                # لا يجب أن يحتوي على أحرف خاصة غير مسموحة
                allowed_chars = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.')
                if not all(c in allowed_chars for c in username):
                    return False
                
                # لا يجب أن يكون نصاً برمجياً
                programming_keywords = ['function', 'var', 'let', 'const', 'class', 'div', 'span', 'html', 'css', 'js']
                if any(keyword in username.lower() for keyword in programming_keywords):
                    return False
                
                return True
            except:
                return False

        def extract_specific_usernames(self):
            """استخراج أسماء مستخدمين محددة من أنماط معروفة"""
            print("\n[*] Extracting specific usernames from known patterns...")
            
            # أنماط محددة لأسماء المستخدمين في بالتوك
            paltalk_patterns = [
                b'user["\']?\s*:\s*["\']([^"\']+)["\']',
                b'nickname["\']?\s*:\s*["\']([^"\']+)["\']',
                b'from["\']?\s*:\s*["\']([^"\']+)["\']',
                b'sender["\']?\s*:\s*["\']([^"\']+)["\']',
                b'member["\']?\s*:\s*["\']([^"\']+)["\']',
                b'participant["\']?\s*:\s*["\']([^"\']+)["\']'
            ]
            
            import re
            unique_usernames = set()
            
            for pattern in paltalk_patterns:
                try:
                    # البحث في الذاكرة بالكامل
                    memory_data = self.pm.read_bytes(self.pm.base_address, 1024*1024)  # 1MB
                    matches = re.findall(pattern, memory_data)
                    
                    for match in matches:
                        username = match.decode('utf-8', errors='ignore') if isinstance(match, bytes) else match
                        if self.is_valid_username(username):
                            unique_usernames.add(username)
                            
                except Exception as e:
                    print(f"[-] Error with pattern {pattern}: {e}")
            
            if unique_usernames:
                print(f"\n[+] Found {len(unique_usernames)} unique usernames:")
                for i, username in enumerate(sorted(unique_usernames), 1):
                    print(f"  {i:2d}. {username}")
                    
            return len(unique_usernames)

        def save_usernames_to_file(self):
            """حفظ أسماء المستخدمين المستخرجة في ملف"""
            if not self.extracted_usernames:
                print("[-] No usernames to save.")
                return
                
            filename = f"extracted_usernames_{int(time.time())}.txt"
            filepath = os.path.join("output", filename)
            
            try:
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write("=== Paltalk Username Extraction Report ===\n")
                    f.write(f"Extraction Time: {time.ctime()}\n")
                    f.write(f"Process: {self.process_name} (PID: {self.pm.process_id})\n")
                    f.write(f"Total Usernames Found: {len(self.extracted_usernames)}\n\n")
                    
                    # تجميع الأسماء حسب النوع
                    usernames_by_type = {}
                    for data in self.extracted_usernames:
                        username_type = data['type']
                        if username_type not in usernames_by_type:
                            usernames_by_type[username_type] = []
                        usernames_by_type[username_type].append(data['username'])
                    
                    for username_type, names in usernames_by_type.items():
                        f.write(f"\n=== {username_type.upper()} ===\n")
                        for name in sorted(set(names)):  # إزالة التكرارات
                            f.write(f"{name}\n")
                
                print(f"\n[+] Usernames saved to: {filepath}")
                
            except Exception as e:
                print(f"[!] Error saving usernames: {e}")

        def display_summary(self):
            """عرض ملخص الاستخراج"""
            print("\n" + "="*60)
            print("[+] USERNAME EXTRACTION SUMMARY")
            print("="*60)
            
            if self.extracted_usernames:
                print(f"[+] Total usernames extracted: {len(self.extracted_usernames)}")
                
                # تجميع حسب النوع
                usernames_by_type = {}
                for data in self.extracted_usernames:
                    username_type = data['type']
                    if username_type not in usernames_by_type:
                        usernames_by_type[username_type] = []
                    usernames_by_type[username_type].append(data['username'])
                
                print("\n[+] Breakdown by type:")
                for username_type, names in usernames_by_type.items():
                    unique_names = list(set(names))  # إزالة التكرارات
                    print(f"    {username_type}: {len(unique_names)} unique names")
                
                # عرض عينة من الأسماء
                print("\n[+] Sample usernames:")
                unique_usernames = list(set(data['username'] for data in self.extracted_usernames))
                for i, username in enumerate(sorted(unique_usernames)[:20], 1):
                    print(f"    {i:2d}. {username}")
                    
                if len(unique_usernames) > 20:
                    print(f"    ... and {len(unique_usernames) - 20} more")
                    
            else:
                print("[-] No usernames found in memory.")

    def main():
        print("""
    =============================================
    [+] Paltalk Username Extractor
    [+] Extract Usernames from Memory
    =============================================
        """)
        
        # إنشاء مجلد الإخراج
        if not os.path.exists("output"):
            os.makedirs("output")
        
        # إنشاء مستخرج أسماء المستخدمين
        extractor = UsernameExtractor("Paltalk.exe")
        
        # الاتصال بالعملية
        if extractor.attach():
            print("\n[*] Starting username extraction...")
            
            # استخراج أسماء المستخدمين
            total_found = extractor.extract_usernames_from_memory()
            
            # استخراج أسماء محددة
            specific_found = extractor.extract_specific_usernames()
            
            # عرض النتائج
            extractor.display_summary()
            
            # حفظ النتائج
            extractor.save_usernames_to_file()
            
            print(f"\n[+] Username extraction completed!")
            print(f"[+] Total usernames found: {total_found + specific_found}")
            
        else:
            print("\n[!] Failed to attach to Paltalk process.")
            print("[!] Please ensure Paltalk is running and try again.")

    if __name__ == "__main__":
        try:
            main()
        except KeyboardInterrupt:
            print("\n\n[!] Username extraction interrupted by user.")
            sys.exit(0)
        except Exception as e:
            print(f"\n[!] Unexpected error: {e}")
            sys.exit(1)

except ImportError as e:
    print(f"[!] Required library not found: {e}")
    print("[!] Please install required libraries:")
    print("    pip install pymem")
    sys.exit(1)