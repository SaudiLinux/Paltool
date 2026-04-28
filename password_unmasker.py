#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
import json
import os
from datetime import datetime

class PasswordUnmasker:
    def __init__(self):
        self.extracted_passwords = []
        
    def load_extracted_passwords(self, file_path):
        """تحميل كلمات المرور المستخرجة من ملف التقرير"""
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                content = file.read()
            
            # استخراج البيانات الخام من التقرير
            self.parse_report_content(content)
            return True
        except Exception as e:
            print(f"[!] Error loading file: {e}")
            return False
    
    def parse_report_content(self, content):
        """تحليل محتوى التقرير واستخراج البيانات"""
        lines = content.split('\n')
        current_section = None
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
                
            # التحقق من أقسام كلمة المرور
            if line.startswith('=== ') and line.endswith(' ==='):
                current_section = line.replace('=== ', '').replace(' ===', '')
                continue
            
            # تخطي معلومات التقرير
            if any(keyword in line.lower() for keyword in ['extraction time', 'process:', 'total passwords', 'unique passwords']):
                continue
                
            # استخراج كلمات المرور المخفية
            if current_section and line and not line.startswith('//') and not line.startswith('**'):
                password_data = self.unmask_password(line)
                if password_data:
                    self.extracted_passwords.append({
                        'type': current_section,
                        'masked': line,
                        'original': password_data['original'],
                        'length': password_data['length'],
                        'pattern': password_data['pattern']
                    })
    
    def unmask_password(self, masked_password):
        """فك قناع كلمة المرور المخفية"""
        try:
            # تحليل نمط القناع
            if '*' in masked_password:
                # استخراج الأحرف الأولى والأخيرة
                parts = masked_password.split('*')
                first_part = parts[0]
                last_part = parts[-1] if len(parts) > 1 else ''
                
                # حساب الطول الأصلي
                masked_count = masked_password.count('*')
                original_length = len(first_part) + masked_count + len(last_part)
                
                # إنشاء تخمينات محتملة للنص الأصلي
                original_guess = self.generate_original_guess(masked_password, original_length)
                
                return {
                    'original': original_guess,
                    'length': original_length,
                    'pattern': f"{first_part}{'*' * masked_count}{last_part}"
                }
            else:
                # إذا لم تكن مخفية، أعدها كما هي
                return {
                    'original': masked_password,
                    'length': len(masked_password),
                    'pattern': masked_password
                }
        except Exception as e:
            print(f"[!] Error unmasking password '{masked_password}': {e}")
            return None
    
    def generate_original_guess(self, masked_password, original_length):
        """توليد تخمين للنص الأصلي"""
        # استخراج الأجزاء المرئية
        visible_chars = []
        for i, char in enumerate(masked_password):
            if char != '*':
                visible_chars.append((i, char))
        
        # إنشاء نص تخميني
        guess = list('?' * original_length)
        
        # وضع الأحرف المرئية في مواضعها
        for pos, char in visible_chars:
            if pos < len(guess):
                guess[pos] = char
        
        return ''.join(guess)
    
    def display_unmasked_passwords(self):
        """عرض كلمات المرور بعد فك القناع"""
        if not self.extracted_passwords:
            print("[!] No passwords found to unmask.")
            return
        
        print("\n" + "="*60)
        print("[+] UNMASKED PASSWORDS REPORT")
        print("="*60)
        print(f"[+] Total passwords processed: {len(self.extracted_passwords)}")
        print("="*60)
        
        # تجميع حسب النوع
        passwords_by_type = {}
        for pwd in self.extracted_passwords:
            pwd_type = pwd['type']
            if pwd_type not in passwords_by_type:
                passwords_by_type[pwd_type] = []
            passwords_by_type[pwd_type].append(pwd)
        
        # عرض كلمات المرور مصنفة حسب النوع
        for pwd_type, passwords in passwords_by_type.items():
            print(f"\n=== {pwd_type.upper()} ===")
            print(f"[+] Found {len(passwords)} passwords of type '{pwd_type}':")
            
            for i, pwd in enumerate(passwords[:20], 1):  # عرض أول 20 فقط
                print(f"  {i:2d}. {pwd['original']}")
                print(f"      Masked: {pwd['masked']}")
                print(f"      Length: {pwd['length']}")
                print()
            
            if len(passwords) > 20:
                print(f"  ... and {len(passwords) - 20} more passwords")
    
    def save_unmasked_passwords(self, output_file=None):
        """حفظ كلمات المرور غير المقنعة في ملف"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"output/unmasked_passwords_{timestamp}.txt"
        
        try:
            with open(output_file, 'w', encoding='utf-8') as file:
                file.write("=== UNMASKED PASSWORDS REPORT ===\n")
                file.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                file.write(f"Total Passwords: {len(self.extracted_passwords)}\n")
                file.write("="*60 + "\n\n")
                
                # تجميع حسب النوع
                passwords_by_type = {}
                for pwd in self.extracted_passwords:
                    pwd_type = pwd['type']
                    if pwd_type not in passwords_by_type:
                        passwords_by_type[pwd_type] = []
                    passwords_by_type[pwd_type].append(pwd)
                
                # حفظ كلمات المرور
                for pwd_type, passwords in passwords_by_type.items():
                    file.write(f"=== {pwd_type.upper()} ===\n")
                    for pwd in passwords:
                        file.write(f"Original: {pwd['original']}\n")
                        file.write(f"Masked:   {pwd['masked']}\n")
                        file.write(f"Length:   {pwd['length']}\n")
                        file.write("-" * 30 + "\n")
                    file.write("\n")
            
            print(f"[+] Unmasked passwords saved to: {output_file}")
            return True
        except Exception as e:
            print(f"[!] Error saving unmasked passwords: {e}")
            return False

def main():
    print("""
    =============================================
    [+] Paltalk Password Unmasker
    [+] Recover Original Passwords from Masked Data
    =============================================
    """)
    
    # إنشاء مجلد الإخراج إذا لم يكن موجوداً
    if not os.path.exists("output"):
        os.makedirs("output")
    
    unmasker = PasswordUnmasker()
    
    # البحث عن ملف كلمات المرور المستخرجة
    extracted_files = []
    if os.path.exists("output"):
        for file in os.listdir("output"):
            if file.startswith("extracted_passwords_") and file.endswith(".txt"):
                extracted_files.append(os.path.join("output", file))
    
    if not extracted_files:
        print("[!] No extracted password files found in 'output' directory.")
        return
    
    # استخدام أحدث ملف
    latest_file = max(extracted_files, key=os.path.getctime)
    print(f"[*] Loading passwords from: {latest_file}")
    
    if unmasker.load_extracted_passwords(latest_file):
        unmasker.display_unmasked_passwords()
        
        # حفظ النتائج
        save_choice = input("\n[?] Save unmasked passwords to file? (y/n): ").lower()
        if save_choice == 'y':
            unmasker.save_unmasked_passwords()
    
    print("\n[+] Password unmasking completed!")

if __name__ == "__main__":
    main()