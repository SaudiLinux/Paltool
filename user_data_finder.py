#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
import re
from datetime import datetime

class UserDataFinder:
    def __init__(self):
        self.output_dir = "output"
        self.found_data = []
        
    def search_for_user(self, username):
        """البحث عن مستخدم معين في جميع البيانات المستخرجة"""
        print(f"[*] Searching for user: {username}")
        print("="*60)
        
        # البحث في جميع ملفات الإخراج
        if not os.path.exists(self.output_dir):
            print("[!] Output directory not found!")
            return
        
        # البحث في ملفات النصوص
        self.search_in_text_files(username)
        
        # البحث في ملفات JSON
        self.search_in_json_files(username)
        
        # البحث في ملفات السجلات
        self.search_in_log_files(username)
        
        # عرض النتائج
        self.display_results(username)
    
    def search_in_text_files(self, username):
        """البحث في ملفات النصوص"""
        text_files = [
            "extracted_passwords_1775333138.txt",
            "extracted_usernames_1775332380.txt", 
            "vulnerability_report.txt"
        ]
        
        for filename in text_files:
            filepath = os.path.join(self.output_dir, filename)
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        
                    # البحث عن اسم المستخدم
                    if username in content:
                        lines = content.split('\n')
                        for i, line in enumerate(lines):
                            if username in line:
                                self.found_data.append({
                                    'file': filename,
                                    'line_number': i+1,
                                    'content': line.strip(),
                                    'context': self.get_context(lines, i)
                                })
                                
                except Exception as e:
                    print(f"[!] Error reading {filename}: {e}")
    
    def search_in_json_files(self, username):
        """البحث في ملفات JSON"""
        json_files = ["memory_extraction_report.json"]
        
        for filename in json_files:
            filepath = os.path.join(self.output_dir, filename)
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    
                    # البحث في البيانات المستخرجة
                    self.search_in_json_data(data, filename, username)
                    
                except Exception as e:
                    print(f"[!] Error reading {filename}: {e}")
    
    def search_in_json_data(self, data, filename, username, path=""):
        """البحث المتكرر في بيانات JSON"""
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{path}.{key}" if path else key
                if username in str(key) or username in str(value):
                    self.found_data.append({
                        'file': filename,
                        'path': current_path,
                        'content': str(value)[:200],
                        'type': 'json'
                    })
                self.search_in_json_data(value, filename, username, current_path)
                
        elif isinstance(data, list):
            for i, item in enumerate(data):
                current_path = f"{path}[{i}]"
                if username in str(item):
                    self.found_data.append({
                        'file': filename,
                        'path': current_path,
                        'content': str(item)[:200],
                        'type': 'json'
                    })
                self.search_in_json_data(item, filename, username, current_path)
    
    def search_in_log_files(self, username):
        """البحث في ملفات السجلات"""
        log_files = ["memory_events.log"]
        
        for filename in log_files:
            filepath = os.path.join(self.output_dir, filename)
            if os.path.exists(filepath):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        
                    for i, line in enumerate(lines):
                        if username in line:
                            self.found_data.append({
                                'file': filename,
                                'line_number': i+1,
                                'content': line.strip(),
                                'type': 'log'
                            })
                            
                except Exception as e:
                    print(f"[!] Error reading {filename}: {e}")
    
    def get_context(self, lines, index, context_size=2):
        """الحصول على السياق المحيط"""
        start = max(0, index - context_size)
        end = min(len(lines), index + context_size + 1)
        return '\n'.join(lines[start:end])
    
    def display_results(self, username):
        """عرض نتائج البحث"""
        print(f"\n[*] Search Results for '{username}':")
        print("="*60)
        
        if not self.found_data:
            print(f"[!] No data found for user: {username}")
            print("\n[*] Suggestions:")
            print("1. Make sure Paltalk is running and active")
            print("2. The user might not be in the current memory/session")
            print("3. Try searching for partial names or different spellings")
            print("4. Check if the user is in a different room or session")
            return
        
        print(f"[+] Found {len(self.found_data)} references to '{username}':\n")
        
        for i, result in enumerate(self.found_data, 1):
            print(f"{i}. File: {result['file']}")
            if 'line_number' in result:
                print(f"   Line: {result['line_number']}")
            if 'path' in result:
                print(f"   Path: {result['path']}")
            print(f"   Content: {result['content']}")
            if 'context' in result:
                print(f"   Context:\n{result['context']}")
            print("-" * 40)
    
    def extract_user_profile(self, username):
        """استخراج ملف تعريف المستخدم الكامل"""
        print(f"\n[*] Extracting full profile for: {username}")
        print("="*60)
        
        profile_data = {
            'username': username,
            'passwords': [],
            'emails': [],
            'tokens': [],
            'rooms': [],
            'messages': [],
            'metadata': {}
        }
        
        # البحث عن كلمات مرور مرتبطة بالمستخدم
        self.find_related_passwords(username, profile_data)
        
        # البحث عن بيانات أخرى مرتبطة
        self.find_related_data(username, profile_data)
        
        return profile_data
    
    def find_related_passwords(self, username, profile_data):
        """البحث عن كلمات مرور مرتبطة بالمستخدم"""
        # هذا سيتطلب تحليلاً أكثر تعقيداً للربط بين المستخدمين وكلمات المرور
        print("[*] Searching for related passwords...")
        # يمكن تنفيذ هذا الجزء لاحقاً بناءً على البيانات المتوفرة
    
    def find_related_data(self, username, profile_data):
        """البحث عن بيانات أخرى مرتبطة"""
        print("[*] Searching for related data...")
        # يمكن تنفيذ هذا الجزء لاحقاً بناءً على البيانات المتوفرة

def main():
    print("""
    =============================================
    [+] Paltalk User Data Finder
    [+] Search for specific users in extracted data
    =============================================
    """)
    
    finder = UserDataFinder()
    
    # البحث عن المستخدم المحدد
    target_username = "مـــود عــالي"
    
    print(f"[*] Searching for user: {target_username}")
    finder.search_for_user(target_username)
    
    # استخراج ملف تعريف كامل
    profile = finder.extract_user_profile(target_username)
    
    print("\n[+] User data extraction completed!")

if __name__ == "__main__":
    main()