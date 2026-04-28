import os
import sys
import time
import argparse
from config import *
from core.fuzzer import NetworkFuzzer
from core.static_analysis import StaticAnalyzer
from core.user_room_scanner import UserRoomScanner
from core.protocol_analyzer import PaltalkProtocolAnalyzer
from core.target_discovery import TargetDiscovery
from core.data_extractor import DataExtractor
# تأكد من استيراد وحدة مراقبة الذاكرة إذا قمت ببرمجتها
# from core.memory_monitor import MemoryMonitor

def print_banner():
    banner = """
    ==================================================
    [+] PVR - Paltalk Vulnerability Researcher v1.0
    [+] Technologies: Static, Network, Memory Research
    [+] Enhanced with Optional Target Discovery
    ==================================================
    """
    print(banner)

def parse_arguments():
    """تحليل وسطاء سطر الأوامر"""
    parser = argparse.ArgumentParser(
        description='PVR - Paltalk Vulnerability Researcher',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                    # Interactive mode with target selection
  python main.py -t 192.168.1.100   # Target specific IP
  python main.py -a                 # Auto-discover targets
  python main.py --auto --quick     # Auto-discover with quick scan
  python main.py -t 127.0.0.1 --no-user-scan  # Skip user scanning
        """
    )
    
    parser.add_argument('-t', '--target',
                       help='Target IP address (default: interactive selection)')
    
    parser.add_argument('-a', '--auto',
                       action='store_true',
                       help='Auto-discover targets without interaction')
    
    parser.add_argument('--quick',
                       action='store_true',
                       help='Quick scan mode (reduced timeouts and attempts)')
    
    parser.add_argument('--no-user-scan',
                       action='store_true',
                       help='Skip user and room scanning')
    
    parser.add_argument('--no-protocol-scan',
                       action='store_true',
                       help='Skip protocol analysis')
    
    parser.add_argument('--no-fuzz',
                       action='store_true',
                       help='Skip fuzzing phase')
    
    parser.add_argument('--output',
                       help='Custom output directory')
    
    return parser.parse_args()

def get_target_ip(args):
    """الحصول على عنوان IP الهدف مع خيار الاكتشاف التلقائي"""
    # إذا تم تحديد الهدف عبر سطر الأوامر
    if args.target:
        print(f"[*] Using command-line target: {args.target}")
        return args.target
    
    # إذا تم تمكين الاكتشاف التلقائي
    if args.auto:
        print("[*] Auto-discovering targets...")
        discovery = TargetDiscovery()
        target = discovery.auto_discover_target()
        return target
    
    # وضع تفاعلي
    print("\n[*] Target Configuration:")
    print("1. Auto-discover targets")
    print("2. Use configured target (127.0.0.1)")
    print("3. Enter custom target")
    
    while True:
        choice = input("Select option (1-3): ").strip()
        
        if choice == '1':
            print("[*] Starting auto-discovery...")
            discovery = TargetDiscovery()
            target = discovery.auto_discover_target()
            return target
            
        elif choice == '2':
            print(f"[*] Using configured target: {TARGET_IP}")
            return TARGET_IP
            
        elif choice == '3':
            custom_ip = input("Enter target IP address: ").strip()
            if discovery.validate_ip(custom_ip):
                print(f"[*] Using custom target: {custom_ip}")
                return custom_ip
            else:
                print("[!] Invalid IP address format")
                continue
                
        else:
            print("[!] Please enter 1, 2, or 3")
            
    # افتراضي
    return TARGET_IP

def main():
    # تحليل وسطاء سطر الأوامر
    args = parse_arguments()
    
    # إعداد دليل الإخراج المخصص إذا تم تحديده
    if args.output:
        global OUTPUT_DIR, LOG_FILE, CRASH_LOG, USER_ROOM_REPORT
        OUTPUT_DIR = args.output
        LOG_FILE = os.path.join(OUTPUT_DIR, "vulnerability_report.txt")
        CRASH_LOG = os.path.join(OUTPUT_DIR, "crash_details.log")
        USER_ROOM_REPORT = os.path.join(OUTPUT_DIR, "user_room_discovery.txt")
    
    print_banner()
    
    # اختيار الهدف بطريقة تفاعلية أو تلقائية
    target_ip = get_target_ip(args)
    
    print(f"\n[*] Selected target: {target_ip}")
    
    # تعديل الإعدادات لأوضاع المسح السريع
    if args.quick:
        global TIMEOUT, MAX_ATTEMPTS_PER_PORT, TRAFFIC_CAPTURE_DURATION
        TIMEOUT = 0.5
        MAX_ATTEMPTS_PER_PORT = 5
        TRAFFIC_CAPTURE_DURATION = 15
        print("[*] Quick scan mode enabled")

    # 1. المرحلة الأولى: التحليل الساكن للملفات (Static Analysis)
    print(f"\n[*] PHASE 1: Static Analysis of {PROCESS_NAME}")
    # نفترض وجود مسار ملف البالتوك في الإعدادات
    paltalk_path = r"C:\Program Files\Paltalk\Paltalk.exe" # مسار افتراضي
    
    if os.path.exists(paltalk_path):
        analyzer = StaticAnalyzer(paltalk_path)
        analyzer.find_insecure_apis()
    else:
        print(f"[-] Error: Could not find {paltalk_path}. Skipping static analysis.")

    # 2. المرحلة الثانية: فحص البروتوكول والشبكة (Network Fuzzing)
    if not args.no_fuzz:
        print(f"\n[*] PHASE 2: Network Protocol Fuzzing on {target_ip}")
        fuzzer = NetworkFuzzer(target_ip, PALTALK_PORTS)
        try:
            fuzzer.start_fuzzing()
        except KeyboardInterrupt:
            print("\n[!] Fuzzing stopped by user.")
    else:
        print("\n[*] PHASE 2: Skipping network fuzzing (disabled via --no-fuzz)")

    # 3. المرحلة الثالثة: فحص المستخدمين والغرف (User & Room Discovery)
    if not args.no_user_scan and (ENABLE_USER_SCANNING or ENABLE_ROOM_SCANNING):
        print(f"\n[*] PHASE 3: User & Room Discovery Scanning")
        print(f"[*] Scanning for active users and rooms on {target_ip}...")
        
        try:
            # إنشاء كائن الماسح الضوئي للمستخدمين والغرف
            user_room_scanner = UserRoomScanner(target_ip, PALTALK_PORTS)
            
            # بدء الفحص الشامل
            user_room_scanner.start_comprehensive_scan()
            
            # عرض النتائج الملخصة
            print(f"\n[+] User Discovery Results:")
            print(f"    Found {len(user_room_scanner.discovered_users)} users")
            print(f"    Found {len(user_room_scanner.discovered_rooms)} rooms")
            print(f"    Found {len(user_room_scanner.active_connections)} active connections")
            
        except KeyboardInterrupt:
            print("\n[!] User scanning stopped by user.")
        except Exception as e:
            print(f"[!] Error during user/room scanning: {e}")
    else:
        print("\n[*] PHASE 3: Skipping user/room scanning (disabled)")
    
    # 4. المرحلة الرابعة: تحليل بروتوكول البالتوك (Protocol Analysis)
    if not args.no_protocol_scan:
        print(f"\n[*] PHASE 4: Paltalk Protocol Analysis")
        print(f"[*] Analyzing Paltalk protocol traffic...")
        
        try:
            protocol_analyzer = PaltalkProtocolAnalyzer(target_ip)
            protocol_analyzer.start_protocol_analysis(duration=TRAFFIC_CAPTURE_DURATION)
            
        except KeyboardInterrupt:
            print("\n[!] Protocol analysis stopped by user.")
        except Exception as e:
            print(f"[!] Error during protocol analysis: {e}")
    else:
        print("\n[*] PHASE 4: Skipping protocol analysis (disabled)")
    
    # 5. المرحلة الخامسة: استخراج البيانات المتقدمة (Advanced Data Extraction)
    print(f"\n[*] PHASE 5: Advanced Data Extraction")
    print(f"[*] Extracting user profiles, credentials, messages, and files...")
    
    try:
        data_extractor = DataExtractor(target_ip, PALTALK_PORTS)
        extraction_report = data_extractor.start_advanced_extraction(duration=TRAFFIC_CAPTURE_DURATION)
        
        # عرض ملخص الاستخراج
        if extraction_report:
            print(f"\n[+] Data Extraction Summary:")
            print(f"    User Profiles: {extraction_report['extraction_summary']['data_types_found']['users']}")
            print(f"    Room Details: {extraction_report['extraction_summary']['data_types_found']['rooms']}")
            print(f"    Credentials: {extraction_report['extraction_summary']['data_types_found']['credentials']}")
            print(f"    Messages: {extraction_report['extraction_summary']['data_types_found']['messages']}")
            print(f"    Files: {extraction_report['extraction_summary']['data_types_found']['files']}")
            print(f"    Metadata: {extraction_report['extraction_summary']['data_types_found']['metadata']}")
            print(f"    Total Packets Analyzed: {extraction_report['extraction_summary']['total_packets_analyzed']}")
            
    except KeyboardInterrupt:
        print("\n[!] Data extraction stopped by user.")
    except Exception as e:
        print(f"[!] Error during data extraction: {e}")
    
    # 6. المرحلة السادسة: مراقبة الذاكرة (Memory Research)
    print(f"\n[*] PHASE 6: Memory Monitoring & Crash Detection")
    print(f"[*] Monitoring process: {PROCESS_NAME}...")
    
    # هنا يتم استدعاء مراقب الذاكرة للبحث عن ثغرات الـ Overflow أثناء التشغيل
    # monitor = MemoryMonitor(PROCESS_NAME)
    # monitor.scan_for_patterns()

    print("\n[+] All tasks completed. Results saved to: " + LOG_FILE)

if __name__ == "__main__":
    # إنشاء مجلد المخرجات إذا لم يكن موجوداً
    if not os.path.exists("output"):
        os.makedirs("output")
        
    try:
        main()
    except Exception as e:
        print(f"\n[!] Critical Error: {str(e)}")
        sys.exit(1)