import os

# ==========================================
# إعدادات الهدف (Target Settings)
# ==========================================
# عنوان IP الخاص بالجهاز الذي يعمل عليه البالتوك (غالباً جهازك المحلي للبحث)
TARGET_IP = "127.0.0.1" 

# الموانئ (Ports) التي يستخدمها البالتوك للاتصال ونقل البيانات
# الموانئ الشهيرة: 2080 (TCP), 2081 (UDP), 5001 (Media)
PALTALK_PORTS = [2080, 2081, 2090, 2091, 5001, 8000]

# اسم العملية البرمجية في نظام ويندوز لمراقبة الذاكرة
PROCESS_NAME = "Paltalk.exe"

# المسار الافتراضي لتثبيت البرنامج (قد يختلف حسب النسخة)
PALTALK_INSTALL_PATH = r"C:\Program Files (x86)\Paltalk\Paltalk.exe"

# ==========================================
# إعدادات الفحص (Fuzzing & Analysis Settings)
# ==========================================
# المدة الزمنية القصيرة لانتظار الرد من المنفذ (بالثواني)
TIMEOUT = 1.5

# حجم البيانات العشوائية التي سيتم إرسالها في كل محاولة فحص (Bytes)
FUZZ_PAYLOAD_SIZE = 1024 

# عدد المحاولات لكل منفذ عند تشغيل الـ Fuzzer
MAX_ATTEMPTS_PER_PORT = 10

# ==========================================
# إعدادات المخرجات والتقارير (Output Settings)
# ==========================================
# المجلد الذي سيحتوي على نتائج الفحص والـ Logs
OUTPUT_DIR = "output"

# ملف التقرير النهائي للثغرات المكتشفة
LOG_FILE = os.path.join(OUTPUT_DIR, "vulnerability_report.txt")

# ملف لتسجيل حوادث الانهيار (Crash Logs)
CRASH_LOG = os.path.join(OUTPUT_DIR, "crash_details.log")

# ==========================================
# قائمة الدوال الضعيفة المستهدفة (Vulnerable Functions)
# ==========================================
# دوال لغة C التي نبحث عنها في ملفات الـ DLL والـ EXE لأنها تسبب Buffer Overflow
DANGEROUS_FUNCTIONS = [
    b'strcpy', b'strcat', b'gets', b'sprintf', 
    b'vsprintf', b'scanf', b'wcscpy', b'memcpy'
]

# ==========================================
# إعدادات فحص المستخدمين والغرف (User & Room Scanning)
# ==========================================
# تمكين فحص المستخدمين والغرف
ENABLE_USER_SCANNING = True
ENABLE_ROOM_SCANNING = True

# مدة التقاط حركة المرور للتحليل (بالثواني)
TRAFFIC_CAPTURE_DURATION = 30

# عدد الغرف التي سيتم فحصها كحد أقصى
MAX_ROOMS_TO_SCAN = 10

# أنماط أسماء المستخدمين المستهدفة
USER_NAME_PATTERNS = [
    rb'user["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'nickname["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'username["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'from["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'sender["\']?\s*[:=]\s*["\']([^"\']+)["\']',
]

# أنماط أسماء الغرف المستهدفة
ROOM_NAME_PATTERNS = [
    rb'room["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'channel["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'group["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'chatroom["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    rb'roomname["\']?\s*[:=]\s*["\']([^"\']+)["\']',
]

# أوامر بروتوكول البالتوك المستهدفة
PALTALK_COMMANDS = [
    b'LOGIN', b'LOGOUT', b'JOIN', b'LEAVE', b'MSG', b'PRIVMSG',
    b'USERLIST', b'ROOMLIST', b'WHOIS', b'KICK', b'BAN', b'TOPIC'
]

# ملف تقرير اكتشاف المستخدمين والغرف
USER_ROOM_REPORT = os.path.join(OUTPUT_DIR, "user_room_discovery.txt")

# ==========================================
# إعدادات استخراج البيانات المتقدمة (Advanced Data Extraction)
# ==========================================
# تمكين استخراج البيانات المتقدمة
ENABLE_ADVANCED_EXTRACTION = True

# مدة استخراج البيانات المتقدمة (بالثواني)
EXTRACTION_DURATION = 60

# أنماط استخراج البيانات الحساسة
SENSITIVE_DATA_PATTERNS = [
    rb'password\s*[:=]\s*["\']([^"\']+)["\']',
    rb'email\s*[:=]\s*["\']([^"\']+@[^"\']+)["\']',
    rb'phone\s*[:=]\s*["\'](\+?[0-9\-\s\(\)]+)["\']',
    rb'credit_card\s*[:=]\s*["\']([0-9\s\-]{13,19})["\']',
    rb'ssn\s*[:=]\s*["\']([0-9\-]{9,11})["\']',
    rb'api_key\s*[:=]\s*["\']([a-zA-Z0-9\-_]{16,64})["\']',
    rb'token\s*[:=]\s*["\']([a-zA-Z0-9\-_\.]{16,256})["\']'
]

# تمكين فك التشفير
ENABLE_DECRYPTION = True

# مفاتيح التشفير المحتملة
DECRYPTION_KEYS = [b'paltalk', b'PAL', b'123', b'key', b'x', b'secret', b'admin']

# أنماط استخراج الملفات
FILE_EXTRACTION_PATTERNS = [
    rb'filename\s*[:=]\s*["\']([^"\']+\.(jpg|jpeg|png|gif|pdf|doc|docx|txt|mp3|mp4|avi))["\']',
    rb'file_path\s*[:=]\s*["\']([^"\']+)["\']',
    rb'upload_path\s*[:=]\s*["\']([^"\']+)["\']',
    rb'download_url\s*[:=]\s*["\'](https?://[^"\']+)["\']'
]

# تمكين استخراج الرسائل
ENABLE_MESSAGE_EXTRACTION = True

# أنماط استخراج الرسائل
MESSAGE_EXTRACTION_PATTERNS = [
    rb'message_content\s*[:=]\s*["\']([^"\']+)["\']',
    rb'chat_text\s*[:=]\s*["\']([^"\']+)["\']',
    rb'private_message\s*[:=]\s*["\']([^"\']+)["\']',
    rb'room_message\s*[:=]\s*["\']([^"\']+)["\']'
]

# ملف تقرير الاستخراج المتقدم
ADVANCED_EXTRACTION_REPORT = os.path.join(OUTPUT_DIR, "advanced_extraction_report.json")
EXTRACTION_SUMMARY_REPORT = os.path.join(OUTPUT_DIR, "extraction_summary.txt")