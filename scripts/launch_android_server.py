"""
خادم تشغيل نسخة الأندرويد عبر الشبكة المحلية (Local Wi-Fi Server)
يمكنك فتح هذا الرابط من هاتفك الأندرويد لتشغيل تطبيق حِصن مباشرة
"""
import http.server
import socket
import socketserver
import os
import sys
from pathlib import Path

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

PORT = 8080
DIRECTORY = Path(__file__).resolve().parent.parent / "mobile_web"

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIRECTORY), **kwargs)

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

if __name__ == "__main__":
    ip = get_local_ip()
    print("=" * 60)
    print("🛡️  خادم تطبيق حِصن للأندرويد (Al-Hisn Mobile Server)")
    print("=" * 60)
    print(f"\n📱 لفتح التطبيق على هاتفك الأندرويد المتصل بنفس شبكة الـ Wi-Fi:")
    print(f"👉 http://{ip}:{PORT}\n")
    print("💡 لتثبيت التطبيق على هاتفك:")
    print("1. افتح الرابط أعلاه في متصفح Chrome على هاتفك.")
    print("2. اضغط على القائمة (الثلاث نقاط) واختر 'إضافة إلى الشاشة الرئيسية' أو 'Install App'.")
    print("=" * 60)

    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nتم إيقاف الخادم.")
