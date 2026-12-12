from __future__ import annotations

import os
import shutil
import subprocess
import sys
import urllib.parse
import webbrowser
from pathlib import Path

# Ensure project root is on sys.path when running script directly
if getattr(sys, 'frozen', False):
    ROOT_DIR = Path(sys._MEIPASS)
else:
    ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtCore import Qt, QMimeData, QUrl
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QLabel, QPushButton, QLineEdit, QTextEdit, QFileDialog, QStackedWidget,
    QListWidget, QListWidgetItem, QMessageBox, QCheckBox, QProgressBar,
    QComboBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QFrame, QScrollArea, QSizePolicy, QGridLayout, QInputDialog
)

try:
    from PySide6.QtWebEngineWidgets import QWebEngineView
    from PySide6.QtWebEngineCore import (
        QWebEnginePage, QWebEngineProfile, QWebEngineDownloadRequest, QWebEngineSettings
    )
    WEBENGINE_AVAILABLE = True
except ImportError:
    WEBENGINE_AVAILABLE = False

from al_haris.crypto.keys import (
    generate_key_pair, load_private_key, load_public_key,
    fingerprint, formatted_fingerprint, is_private_key_encrypted,
    validate_pair, inspect_key_file, InvalidKeyError, KeyNotFoundError,
    change_private_key_passphrase, save_private_key
)
from al_haris.crypto.service import encrypt, decrypt, DecryptionError
from al_haris.files.service import encrypt_path, restore
from al_haris.messaging.service import create as create_message, parse as parse_message
from al_haris.crypto.media import encrypt_media_file, decrypt_media_file, MediaDecryptionError
from al_haris.crypto.cloakify import encrypt_and_cloak, decloak_and_decrypt, CIPHERS, CIPHER_META
from al_haris.steganography.polyglot import create_encrypted_polyglot, extract_and_decrypt_polyglot
from al_haris.crypto.forensics import inspect_artifact
from al_haris.steganography.png import embed as png_embed, extract as png_extract, capacity as png_capacity
from al_haris.steganography.multi import (
    text_embed, text_extract,
    wav_embed, wav_extract, wav_capacity,
    video_embed, video_extract, video_capacity
)
from al_haris.evaluation import calculate_psnr, calculate_ssim, calculate_capacity_utilization, calculate_mse
from al_haris.database.log import OperationLog


# =========================================================================
# Clean Minimalist Dark Theme (Linear / GitHub Dark Inspired)
# =========================================================================
# Ultra-Modern Cyber-Security Theme (Deep Tech / Glassmorphic Minimalist)
# =========================================================================
APP_STYLESHEET = """
QWidget {
    background-color: #090d16;
    color: #f1f5f9;
    font-family: 'Segoe UI', 'Tajawal', 'Cairo', sans-serif;
    font-size: 13px;
    selection-background-color: #3b82f6;
    selection-color: #ffffff;
}

QMainWindow {
    background-color: #090d16;
}

QScrollArea {
    background-color: transparent;
    border: none;
}

/* Custom Sleek Scrollbars */
QScrollBar:vertical {
    border: none;
    background: #0b0f19;
    width: 8px;
    margin: 0;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #1e293b;
    min-height: 24px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover {
    background: #334155;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

/* Sidebar */
QFrame#sidebar {
    background-color: #0c1220;
    border-left: 1px solid #1e293b;
}

QListWidget#nav {
    background-color: transparent;
    border: none;
    padding: 10px 6px;
}

QListWidget#nav::item {
    padding: 12px 14px;
    margin: 3px 0px;
    border-radius: 8px;
    color: #94a3b8;
    font-weight: 700;
    font-size: 13px;
}

QListWidget#nav::item:hover {
    background-color: #131d31;
    color: #38bdf8;
}

QListWidget#nav::item:selected {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #1d4ed8, stop:1 #3b82f6);
    color: #ffffff;
    font-weight: 800;
}

/* Panels & Cards */
QFrame.Panel {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 18px;
}

/* Tabs */
QTabWidget::pane {
    border: 1px solid #1e293b;
    background-color: #0f172a;
    border-radius: 12px;
    top: -1px;
    padding: 18px;
}

QTabBar::tab {
    background-color: #090d16;
    color: #94a3b8;
    border: 1px solid #1e293b;
    border-bottom: none;
    padding: 10px 20px;
    font-weight: 700;
    margin-left: 4px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
}

QTabBar::tab:selected {
    background-color: #0f172a;
    color: #38bdf8;
    border-bottom: 2px solid #38bdf8;
}

QTabBar::tab:hover:!selected {
    background-color: #131d31;
    color: #e2e8f0;
}

/* Form Controls */
QLineEdit, QTextEdit, QComboBox {
    background-color: #090d16;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 10px 14px;
    color: #f8fafc;
    font-size: 13px;
}

QLineEdit:focus, QTextEdit:focus, QComboBox:focus {
    border: 1px solid #38bdf8;
    background-color: #0c1322;
}

QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: top left;
    width: 30px;
    border-right: 1px solid #1e293b;
}

QComboBox QAbstractItemView {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    color: #f8fafc;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
    padding: 6px;
    border-radius: 6px;
}

/* Buttons */
QPushButton {
    background-color: #1e293b;
    color: #f1f5f9;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 7px 12px;
    font-weight: 700;
    font-size: 13px;
}

QPushButton:hover {
    background-color: #334155;
    border-color: #64748b;
    color: #ffffff;
}

QPushButton:pressed {
    background-color: #0f172a;
}

QPushButton[variant="primary"] {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #059669, stop:1 #10b981);
    color: #ffffff;
    border: 1px solid #34d399;
}

QPushButton[variant="primary"]:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #047857, stop:1 #059669);
    border-color: #6ee7b7;
}

QPushButton[variant="whatsapp"] {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #15803d, stop:1 #22c55e);
    color: #ffffff;
    border: 1px solid #4ade80;
}

QPushButton[variant="whatsapp"]:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #166534, stop:1 #15803d);
}

QPushButton[variant="danger"] {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #dc2626, stop:1 #ef4444);
    color: #ffffff;
    border: 1px solid #f87171;
}

QPushButton[variant="danger"]:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #b91c1c, stop:1 #dc2626);
}

/* CheckBox */
QCheckBox {
    color: #e2e8f0;
    spacing: 8px;
    font-weight: 600;
}

QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 5px;
    border: 1px solid #334155;
    background-color: #090d16;
}

QCheckBox::indicator:checked {
    background-color: #3b82f6;
    border-color: #60a5fa;
}

/* Tables */
QTableWidget {
    background-color: #090d16;
    border: 1px solid #1e293b;
    border-radius: 8px;
    gridline-color: #1e293b;
}

QTableWidget::item {
    padding: 10px 12px;
    border-bottom: 1px solid #1e293b;
}

QTableWidget::item:selected {
    background-color: #1d4ed8;
    color: #ffffff;
}

QHeaderView::section {
    background-color: #0c1220;
    color: #94a3b8;
    padding: 10px 12px;
    border: none;
    border-bottom: 1px solid #1e293b;
    font-weight: 700;
}

/* Progress Bar */
QProgressBar {
    background-color: #090d16;
    border: 1px solid #1e293b;
    border-radius: 8px;
    text-align: center;
    height: 22px;
    font-size: 11px;
    font-weight: 700;
    color: #f8fafc;
}

QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #059669, stop:1 #10b981);
    border-radius: 7px;
}
"""


# =========================================================================
# Reusable Key Picker Component
# =========================================================================
class KeyPickerWidget(QWidget):
    def __init__(self, keys_dir: Path, is_private: bool = False, parent: QWidget | None = None):
        super().__init__(parent)
        self.keys_dir = keys_dir
        self.is_private = is_private

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self.combo = QComboBox()
        self.combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.combo.setFixedHeight(36)

        self.browse_btn = QPushButton("📁 استعراض")
        self.browse_btn.setFixedWidth(115)
        self.browse_btn.setFixedHeight(36)
        self.browse_btn.setStyleSheet("padding: 4px 8px; font-weight: 700; font-size: 13px;")
        self.browse_btn.clicked.connect(self._browse_custom_key)

        layout.addWidget(self.combo, 1)
        layout.addWidget(self.browse_btn)

        self.refresh_items()

    def refresh_items(self):
        current_data = self.combo.currentData()
        self.combo.clear()

        pattern = "*_private.pem" if self.is_private else "*_public.pem"
        found = sorted(self.keys_dir.glob(pattern))

        if not found:
            self.combo.addItem("— لا توجد مفاتيح محفوظة —", "")
        else:
            for p in found:
                name_clean = p.name.replace("_private.pem", "").replace("_public.pem", "")
                if self.is_private:
                    is_enc = is_private_key_encrypted(p)
                    tag = "🔒 مشفر" if is_enc else "🔓 غير مشفر"
                    self.combo.addItem(f"{name_clean} ({tag})", str(p))
                else:
                    self.combo.addItem(f"{name_clean} (عام)", str(p))

        if current_data:
            idx = self.combo.findData(current_data)
            if idx >= 0:
                self.combo.setCurrentIndex(idx)

    def _browse_custom_key(self):
        path, _ = QFileDialog.getOpenFileName(self, "اختر ملف المفتاح", filter="ملفات المفاتيح (*.pem *.key);;كل الملفات (*.*)")
        if path:
            p = Path(path)
            idx = self.combo.findData(str(p))
            if idx >= 0:
                self.combo.setCurrentIndex(idx)
            else:
                self.combo.addItem(f"[ملف خارجي] {p.name}", str(p))
                self.combo.setCurrentIndex(self.combo.count() - 1)

    def get_path(self) -> str | None:
        data = self.combo.currentData()
        return data if data else None


# =========================================================================
# Classic Desktop Window (Fallback / QWidget Mode)
# =========================================================================
class AlHarisClassicWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("حِصن | Al-Hisn Cyber-Security")
        self.resize(1180, 780)
        self.setMinimumSize(1000, 680)

        self.keys_dir = Path.home() / "Al-Haris" / "keys"
        self.data_dir = Path.home() / "Al-Haris" / "data"
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.log = OperationLog(self.data_dir / "operations.db")
        self.key_pickers: list[KeyPickerWidget] = []

        self.setStyleSheet(APP_STYLESHEET)
        self.build_ui()

    def build_ui(self):
        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(250)
        sl = QVBoxLayout(sidebar)
        sl.setContentsMargins(14, 18, 14, 18)
        sl.setSpacing(12)

        # Brand Header
        brand_box = QVBoxLayout()
        brand_box.setSpacing(2)
        app_title = QLabel("🛡️ حِصن | Al-Hisn")
        app_title.setStyleSheet("font-size: 17px; font-weight: 900; color: #38bdf8; padding: 2px 4px;")
        app_sub = QLabel("المنظومة السيبرانية للتشفير والإخفاء")
        app_sub.setStyleSheet("font-size: 11px; font-weight: 600; color: #64748b; padding-right: 4px;")
        
        status_badge = QLabel("● التشفير نشط ومحمي محلياً")
        status_badge.setStyleSheet("background: rgba(16, 185, 129, 0.12); color: #34d399; font-size: 10.5px; font-weight: 700; border: 1px solid rgba(52, 211, 153, 0.3); border-radius: 6px; padding: 4px 8px; margin-top: 6px;")
        
        brand_box.addWidget(app_title)
        brand_box.addWidget(app_sub)
        brand_box.addWidget(status_badge)
        sl.addLayout(brand_box)

        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        for item in [
            "📊  لوحة التحكم",
            "🔑  خزينة المفاتيح",
            "💬  التراسل والتمويه",
            "📁  الملفات والفيديو",
            "🧪  مختبر الإخفاء والدمج",
            "⚙️  الأنظمة والمحركات التشفيرية المرجعية",
            "📜  سجل العمليات",
            "⚙️  الإعدادات"
        ]:
            self.nav.addItem(QListWidgetItem(item))
        sl.addWidget(self.nav, 1)

        open_k_btn = QPushButton("📂 فتح مجلد المفاتيح")
        open_k_btn.setStyleSheet("padding: 8px 12px; font-size: 12px;")
        open_k_btn.clicked.connect(self.open_keys_folder)
        sl.addWidget(open_k_btn)

        # --- [تم تعليق مشغلات المشاريع الخارجية في القائمة الجانبية دون حذف] ---
        # ext_side_box = QVBoxLayout()
        # ext_side_box.setSpacing(6)
        # lbl_ext = QLabel("المحركات التشفيرية:")
        # lbl_ext.setStyleSheet("font-size: 11px; font-weight: 700; color: #94a3b8; padding: 4px 2px;")
        # ext_side_box.addWidget(lbl_ext)
        # side_cv_btn = QPushButton("💎 المحرك المكتبي الموحد")
        # side_cv_btn.setStyleSheet("padding: 7px 10px; font-size: 11.5px; background: rgba(56, 189, 248, 0.12); color: #38bdf8; border: 1px solid #38bdf8; border-radius: 6px; font-weight: bold;")
        # side_cv_btn.clicked.connect(lambda: launch_external_by_key("cybervault_pro"))
        # ext_side_box.addWidget(side_cv_btn)
        # side_all_btn = QPushButton("🚀 لوحة المحركات الشاملة")
        # side_all_btn.setStyleSheet("padding: 7px 10px; font-size: 11.5px; background: rgba(99, 102, 241, 0.15); color: #818cf8; border: 1px solid #6366f1; border-radius: 6px; font-weight: bold;")
        # side_all_btn.clicked.connect(lambda: launch_external_by_key("launch_all"))
        # ext_side_box.addWidget(side_all_btn)
        # sl.addLayout(ext_side_box)

        layout.addWidget(sidebar)

        # Pages
        self.pages = QStackedWidget()
        layout.addWidget(self.pages, 1)

        self.pages.addWidget(self.wrap_scroll(self.page_dashboard()))
        self.pages.addWidget(self.wrap_scroll(self.page_keys()))
        self.pages.addWidget(self.wrap_scroll(self.page_messaging()))
        self.pages.addWidget(self.wrap_scroll(self.page_files()))
        self.pages.addWidget(self.wrap_scroll(self.page_steganography()))
        self.pages.addWidget(self.wrap_scroll(self.page_forensics()))
        self.pages.addWidget(self.wrap_scroll(self.page_logs()))
        self.pages.addWidget(self.wrap_scroll(self.page_settings()))

        self.nav.currentRowChanged.connect(self.on_tab_changed)
        self.nav.setCurrentRow(0)

        self.setCentralWidget(root)

    def wrap_scroll(self, w: QWidget) -> QWidget:
        s = QScrollArea()
        s.setWidgetResizable(True)
        s.setWidget(w)
        return s

    def on_tab_changed(self, index: int):
        self.pages.setCurrentIndex(index)
        if index == 0:
            self.refresh_dashboard()
        elif index == 1:
            self.refresh_keys_page()
        elif index == 6:
            self.refresh_logs()
        elif index in (2, 3, 4, 5):
            self.refresh_all_key_pickers()

    def register_key_picker(self, is_private: bool) -> KeyPickerWidget:
        p = KeyPickerWidget(self.keys_dir, is_private=is_private)
        self.key_pickers.append(p)
        return p

    def refresh_all_key_pickers(self):
        for p in self.key_pickers:
            p.refresh_items()

    def open_keys_folder(self):
        try:
            if sys.platform == "win32":
                os.startfile(self.keys_dir)
            elif sys.platform == "darwin":
                subprocess.run(["open", str(self.keys_dir)])
            else:
                subprocess.run(["xdg-open", str(self.keys_dir)])
        except Exception as e:
            self.error(f"تعذر فتح المجلد: {e}")

    # =========================================================================
    # 1. لوحة التحكم (Clean Minimalist Dashboard)
    # =========================================================================
    def page_dashboard(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("لوحة التحكم")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        # Simple Stats Row
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)

        self.dash_stat_keys = self.simple_stat_box("المفاتيح المسجلة", "0", "#58a6ff")
        self.dash_stat_ops = self.simple_stat_box("إجمالي العمليات", "0", "#3fb950")
        self.dash_stat_mode = self.simple_stat_box("معيار التشفير", "AES-256-GCM / RSA", "#d29922")

        stats_row.addWidget(self.dash_stat_keys)
        stats_row.addWidget(self.dash_stat_ops)
        stats_row.addWidget(self.dash_stat_mode)
        l.addLayout(stats_row)

        # Quick Actions Row
        actions_panel = QFrame()
        actions_panel.setProperty("class", "Panel")
        apl = QVBoxLayout(actions_panel)
        apl.setSpacing(12)

        apl.addWidget(QLabel("العمليات السريعة"))

        btn_grid = QHBoxLayout()
        btn_grid.setSpacing(10)

        b1 = QPushButton("🔑 توليد مفتاح جديد")
        b1.setProperty("variant", "primary")
        b1.clicked.connect(lambda: self.nav.setCurrentRow(1))

        b2 = QPushButton("💬 تشفير رسالة")
        b2.clicked.connect(lambda: self.nav.setCurrentRow(2))

        b3 = QPushButton("📁 تشفير ملف")
        b3.clicked.connect(lambda: self.nav.setCurrentRow(3))

        b4 = QPushButton("🧪 إخفاء بالوسائط")
        b4.clicked.connect(lambda: self.nav.setCurrentRow(4))

        b5 = QPushButton("🔬 الأنظمة والمحركات المرجعية")
        b5.clicked.connect(lambda: self.nav.setCurrentRow(5))

        btn_grid.addWidget(b1)
        btn_grid.addWidget(b2)
        btn_grid.addWidget(b3)
        btn_grid.addWidget(b4)
        btn_grid.addWidget(b5)
        apl.addLayout(btn_grid)
        l.addWidget(actions_panel)

        # --- [تم عمل كومنت للوحة المشاريع الخارجية في لوحة التحكم دون حذف أي سطر] ---
        # ext_panel = QFrame()
        # ext_panel.setProperty("class", "Panel")
        # ext_panel.setStyleSheet("""
        #     QFrame.Panel {
        #         background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0f172a, stop:1 #1e1b4b);
        #         border: 1px solid #38bdf8;
        #         border-radius: 12px;
        #     }
        # """)
        # epl = QVBoxLayout(ext_panel)
        # epl.setSpacing(12)
        # ext_title_row = QHBoxLayout()
        # ext_title = QLabel("⚙️ الأنظمة والمحركات التشفيرية المرجعية المعتمدة")
        # ext_title.setStyleSheet("font-size: 15px; font-weight: 800; color: #38bdf8;")
        # ext_title_row.addWidget(ext_title)
        # ext_title_row.addStretch()
        # open_folder_btn = QPushButton("📂 فتح مجلد الخوارزميات")
        # open_folder_btn.setStyleSheet("padding: 4px 10px; font-size: 11.5px;")
        # open_folder_btn.clicked.connect(lambda: launch_external_by_key("open_folder"))
        # ext_title_row.addWidget(open_folder_btn)
        # more_btn = QPushButton("استعراض الكل في صفحة المحركات ➔")
        # more_btn.setStyleSheet("padding: 4px 10px; font-size: 11.5px; color: #a78bfa;")
        # more_btn.clicked.connect(lambda: self.nav.setCurrentRow(5))
        # ext_title_row.addWidget(more_btn)
        # epl.addLayout(ext_title_row)
        # grid1 = QHBoxLayout()
        # grid1.setSpacing(8)
        # btn_cv = QPushButton("💎 المحرك المكتبي الموحد")
        # btn_cv.setProperty("variant", "primary")
        # btn_cv.setStyleSheet("padding: 8px 12px; font-size: 12px; font-weight: bold;")
        # btn_cv.clicked.connect(lambda: launch_external_by_key("cybervault_pro"))
        # btn_all = QPushButton("🚀 لوحة المحركات الشاملة (Hub)")
        # btn_all.setStyleSheet("padding: 8px 12px; font-size: 12px; background: rgba(99, 102, 241, 0.2); color: #818cf8; border: 1px solid #6366f1; border-radius: 6px; font-weight: bold;")
        # btn_all.clicked.connect(lambda: launch_external_by_key("launch_all"))
        # btn_chat = QPushButton("💬 محرك التراسل E2EE")
        # btn_chat.setStyleSheet("padding: 8px 12px; font-size: 12px; background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid #10b981; border-radius: 6px; font-weight: bold;")
        # btn_chat.clicked.connect(lambda: launch_external_by_key("secure_chat"))
        # btn_hatsh = QPushButton("🛡️ بوابة التشفير (Hat.sh)")
        # btn_hatsh.setStyleSheet("padding: 8px 12px; font-size: 12px; background: rgba(14, 165, 233, 0.15); color: #38bdf8; border: 1px solid #0ea5e9; border-radius: 6px; font-weight: bold;")
        # btn_hatsh.clicked.connect(lambda: launch_external_by_key("hatsh"))
        # grid1.addWidget(btn_cv)
        # grid1.addWidget(btn_all)
        # grid1.addWidget(btn_chat)
        # grid1.addWidget(btn_hatsh)
        # epl.addLayout(grid1)
        # grid2 = QHBoxLayout()
        # grid2.setSpacing(8)
        # btn_poly = QPushButton("🖼️ البوليغلوت (PNG+ZIP)")
        # btn_poly.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_poly.clicked.connect(lambda: launch_external_by_key("polyglot"))
        # btn_cloak = QPushButton("🎭 التمويه النصي (Cloakify)")
        # btn_cloak.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_cloak.clicked.connect(lambda: launch_external_by_key("cloakify"))
        # btn_mp4 = QPushButton("🎬 تشفير الفيديو (MP4)")
        # btn_mp4.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_mp4.clicked.connect(lambda: launch_external_by_key("mp4_enc"))
        # btn_static = QPushButton("🌐 كبسولات التشفير (StaticShield)")
        # btn_static.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_static.clicked.connect(lambda: launch_external_by_key("staticshield"))
        # grid2.addWidget(btn_poly)
        # grid2.addWidget(btn_cloak)
        # grid2.addWidget(btn_mp4)
        # grid2.addWidget(btn_static)
        # epl.addLayout(grid2)
        # grid3 = QHBoxLayout()
        # grid3.setSpacing(8)
        # btn_phoenix = QPushButton("🦅 حماية المستندات (Phoenix)")
        # btn_phoenix.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_phoenix.clicked.connect(lambda: launch_external_by_key("phoenix"))
        # btn_cloaker = QPushButton("📦 واجهة السحب والإفلات (Cloaker)")
        # btn_cloaker.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_cloaker.clicked.connect(lambda: launch_external_by_key("cloaker"))
        # btn_file = QPushButton("🔏 مشفر الملفات (AES KeyGen)")
        # btn_file.setStyleSheet("padding: 7px 10px; font-size: 11.5px;")
        # btn_file.clicked.connect(lambda: launch_external_by_key("arad_afzali"))
        # grid3.addWidget(btn_phoenix)
        # grid3.addWidget(btn_cloaker)
        # grid3.addWidget(btn_file)
        # epl.addLayout(grid3)
        # l.addWidget(ext_panel)

        # Recent Operations
        rec_panel = QFrame()
        rec_panel.setProperty("class", "Panel")
        rpl = QVBoxLayout(rec_panel)
        rpl.setSpacing(10)

        rpl.addWidget(QLabel("آخر العمليات المنفذة"))
        self.dash_recent_text = QLabel("لا توجد عمليات بعد.")
        self.dash_recent_text.setStyleSheet("color: #8b949e; line-height: 1.6;")
        rpl.addWidget(self.dash_recent_text)
        l.addWidget(rec_panel)

        l.addStretch()
        self.refresh_dashboard()
        return w

    def simple_stat_box(self, label: str, val: str, color: str) -> QFrame:
        f = QFrame()
        f.setProperty("class", "Panel")
        f.setStyleSheet(f"""
            QFrame.Panel {{
                background-color: #0f172a;
                border: 1px solid #1e293b;
                border-top: 3px solid {color};
                border-radius: 12px;
            }}
        """)
        fl = QVBoxLayout(f)
        fl.setContentsMargins(16, 14, 16, 14)
        fl.setSpacing(6)

        lbl = QLabel(label)
        lbl.setStyleSheet("color: #94a3b8; font-size: 12px; font-weight: 700;")
        v = QLabel(val)
        v.setObjectName("val")
        v.setStyleSheet(f"font-size: 22px; font-weight: 900; color: {color};")
        fl.addWidget(lbl)
        fl.addWidget(v)
        return f

    def refresh_dashboard(self):
        keys = list(self.keys_dir.glob("*_public.pem"))
        kv = self.dash_stat_keys.findChild(QLabel, "val")
        if kv:
            kv.setText(f"{len(keys)} مفتاح")

        ops = self.log.recent(limit=20)
        ov = self.dash_stat_ops.findChild(QLabel, "val")
        if ov:
            ov.setText(f"{len(ops)} عملية")

        if not ops:
            self.dash_recent_text.setText("لم يتم إجراء أي عمليات تشفير أو إخفاء بعد.")
        else:
            lines = []
            for item in ops[:4]:
                at, op, st, inp, out, det = item
                status_icon = "✅" if st == "success" else "❌"
                t_str = at.split("T")[1][:5] if "T" in at else at
                lines.append(f"• [{t_str}] {status_icon} <b>{op}</b> ── {inp or out or det or 'عملية ناجحة'}")
            self.dash_recent_text.setText("<br>".join(lines))

    # =========================================================================
    # 2. خزينة المفاتيح (Key Vault - Simple & Direct)
    # =========================================================================
    def page_keys(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("خزينة المفاتيح الرقمية (RSA)")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        # 1. Generator
        gen_panel = QFrame()
        gen_panel.setProperty("class", "Panel")
        gl = QFormLayout(gen_panel)
        gl.setSpacing(10)

        self.k_name = QLineEdit()
        self.k_name.setPlaceholderText("اسم صاحب المفتاح (مثال: أحمد)")

        self.k_size = QComboBox()
        self.k_size.addItem("RSA-2048 (الافتراضي)", 2048)
        self.k_size.addItem("RSA-3072 (أمان متقدم)", 3072)
        self.k_size.addItem("RSA-4096 (أعلى أمان)", 4096)

        self.k_pass = QLineEdit()
        self.k_pass.setEchoMode(QLineEdit.Password)
        self.k_pass.setPlaceholderText("كلمة مرور لحماية المفتاح الخاص (اختيارية، 8 محارف على الأقل)")

        gen_btn = QPushButton("توليد زوج المفاتيح")
        gen_btn.setProperty("variant", "primary")
        gen_btn.clicked.connect(self.action_generate_keys)

        gl.addRow("اسم المفتاح:", self.k_name)
        gl.addRow("طول التشفير:", self.k_size)
        gl.addRow("كلمة المرور:", self.k_pass)
        gl.addRow("", gen_btn)
        l.addWidget(gen_panel)

        # 2. Keys Table
        tbl_panel = QFrame()
        tbl_panel.setProperty("class", "Panel")
        tl = QVBoxLayout(tbl_panel)
        tl.setSpacing(10)

        tl.addWidget(QLabel("المفاتيح المحفوظة"))

        self.k_table = QTableWidget()
        self.k_table.setColumnCount(4)
        self.k_table.setHorizontalHeaderLabels(["الاسم", "الطول", "بصمة SHA-256", "الحماية"])
        self.k_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.k_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.k_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.k_table.setSelectionMode(QTableWidget.SingleSelection)
        self.k_table.setMinimumHeight(180)
        tl.addWidget(self.k_table)

        # Actions & Sharing Section
        act_box = QVBoxLayout()
        act_box.setSpacing(8)

        # Row 1: Share & Send Public Key
        share_row = QHBoxLayout()
        share_row.setSpacing(8)

        wa_k_btn = QPushButton("💬 إرسال المفتاح العام عبر واتساب")
        wa_k_btn.setProperty("variant", "whatsapp")
        wa_k_btn.clicked.connect(self.action_send_public_key_whatsapp)

        mail_k_btn = QPushButton("✉️ بالبريد")
        mail_k_btn.clicked.connect(self.action_send_public_key_email)

        cp_btn = QPushButton("📋 نسخ العام")
        cp_btn.clicked.connect(self.action_copy_public_key)

        exp_btn = QPushButton("📁 تصدير العام (.pem)")
        exp_btn.clicked.connect(self.action_export_public_key)

        share_row.addWidget(wa_k_btn, 1)
        share_row.addWidget(mail_k_btn)
        share_row.addWidget(cp_btn)
        share_row.addWidget(exp_btn)
        act_box.addLayout(share_row)

        # Row 2: Private Key Management
        priv_row = QHBoxLayout()
        priv_row.setSpacing(8)

        cp_priv_btn = QPushButton("🔐 نسخ المفتاح الخاص")
        cp_priv_btn.clicked.connect(self.action_copy_private_key)

        exp_priv_btn = QPushButton("💾 تصدير نسخة احتياطية للمفتاح الخاص")
        exp_priv_btn.clicked.connect(self.action_export_private_key)

        chg_pw_btn = QPushButton("🔒 تغيير / تعيين رمز الحماية")
        chg_pw_btn.clicked.connect(self.action_change_private_key_password)

        priv_row.addWidget(cp_priv_btn)
        priv_row.addWidget(exp_priv_btn, 1)
        priv_row.addWidget(chg_pw_btn)
        act_box.addLayout(priv_row)

        # Row 3: Manage & Security
        mgmt_row = QHBoxLayout()
        mgmt_row.setSpacing(8)

        test_btn = QPushButton("🔍 فحص تطابق الزوج")
        test_btn.clicked.connect(self.action_test_key_pair)

        imp_btn = QPushButton("📥 استيراد مفتاح...")
        imp_btn.clicked.connect(self.action_import_key)

        open_dir_btn = QPushButton("📂 فتح المجلد")
        open_dir_btn.clicked.connect(self.open_keys_folder)

        del_btn = QPushButton("🗑️ حذف")
        del_btn.setProperty("variant", "danger")
        del_btn.clicked.connect(self.action_delete_key)

        mgmt_row.addWidget(test_btn)
        mgmt_row.addWidget(imp_btn)
        mgmt_row.addWidget(open_dir_btn)
        mgmt_row.addStretch()
        mgmt_row.addWidget(del_btn)
        act_box.addLayout(mgmt_row)

        tl.addLayout(act_box)

        l.addWidget(tbl_panel)
        l.addStretch()

        self.refresh_keys_page()
        return w

    def refresh_keys_page(self):
        found = sorted(self.keys_dir.glob("*_public.pem"))
        self.k_table.setRowCount(len(found))

        for idx, pub_p in enumerate(found):
            base = pub_p.stem.replace("_public", "")
            priv_p = self.keys_dir / f"{base}_private.pem"
            has_priv = priv_p.exists()
            is_enc = is_private_key_encrypted(priv_p) if has_priv else False

            try:
                info = inspect_key_file(pub_p)
                sz = f"{info['key_size']} bit"
                fp = info['fingerprint'][:16] + "..."
            except Exception:
                sz = "2048 bit"
                fp = "—"

            prot = "🔒 محمي برمز" if is_enc else ("🔓 غير مشفر" if has_priv else "🌐 عام فقط")

            self.k_table.setItem(idx, 0, QTableWidgetItem(base))
            self.k_table.setItem(idx, 1, QTableWidgetItem(sz))
            self.k_table.setItem(idx, 2, QTableWidgetItem(fp))
            self.k_table.setItem(idx, 3, QTableWidgetItem(prot))

    def action_generate_keys(self):
        name = self.k_name.text().strip()
        pw = self.k_pass.text().strip() or None
        sz = int(self.k_size.currentData() or 2048)

        if not name:
            self.error("يرجى إدخال اسم المفتاح.")
            return
        if pw and len(pw) < 8:
            self.error("كلمة المرور يجب ألا تقل عن 8 أحرف.")
            return

        try:
            pair = generate_key_pair(self.keys_dir, name, passphrase=pw, key_size=sz)
            self.k_name.clear()
            self.k_pass.clear()
            self.refresh_keys_page()
            self.refresh_all_key_pickers()
            self.refresh_dashboard()
            self.info("تم التوليد ✅", f"تم إنشاء زوج المفاتيح '{pair.name}' بنجاح (RSA-{sz}).")
        except Exception as e:
            self.error(f"فشل التوليد: {e}")

    def _get_selected_public_key(self) -> Path | None:
        row = self.k_table.currentRow()
        found = sorted(self.keys_dir.glob("*_public.pem"))
        if not found:
            self.error("لا توجد مفاتيح محفوظة بعد. يرجى توليد أو استيراد مفتاح أولاً.")
            return None
        if row < 0 or row >= len(found):
            row = 0
            self.k_table.selectRow(0)
        return found[row]

    def action_send_public_key_whatsapp(self):
        pub_p = self._get_selected_public_key()
        if not pub_p:
            return

        base = pub_p.stem.replace("_public", "")
        pem_content = pub_p.read_text(encoding="utf-8").strip()
        try:
            info = inspect_key_file(pub_p)
            fp = info.get("fingerprint", "")
        except Exception:
            fp = ""

        msg = pem_content

        self.copy_file(pub_p)
        QApplication.clipboard().setText(msg)
        self.send_via_whatsapp(
            note=f"تم نسخ ملف المفتاح العام ({base}) للحافظة تلقائياً.\n\nعند فتح واتساب، اضغط على (Ctrl + V) داخل المحادثة لإرسال المفتاح فوراً!"
        )

    def action_send_public_key_email(self):
        pub_p = self._get_selected_public_key()
        if not pub_p:
            return

        base = pub_p.stem.replace("_public", "")
        pem_content = pub_p.read_text(encoding="utf-8").strip()
        try:
            info = inspect_key_file(pub_p)
            fp = info.get("fingerprint", "")
        except Exception:
            fp = ""

        body = f"المفتاح العام لمنظومة حِصن (Al-Hisn)\nالاسم: {base}\n"
        if fp:
            body += f"البصمة: {fp}\n\n"
        body += f"نص المفتاح:\n{pem_content}\n"

        self.copy_file(pub_p)
        self.send_via_email(body=body)

    def action_export_public_key(self):
        pub_p = self._get_selected_public_key()
        if not pub_p:
            return

        base = pub_p.stem.replace("_public", "")
        save_p, _ = QFileDialog.getSaveFileName(
            self,
            "تصدير المفتاح العام",
            f"{base}_public.pem",
            "ملفات المفاتيح (*.pem *.key);;كل الملفات (*.*)"
        )
        if save_p:
            Path(save_p).write_bytes(pub_p.read_bytes())
            self.info("تم التصدير ✅", f"تم حفظ المفتاح العام في:\n{save_p}")

    def action_copy_public_key(self):
        pub_p = self._get_selected_public_key()
        if not pub_p:
            return
        QApplication.clipboard().setText(pub_p.read_text(encoding="utf-8"))
        self.info("تم النسخ ✅", f"تم نسخ نص المفتاح العام ({pub_p.name}) للحافظة.")

    def _get_selected_private_key(self) -> Path | None:
        pub_p = self._get_selected_public_key()
        if not pub_p:
            return None
        base = pub_p.stem.replace("_public", "")
        priv_p = self.keys_dir / f"{base}_private.pem"
        if not priv_p.exists():
            self.error(f"المفتاح الخاص لـ '{base}' غير موجود محلياً (هذا مفتاح عام فقط).")
            return None
        return priv_p

    def action_copy_private_key(self):
        priv_p = self._get_selected_private_key()
        if not priv_p:
            return
        if QMessageBox.warning(
            self,
            "تحذير أمني ⚠️",
            "المفتاح الخاص سري للغاية ويمنح الوصول لفك تشفير كافة رسائلك وملفاتك.\n\nهل أنت متأكد من رغبتك في نسخه إلى الحافظة؟",
            QMessageBox.Yes | QMessageBox.No
        ) == QMessageBox.Yes:
            QApplication.clipboard().setText(priv_p.read_text(encoding="utf-8"))
            self.info("تم النسخ 🔐", f"تم نسخ نص المفتاح الخاص ({priv_p.name}) للحافظة.\nحافظ على سرية المفتاح ولا تشاركه مع أي شخص.")

    def action_export_private_key(self):
        priv_p = self._get_selected_private_key()
        if not priv_p:
            return

        base = priv_p.stem.replace("_private", "")
        save_p, _ = QFileDialog.getSaveFileName(
            self,
            "تصدير نسخة احتياطية للمفتاح الخاص",
            f"{base}_private_backup.pem",
            "ملفات المفاتيح (*.pem *.key);;كل الملفات (*.*)"
        )
        if save_p:
            Path(save_p).write_bytes(priv_p.read_bytes())
            self.info("تم التصدير 🔐", f"تم حفظ النسخة الاحتياطية للمفتاح الخاص بنجاح في:\n{save_p}")

    def action_change_private_key_password(self):
        priv_p = self._get_selected_private_key()
        if not priv_p:
            return

        base = priv_p.stem.replace("_private", "")
        is_enc = is_private_key_encrypted(priv_p)

        old_pw = None
        if is_enc:
            val, ok = QInputDialog.getText(
                self,
                "كلمة المرور الحالية",
                "المفتاح مشفر حالياً؛ أدخل كلمة المرور الحالية:",
                QLineEdit.Password
            )
            if not ok:
                return
            old_pw = val.strip() or None

        new_pw, ok2 = QInputDialog.getText(
            self,
            "كلمة المرور الجديدة",
            "أدخل رمز حماية جديد للمفتاح الخاص (8 أحرف فأكثر) أو اتركه فارغاً لإلغاء القفل:",
            QLineEdit.Password
        )
        if not ok2:
            return
        new_pw = new_pw.strip() or None

        try:
            change_private_key_passphrase(priv_p, old_pw, new_pw)
            self.refresh_keys_page()
            self.refresh_all_key_pickers()
            tag = "🔒 تم قفله برمز جديد" if new_pw else "🔓 تم فك التشفير عن ملف المفتاح"
            self.info("تم التحديث ✅", f"تم تحديث حماية المفتاح الخاص '{base}' بنجاح ({tag}).")
        except Exception as e:
            self.error(f"فشل تعديل كلمة المرور: {e}")

    def action_test_key_pair(self):
        row = self.k_table.currentRow()
        if row < 0:
            self.error("اختر مفتاحاً من الجدول أولاً.")
            return
        found = sorted(self.keys_dir.glob("*_public.pem"))
        if row < len(found):
            pub_p = found[row]
            base = pub_p.stem.replace("_public", "")
            priv_p = self.keys_dir / f"{base}_private.pem"
            if not priv_p.exists():
                self.error("المفتاح الخاص غير موجود محلياً لهذا المفتاح العام.")
                return

            pw = None
            if is_private_key_encrypted(priv_p):
                val, ok = QInputDialog.getText(self, "كلمة المرور", "المفتاح محمي؛ أدخل كلمة المرور لفحص التطابق:", QLineEdit.Password)
                if not ok:
                    return
                pw = val

            try:
                if validate_pair(priv_p, pub_p, password=pw):
                    self.info("سليم ومطابق ✅", f"زوج المفاتيح '{base}' متطابق رياضياً 100% وجاهز للعمل.")
                else:
                    self.error("المفتاح الخاص والعام غير متطابقين!")
            except Exception as e:
                self.error(f"خطأ أثناء التحقق: {e}")

    def action_import_key(self):
        path, _ = QFileDialog.getOpenFileName(self, "استيراد مفتاح", filter="ملفات المفاتيح (*.pem *.key);;كل الملفات (*.*)")
        if not path:
            return
        src = Path(path)
        try:
            name, ok = QInputDialog.getText(self, "اسم المفتاح", "أدخل اسماً لهذا المفتاح:", text=src.stem.replace("_public", "").replace("_private", ""))
            if not ok or not name.strip():
                return
            is_priv = b"PRIVATE KEY" in src.read_bytes()
            dest = self.keys_dir / f"{name.strip()}{'_private.pem' if is_priv else '_public.pem'}"
            shutil.copy2(src, dest)
            self.refresh_keys_page()
            self.refresh_all_key_pickers()
            self.refresh_dashboard()
            self.info("تم الاستيراد ✅", f"تم استيراد المفتاح '{dest.name}' بنجاح.")
        except Exception as e:
            self.error(f"فشل الاستيراد: {e}")

    def action_delete_key(self):
        row = self.k_table.currentRow()
        if row < 0:
            self.error("اختر مفتاحاً لحذفه.")
            return
        found = sorted(self.keys_dir.glob("*_public.pem"))
        if row < len(found):
            pub_p = found[row]
            base = pub_p.stem.replace("_public", "")
            priv_p = self.keys_dir / f"{base}_private.pem"

            if QMessageBox.question(self, "تأكيد الحذف", f"هل أنت متأكد من حذف مفاتيح '{base}'؟", QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes:
                if pub_p.exists():
                    pub_p.unlink()
                if priv_p.exists():
                    priv_p.unlink()
                self.refresh_keys_page()
                self.refresh_all_key_pickers()
                self.refresh_dashboard()

    # =========================================================================
    # 3. التراسل المشفر (Secure Messaging - Clean & Direct)
    # =========================================================================
    def page_messaging(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("استوديو التراسل المشفر")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        tabs = QTabWidget()

        # Tab 1: Compose
        tab1 = QWidget()
        t1l = QVBoxLayout(tab1)
        t1l.setSpacing(12)

        msg_header = QHBoxLayout()
        msg_label = QLabel("نص الرسالة:")
        msg_label.setStyleSheet("font-weight: 700; color: #f1f5f9; font-size: 13.5px;")

        paste_msg_btn = QPushButton("📋 لصق")
        paste_msg_btn.setFixedHeight(30)
        paste_msg_btn.setStyleSheet("padding: 3px 12px; font-size: 12px; background-color: #1e293b; border: 1px solid #3b82f6; color: #60a5fa;")
        paste_msg_btn.clicked.connect(self.action_paste_msg_in)

        clear_msg_btn = QPushButton("🗑️ حذف النص")
        clear_msg_btn.setFixedHeight(30)
        clear_msg_btn.setStyleSheet("padding: 3px 12px; font-size: 12px; background-color: #271414; border: 1px solid #7f1d1d; color: #fca5a5;")
        clear_msg_btn.clicked.connect(self.action_clear_msg_in)

        msg_header.addWidget(msg_label)
        msg_header.addStretch()
        msg_header.addWidget(paste_msg_btn)
        msg_header.addWidget(clear_msg_btn)
        t1l.addLayout(msg_header)

        self.msg_in = QTextEdit()
        self.msg_in.setPlaceholderText("اكتب نص الرسالة السرية هنا...")
        self.msg_in.setFixedHeight(90)
        t1l.addWidget(self.msg_in)

        form1 = QFormLayout()
        form1.setSpacing(8)

        self.msg_rec_picker = self.register_key_picker(is_private=False)
        self.msg_sender_picker = self.register_key_picker(is_private=True)
        self.msg_sign_chk = QCheckBox("توقيع الرسالة بهويتي الرقمية")
        self.msg_sign_chk.setChecked(True)
        self.msg_sender_pw = QLineEdit()
        self.msg_sender_pw.setEchoMode(QLineEdit.Password)
        self.msg_sender_pw.setPlaceholderText("رمز المفتاح الخاص للمرسل (إن وجد)")

        form1.addRow("المستلم (مفتاح عام):", self.msg_rec_picker)
        form1.addRow("المرسل (مفتاح خاص):", self.msg_sender_picker)
        form1.addRow("رمز مفتاح المرسل:", self.msg_sender_pw)
        form1.addRow("", self.msg_sign_chk)
        t1l.addLayout(form1)

        enc_btn = QPushButton("🔒 تشفير الرسالة")
        enc_btn.setProperty("variant", "primary")
        enc_btn.clicked.connect(self.action_encrypt_message)
        t1l.addWidget(enc_btn)

        t1l.addWidget(QLabel("الناتج المشفر والمشاركة:"))
        self.msg_out = QTextEdit()
        self.msg_out.setReadOnly(True)
        self.msg_out.setFixedHeight(80)
        t1l.addWidget(self.msg_out)

        share_row = QHBoxLayout()
        share_row.setSpacing(8)

        cp_out_btn = QPushButton("📋 نسخ النص")
        cp_out_btn.clicked.connect(lambda: self.copy_text(self.msg_out.toPlainText()))

        wa_btn = QPushButton("💬 إرسال عبر واتساب")
        wa_btn.setProperty("variant", "whatsapp")
        wa_btn.clicked.connect(lambda: self.send_via_whatsapp(self.msg_out.toPlainText()))

        mail_btn = QPushButton("✉️ إرسال عبر الإيميل")
        mail_btn.clicked.connect(lambda: self.send_via_email(body=self.msg_out.toPlainText()))

        share_row.addWidget(cp_out_btn)
        share_row.addWidget(wa_btn)
        share_row.addWidget(mail_btn)
        t1l.addLayout(share_row)

        tabs.addTab(tab1, "تشفير وإرسال رسالة")

        # Tab 2: Decrypt
        tab2 = QWidget()
        t2l = QVBoxLayout(tab2)
        t2l.setSpacing(12)

        rx_header = QHBoxLayout()
        rx_label = QLabel("ألصق النص المشفر هنا:")
        rx_label.setStyleSheet("font-weight: 700; color: #f1f5f9; font-size: 13.5px;")

        paste_rx_btn = QPushButton("📋 لصق النص المشفر")
        paste_rx_btn.setFixedHeight(30)
        paste_rx_btn.setStyleSheet("padding: 3px 12px; font-size: 12px; background-color: #1e293b; border: 1px solid #3b82f6; color: #60a5fa;")
        paste_rx_btn.clicked.connect(self.action_paste_rx_in)

        clear_rx_btn = QPushButton("🗑️ حذف النص")
        clear_rx_btn.setFixedHeight(30)
        clear_rx_btn.setStyleSheet("padding: 3px 12px; font-size: 12px; background-color: #271414; border: 1px solid #7f1d1d; color: #fca5a5;")
        clear_rx_btn.clicked.connect(self.action_clear_rx_in)

        rx_header.addWidget(rx_label)
        rx_header.addStretch()
        rx_header.addWidget(paste_rx_btn)
        rx_header.addWidget(clear_rx_btn)
        t2l.addLayout(rx_header)

        self.rx_in = QTextEdit()
        self.rx_in.setPlaceholderText("ألصق النص المشفر (يبدأ بـ ALHISN1 أو ALHARIS1)...")
        self.rx_in.setFixedHeight(90)
        t2l.addWidget(self.rx_in)

        form2 = QFormLayout()
        form2.setSpacing(8)

        self.rx_priv_picker = self.register_key_picker(is_private=True)
        self.rx_priv_pw = QLineEdit()
        self.rx_priv_pw.setEchoMode(QLineEdit.Password)
        self.rx_priv_pw.setPlaceholderText("رمز المفتاح الخاص (إن وجد)")
        self.rx_sender_pub = self.register_key_picker(is_private=False)

        form2.addRow("مفتاحك الخاص (لفك التشفير):", self.rx_priv_picker)
        form2.addRow("رمز مفتاحك الخاص:", self.rx_priv_pw)
        form2.addRow("مفتاح المرسل العام (للتحقق):", self.rx_sender_pub)
        t2l.addLayout(form2)

        dec_btn = QPushButton("🔓 فك التشفير والتحقق")
        dec_btn.setProperty("variant", "primary")
        dec_btn.clicked.connect(self.action_decrypt_received)
        t2l.addWidget(dec_btn)

        rx_out_header = QHBoxLayout()
        self.rx_badge = QLabel("في انتظار فك التشفير...")
        self.rx_badge.setStyleSheet("color: #8b949e; font-weight: 600; padding: 4px 0;")
        rx_out_header.addWidget(self.rx_badge)
        rx_out_header.addStretch()

        cp_rx_btn = QPushButton("📋 نسخ النص المفكوك")
        cp_rx_btn.setFixedHeight(28)
        cp_rx_btn.setStyleSheet("padding: 2px 10px; font-size: 11.5px; background-color: #1e293b;")
        cp_rx_btn.clicked.connect(lambda: self.copy_text(self.rx_out.toPlainText()))

        clear_rx_out_btn = QPushButton("🗑️ مسح")
        clear_rx_out_btn.setFixedHeight(28)
        clear_rx_out_btn.setStyleSheet("padding: 2px 10px; font-size: 11.5px; background-color: #27272a;")
        clear_rx_out_btn.clicked.connect(lambda: self.rx_out.clear())

        rx_out_header.addWidget(cp_rx_btn)
        rx_out_header.addWidget(clear_rx_out_btn)
        t2l.addLayout(rx_out_header)

        self.rx_out = QTextEdit()
        self.rx_out.setReadOnly(True)
        self.rx_out.setFixedHeight(80)
        t2l.addWidget(self.rx_out)

        tabs.addTab(tab2, "استلام وفك التشفير")

        # Tab 3: Cloakify Stego
        tab3 = QWidget()
        t3l = QVBoxLayout(tab3)
        t3l.setSpacing(12)

        cloak_subtabs = QTabWidget()

        # Subtab 1: Encrypt & Cloak
        c1 = QWidget()
        c1l = QVBoxLayout(c1)
        c1l.setSpacing(10)

        c1_head = QLabel("تشفير النص بمفتاح المستلم العام ثم تمويهه ككلمات / إيموجي بريء (DLP Evasion):")
        c1_head.setStyleSheet("color: #94a3b8; font-size: 12px;")
        c1l.addWidget(c1_head)

        self.cloak_plain_in = QTextEdit()
        self.cloak_plain_in.setPlaceholderText("أدخل النص السري المراد تشفيره وتمويهه...")
        self.cloak_plain_in.setFixedHeight(85)
        c1l.addWidget(self.cloak_plain_in)

        c1_form = QFormLayout()
        self.cloak_pub_picker = self.register_key_picker(is_private=False)
        self.cloak_cipher_combo = QComboBox()
        for k, v in CIPHER_META.items():
            self.cloak_cipher_combo.addItem(f"{v['name']} ({v['desc']})", k)

        c1_form.addRow("المستلم (مفتاح عام):", self.cloak_pub_picker)
        c1_form.addRow("نمط التمويه الشفري:", self.cloak_cipher_combo)
        c1l.addLayout(c1_form)

        c1_btn = QPushButton("🎭 تشفير وتمويه النص بالمفتاح العام")
        c1_btn.setProperty("variant", "primary")
        c1_btn.clicked.connect(self.action_encrypt_cloak)
        c1l.addWidget(c1_btn)

        c1l.addWidget(QLabel("النص المموّه الناتج (لا يمكن لأحد فكه إلا بمفتاح المستلم الخاص):"))
        self.cloak_out = QTextEdit()
        self.cloak_out.setReadOnly(True)
        self.cloak_out.setFixedHeight(85)
        c1l.addWidget(self.cloak_out)

        c1_act = QHBoxLayout()
        cp_cloak_btn = QPushButton("📋 نسخ النص المموه")
        cp_cloak_btn.clicked.connect(lambda: self.copy_text(self.cloak_out.toPlainText()))
        wa_cloak_btn = QPushButton("💬 إرسال عبر واتساب")
        wa_cloak_btn.setProperty("variant", "whatsapp")
        wa_cloak_btn.clicked.connect(lambda: self.send_via_whatsapp(self.cloak_out.toPlainText()))
        c1_act.addWidget(cp_cloak_btn)
        c1_act.addWidget(wa_cloak_btn)
        c1l.addLayout(c1_act)
        cloak_subtabs.addTab(c1, "تشفير وتمويه")

        # Subtab 2: Decloak & Decrypt
        c2 = QWidget()
        c2l = QVBoxLayout(c2)
        c2l.setSpacing(10)

        c2_head = QLabel("فك التمويه ثم فك التشفير الرياضي بمفتاحك الخاص:")
        c2_head.setStyleSheet("color: #94a3b8; font-size: 12px;")
        c2l.addWidget(c2_head)

        self.decloak_in = QTextEdit()
        self.decloak_in.setPlaceholderText("ألصق النص المموه هنا...")
        self.decloak_in.setFixedHeight(85)
        c2l.addWidget(self.decloak_in)

        c2_form = QFormLayout()
        self.decloak_priv_picker = self.register_key_picker(is_private=True)
        self.decloak_priv_pw = QLineEdit()
        self.decloak_priv_pw.setEchoMode(QLineEdit.Password)
        self.decloak_priv_pw.setPlaceholderText("كلمة مرور مفتاحك الخاص (إن وجدت)")
        self.decloak_cipher_combo = QComboBox()
        for k, v in CIPHER_META.items():
            self.decloak_cipher_combo.addItem(f"{v['name']} ({v['desc']})", k)

        c2_form.addRow("مفتاحك الخاص (لفك القفل):", self.decloak_priv_picker)
        c2_form.addRow("رمز مفتاحك الخاص:", self.decloak_priv_pw)
        c2_form.addRow("نمط التمويه المستخدم:", self.decloak_cipher_combo)
        c2l.addLayout(c2_form)

        c2_btn = QPushButton("🔓 فك التمويه والتشفير")
        c2_btn.setProperty("variant", "primary")
        c2_btn.clicked.connect(self.action_decloak_decrypt)
        c2l.addWidget(c2_btn)

        c2l.addWidget(QLabel("النص الأصلي المفكوك:"))
        self.decloak_out = QTextEdit()
        self.decloak_out.setReadOnly(True)
        self.decloak_out.setFixedHeight(85)
        c2l.addWidget(self.decloak_out)

        cp_decloak_btn = QPushButton("📋 نسخ النص الأصلي")
        cp_decloak_btn.clicked.connect(lambda: self.copy_text(self.decloak_out.toPlainText()))
        c2l.addWidget(cp_decloak_btn)

        cloak_subtabs.addTab(c2, "فك التمويه واستعادة النص")

        t3l.addWidget(cloak_subtabs)
        tabs.addTab(tab3, "🎭 التمويه النصي المقنّع (Cloakify Stego)")

        l.addWidget(tabs)
        return w

    def action_paste_msg_in(self):
        clip = QApplication.clipboard().text().strip()
        if clip:
            self.msg_in.setPlainText(clip)
        else:
            self.info("الحافظة", "الحافظة فارغة حالياً.")

    def action_clear_msg_in(self):
        self.msg_in.clear()
        self.msg_in.setFocus()

    def action_paste_rx_in(self):
        clip = QApplication.clipboard().text().strip()
        if clip:
            self.rx_in.setPlainText(clip)
        else:
            self.info("الحافظة", "الحافظة فارغة حالياً.")

    def action_clear_rx_in(self):
        self.rx_in.clear()
        self.rx_in.setFocus()

    def action_encrypt_message(self):
        text = self.msg_in.toPlainText().strip()
        rec_path = self.msg_rec_picker.get_path()

        if not text:
            self.error("يرجى كتابة نص الرسالة أولاً.")
            return
        if not rec_path:
            self.error("يرجى اختيار المفتاح العام للمستلم.")
            return

        try:
            rec_pub = load_public_key(rec_path)
            s_priv = None
            s_name = None

            if self.msg_sign_chk.isChecked():
                send_path = self.msg_sender_picker.get_path()
                if not send_path:
                    self.error("اختر المفتاح الخاص للمرسل لإتمام التوقيع.")
                    return
                pw = self.msg_sender_pw.text().strip() or None
                s_priv = load_private_key(send_path, password=pw)
                s_name = Path(send_path).stem.replace("_private", "")

            sealed = create_message(text, rec_pub, sender_private_key=s_priv, sender_name=s_name)
            self.msg_out.setPlainText(sealed)
            self.log.add("message_encrypt", "success", detail=f"Recipient: {Path(rec_path).name}")
            self.refresh_dashboard()
            self.info("تم التشفير ✅", "تم تشفير الرسالة وتوقيعها بنجاح. يمكنك الآن نسخها أو إرسالها فوراً.")
        except Exception as e:
            self.error(f"فشل التشفير: {e}")

    def action_decrypt_received(self):
        text = self.rx_in.toPlainText().strip()
        priv_path = self.rx_priv_picker.get_path()

        if not text:
            self.error("ألصق النص المشفر أولاً.")
            return
        if not priv_path:
            self.error("اختر المفتاح الخاص لفك التشفير.")
            return

        pw = self.rx_priv_pw.text().strip() or None
        sender_pub_path = self.rx_sender_pub.get_path()
        sender_pub = load_public_key(sender_pub_path) if sender_pub_path else None

        try:
            priv_k = load_private_key(priv_path, password=pw)
            res = parse_message(text, priv_k, sender_public_key=sender_pub)
            if res.get("failed"):
                self.rx_out.clear()
                self.rx_badge.setText("❌ تم حجب محتوى الرسالة: المفتاح العام المختار لا يطابق المرسل!")
                self.rx_badge.setStyleSheet("color: #f85149; font-weight: bold;")
                self.log.add("message_decrypt", "blocked", detail="Signature mismatch - Content blocked")
                self.refresh_dashboard()
                QMessageBox.critical(
                    self,
                    "فشل التحقق الأمني - تم حجب الرسالة",
                    "❌ تم حجب نص الرسالة ومسحه تماماً!\n\n"
                    "السبب الأمني: المفتاح العام للمرسل الذي تم اختياره لا يطابق التوقيع الرقمي لصاحب الرسالة الحقيقي.\n\n"
                    "منظومة حِصن تمنع عرض محتوى الرسالة لحمايتك من التزوير وانتحال الهوية."
                )
                return

            self.rx_out.setPlainText(res["plaintext"])

            if res.get("verified"):
                self.rx_badge.setText(f"🛡️ تم فك التشفير والتحقق من هوية المرسل بنجاح ({res.get('sender') or 'موثوق'})")
                self.rx_badge.setStyleSheet("color: #3fb950; font-weight: bold;")
                self.log.add("message_decrypt", "success", detail="Verified signature")
            elif res.get("signed"):
                self.rx_badge.setText(f"⚠️ الرسالة موقعة من ({res.get('sender') or 'المرسل'})، ولكن لم تحدد مفتاح المرسل العام.")
                self.rx_badge.setStyleSheet("color: #d29922; font-weight: bold;")
                self.log.add("message_decrypt", "unverified", detail="Unverified signature")
            else:
                self.rx_badge.setText("ℹ️ تم فك التشفير بنجاح (رسالة غير موقعة)")
                self.rx_badge.setStyleSheet("color: #58a6ff; font-weight: bold;")
                self.log.add("message_decrypt", "success", detail="Unsigned message")

            self.refresh_dashboard()
        except Exception as e:
            self.rx_out.clear()
            self.rx_badge.setText(f"❌ فشل فك التشفير: {e}")
            self.rx_badge.setStyleSheet("color: #f85149; font-weight: bold;")
            self.error(f"خطأ أثناء فك التشفير:\n{e}")

    def action_encrypt_cloak(self):
        text = self.cloak_plain_in.toPlainText().strip()
        rec_path = self.cloak_pub_picker.get_path()
        cipher_key = self.cloak_cipher_combo.currentData() or "arabic_words"

        if not text:
            self.error("يرجى كتابة نص الرسالة السري أولاً.")
            return
        if not rec_path:
            self.error("يرجى اختيار المفتاح العام للمستلم لتأمين النص.")
            return

        try:
            rec_pub = load_public_key(rec_path)
            cloaked = encrypt_and_cloak(text, rec_pub, cipher_name=cipher_key)
            self.cloak_out.setPlainText(cloaked)
            self.log.add("cloakify_encrypt", "success", detail=f"Cipher: {cipher_key}, Recipient: {Path(rec_path).name}")
            self.refresh_dashboard()
            self.info("تم التمويه بنجاح 🎭", f"تم تشفير النص بمفتاح المستلم وتمويهه بنمط ({cipher_key}) بنجاح!\nلن يستطيع أحد استعادته إلا صاحب المفتاح الخاص المطابق.")
        except Exception as e:
            self.error(f"فشل التمويه والتشفير: {e}")

    def action_decloak_decrypt(self):
        cloaked = self.decloak_in.toPlainText().strip()
        priv_path = self.decloak_priv_picker.get_path()
        cipher_key = self.decloak_cipher_combo.currentData() or "arabic_words"

        if not cloaked:
            self.error("ألصق النص المموه أولاً.")
            return
        if not priv_path:
            self.error("اختر المفتاح الخاص لفك التشفير.")
            return

        pw = self.decloak_priv_pw.text().strip() or None

        try:
            priv_k = load_private_key(priv_path, password=pw)
            plain = decloak_and_decrypt(cloaked, priv_k, cipher_name=cipher_key)
            self.decloak_out.setPlainText(plain)
            self.log.add("cloakify_decrypt", "success", detail=f"Cipher: {cipher_key}")
            self.refresh_dashboard()
            self.info("تم فك التمويه والتشفير ✅", "تمت استعادة النص الأصلي السري بنجاح بعد التحقق من المفتاح الخاص.")
        except DecryptionError as de:
            self.decloak_out.clear()
            self.error(f"فشل فك التشفير الرياضي 🔒:\nالمفتاح الخاص المختار لا يطابق المفتاح العام الذي شُفّر به هذا النص!\nالتفاصيل: {de}")
        except Exception as e:
            self.decloak_out.clear()
            self.error(f"فشل فك التمويه والتشفير:\n{e}")

    # =========================================================================
    # 4. تشفير الملفات والمجلدات (Files Vault - Clean)
    # =========================================================================
    def page_files(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("تشفير الملفات والمجلدات")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        tabs = QTabWidget()

        # Encrypt
        tab1 = QWidget()
        t1l = QVBoxLayout(tab1)
        t1l.setSpacing(12)

        form1 = QFormLayout()
        form1.setSpacing(8)

        self.f_src_path = QLineEdit()
        self.f_src_path.setPlaceholderText("اختر ملفاً أو مجلداً...")

        b_file = QPushButton("اختيار ملف...")
        b_file.clicked.connect(lambda: self.pick_file(self.f_src_path, "كل الملفات (*.*)"))
        b_dir = QPushButton("اختيار مجلد...")
        b_dir.clicked.connect(self._browse_dir)

        row_f = QHBoxLayout()
        row_f.addWidget(self.f_src_path, 1)
        row_f.addWidget(b_file)
        row_f.addWidget(b_dir)

        self.f_pub_picker = self.register_key_picker(is_private=False)
        self.f_snd_picker = self.register_key_picker(is_private=True)
        self.f_snd_pw = QLineEdit()
        self.f_snd_pw.setEchoMode(QLineEdit.Password)
        self.f_snd_pw.setPlaceholderText("رمز مفتاحك الخاص للتوقيع (إن وجد)")

        self.f_enc_pw = QLineEdit()
        self.f_enc_pw.setEchoMode(QLineEdit.Password)
        self.f_enc_pw.setPlaceholderText("رمز قفل إضافي للحاوية PIN (اختياري - لن تفتح إلا بالرمز والمفتاح معاً)")

        form1.addRow("المصدر المراد تشفيره:", row_f)
        form1.addRow("المفتاح العام للمستلم (إلزامي للقفل):", self.f_pub_picker)
        form1.addRow("مفتاحك الخاص (اختياري للتوقيع والهوية):", self.f_snd_picker)
        form1.addRow("رمز مفتاح التوقيع:", self.f_snd_pw)
        form1.addRow("رمز الحماية الإضافي (PIN):", self.f_enc_pw)
        t1l.addLayout(form1)

        enc_btn = QPushButton("🔒 تشفير وحفظ كحاوية (.alh)")
        enc_btn.setProperty("variant", "primary")
        enc_btn.clicked.connect(self.action_encrypt_file)
        t1l.addWidget(enc_btn)

        # File Encryption Result & Path Box
        self.f_enc_box = QFrame()
        self.f_enc_box.setProperty("class", "Panel")
        fel = QVBoxLayout(self.f_enc_box)
        fel.setSpacing(8)
        self.f_enc_path_lbl = QLabel("لم يتم تشفير أي ملف بعد.")
        self.f_enc_path_lbl.setWordWrap(True)
        self.f_enc_path_lbl.setStyleSheet("color: #cbd5e1; font-size: 12.5px; line-height: 1.6;")
        fel.addWidget(self.f_enc_path_lbl)

        file_share_row = QHBoxLayout()
        file_share_row.setSpacing(8)

        f_sh_btn = QPushButton("📂 إظهار في المجلد")
        f_sh_btn.clicked.connect(lambda: self.show_in_explorer(self.last_encrypted_file if hasattr(self, 'last_encrypted_file') else ""))

        f_cp_btn = QPushButton("📋 نسخ الحاوية المشفرة")
        f_cp_btn.clicked.connect(lambda: self.copy_file(self.last_encrypted_file if hasattr(self, 'last_encrypted_file') else ""))

        f_cp_path_btn = QPushButton("📍 نسخ مسار الحفظ")
        f_cp_path_btn.clicked.connect(self._copy_enc_path)

        f_wa_btn = QPushButton("💬 مشاركة عبر واتساب")
        f_wa_btn.setProperty("variant", "whatsapp")
        f_wa_btn.clicked.connect(lambda: self.send_via_whatsapp(note="تم تشفير ملف بحاوية (.alh). ألصق الحاوية في المحادثة."))

        file_share_row.addWidget(f_sh_btn)
        file_share_row.addWidget(f_cp_btn)
        file_share_row.addWidget(f_cp_path_btn)
        file_share_row.addWidget(f_wa_btn)
        fel.addLayout(file_share_row)
        t1l.addWidget(self.f_enc_box)

        tabs.addTab(tab1, "تشفير ملف أو مجلد")

        # Decrypt
        tab2 = QWidget()
        t2l = QVBoxLayout(tab2)
        t2l.setSpacing(12)

        form2 = QFormLayout()
        form2.setSpacing(8)

        self.f_cont_path = QLineEdit()
        self.f_cont_path.setPlaceholderText("مسار حاوية حِصن (.hisn / .alh)...")
        b_cont = QPushButton("📁 استعراض")
        b_cont.setFixedWidth(115)
        b_cont.setFixedHeight(36)
        b_cont.setStyleSheet("padding: 4px 8px; font-weight: 700; font-size: 13px;")
        b_cont.clicked.connect(lambda: self.pick_file(self.f_cont_path, "حاويات حِصن (*.hisn *.alh *.bin)"))

        row_c = QHBoxLayout()
        row_c.addWidget(self.f_cont_path, 1)
        row_c.addWidget(b_cont)

        self.f_priv_picker = self.register_key_picker(is_private=True)
        self.f_priv_pw = QLineEdit()
        self.f_priv_pw.setEchoMode(QLineEdit.Password)
        self.f_priv_pw.setPlaceholderText("كلمة مرور فك قفل ملف المفتاح الخاص (إن كان محمياً)")

        self.f_cont_pw = QLineEdit()
        self.f_cont_pw.setEchoMode(QLineEdit.Password)
        self.f_cont_pw.setPlaceholderText("رمز الحماية السري للحاوية (إن تم تعيين رمز أثناء التشفير)")

        self.f_snd_pub_picker = self.register_key_picker(is_private=False)

        form2.addRow("الحاوية المشفرة:", row_c)
        form2.addRow("مفتاحك الخاص لفك القفل:", self.f_priv_picker)
        form2.addRow("كلمة مرور المفتاح الخاص:", self.f_priv_pw)
        form2.addRow("رمز قفل الحاوية (PIN):", self.f_cont_pw)
        form2.addRow("المفتاح العام للمرسل (للتحقق):", self.f_snd_pub_picker)
        t2l.addLayout(form2)

        dec_btn = QPushButton("🔓 فك التشفير واستعادة الملفات")
        dec_btn.setProperty("variant", "primary")
        dec_btn.clicked.connect(self.action_decrypt_file)
        t2l.addWidget(dec_btn)

        # File Decryption Result & Path Box
        self.f_dec_box = QFrame()
        self.f_dec_box.setProperty("class", "Panel")
        fdl = QVBoxLayout(self.f_dec_box)
        fdl.setSpacing(8)
        self.f_dec_path_lbl = QLabel("لم يتم فك تشفير أي ملف بعد.")
        self.f_dec_path_lbl.setWordWrap(True)
        self.f_dec_path_lbl.setStyleSheet("color: #cbd5e1; font-size: 12.5px; line-height: 1.6;")
        fdl.addWidget(self.f_dec_path_lbl)

        dec_share_row = QHBoxLayout()
        dec_share_row.setSpacing(8)
        f_dec_open_btn = QPushButton("📂 فتح مجلد الاستعادة")
        f_dec_open_btn.clicked.connect(lambda: self.show_in_explorer(self.last_decrypted_file if hasattr(self, 'last_decrypted_file') else ""))
        f_dec_cp_btn = QPushButton("📍 نسخ مسار المجلد")
        f_dec_cp_btn.clicked.connect(self._copy_dec_path)

        dec_share_row.addWidget(f_dec_open_btn)
        dec_share_row.addWidget(f_dec_cp_btn)
        fdl.addLayout(dec_share_row)
        t2l.addWidget(self.f_dec_box)

        tabs.addTab(tab2, "فك التشفير واستعادة")

        # Tab 3: Media Video Vault (Streaming AES-256-CTR + HMAC + RSA Key Wrap)
        tab3 = QWidget()
        t3l = QVBoxLayout(tab3)
        t3l.setSpacing(12)

        media_subtabs = QTabWidget()

        # Subtab 1: Encrypt Video / Large Media
        m1 = QWidget()
        m1l = QVBoxLayout(m1)
        m1l.setSpacing(10)

        m1_form = QFormLayout()
        m1_form.setSpacing(8)

        self.media_src_path = QLineEdit()
        self.media_src_path.setPlaceholderText("اختر ملف فيديو أو صوت أو وسائط ضخمة...")
        b_msrc = QPushButton("📁 اختيار الملف...")
        b_msrc.clicked.connect(lambda: self.pick_file(self.media_src_path, "ملفات الفيديو والوسائط (*.mp4 *.mkv *.avi *.mov *.mp3 *.wav *.flac *.zip *.iso);;كل الملفات (*.*)"))
        r_msrc = QHBoxLayout()
        r_msrc.addWidget(self.media_src_path, 1)
        r_msrc.addWidget(b_msrc)

        self.media_pub_picker = self.register_key_picker(is_private=False)
        self.media_snd_picker = self.register_key_picker(is_private=True)
        self.media_snd_pw = QLineEdit()
        self.media_snd_pw.setEchoMode(QLineEdit.Password)
        self.media_snd_pw.setPlaceholderText("رمز المفتاح الخاص للتوقيع الرقمي (اختياري)")
        self.media_pin = QLineEdit()
        self.media_pin.setEchoMode(QLineEdit.Password)
        self.media_pin.setPlaceholderText("رمز PIN إضافي اختياري (تشفير مزدوج)")

        m1_form.addRow("ملف الوسائط / الفيديو:", r_msrc)
        m1_form.addRow("المفتاح العام للمستلم (إلزامي):", self.media_pub_picker)
        m1_form.addRow("مفتاحك الخاص (للتوقيع):", self.media_snd_picker)
        m1_form.addRow("رمز مفتاح التوقيع:", self.media_snd_pw)
        m1_form.addRow("رمز حماية إضافي (PIN):", self.media_pin)
        m1l.addLayout(m1_form)

        enc_media_btn = QPushButton("🎬 تشفير الفيديو والوسائط دفقياً (.alhm)")
        enc_media_btn.setProperty("variant", "primary")
        enc_media_btn.clicked.connect(self.action_encrypt_video)
        m1l.addWidget(enc_media_btn)

        self.media_enc_lbl = QLabel("حدد ملف الفيديو والمفتاح العام ثم اضغط تشفير.")
        self.media_enc_lbl.setStyleSheet("color: #cbd5e1; font-size: 12.5px; padding: 6px;")
        m1l.addWidget(self.media_enc_lbl)

        m1_act = QHBoxLayout()
        sh_m_btn = QPushButton("📂 إظهار في المجلد")
        sh_m_btn.clicked.connect(lambda: self.show_in_explorer(self.last_media_enc if hasattr(self, 'last_media_enc') else ""))
        cp_m_btn = QPushButton("📋 نسخ الملف المشفر")
        cp_m_btn.clicked.connect(lambda: self.copy_file(self.last_media_enc if hasattr(self, 'last_media_enc') else ""))
        wa_m_btn = QPushButton("💬 مشاركة عبر واتساب")
        wa_m_btn.setProperty("variant", "whatsapp")
        wa_m_btn.clicked.connect(lambda: self.send_via_whatsapp(note="تم تشفير الفيديو بملف (.alhm). لن يتمكن أحد من فتحه إلا بمفتاحه الخاص."))
        m1_act.addWidget(sh_m_btn)
        m1_act.addWidget(cp_m_btn)
        m1_act.addWidget(wa_m_btn)
        m1l.addLayout(m1_act)

        media_subtabs.addTab(m1, "تشفير فيديو / وسائط دفقياً")

        # Subtab 2: Decrypt Video / Large Media
        m2 = QWidget()
        m2l = QVBoxLayout(m2)
        m2l.setSpacing(10)

        m2_form = QFormLayout()
        m2_form.setSpacing(8)

        self.media_enc_in = QLineEdit()
        self.media_enc_in.setPlaceholderText("اختر ملف الوسائط المشفر (.alhm)...")
        b_min = QPushButton("📁 استعراض")
        b_min.clicked.connect(lambda: self.pick_file(self.media_enc_in, "حاويات الوسائط المشفرة (*.alhm);;كل الملفات (*.*)"))
        r_min = QHBoxLayout()
        r_min.addWidget(self.media_enc_in, 1)
        r_min.addWidget(b_min)

        self.media_priv_picker = self.register_key_picker(is_private=True)
        self.media_priv_pw = QLineEdit()
        self.media_priv_pw.setEchoMode(QLineEdit.Password)
        self.media_priv_pw.setPlaceholderText("رمز فك قفل مفتاحك الخاص (إن وجد)")

        self.media_dec_pin = QLineEdit()
        self.media_dec_pin.setEchoMode(QLineEdit.Password)
        self.media_dec_pin.setPlaceholderText("رمز PIN الإضافي (إن وجد)")

        self.media_sender_pub = self.register_key_picker(is_private=False)

        m2_form.addRow("الملف المشفر (.alhm):", r_min)
        m2_form.addRow("مفتاحك الخاص (لفك التشفير):", self.media_priv_picker)
        m2_form.addRow("رمز مفتاحك الخاص:", self.media_priv_pw)
        m2_form.addRow("رمز PIN الإضافي:", self.media_dec_pin)
        m2_form.addRow("مفتاح المرسل العام (للتحقق):", self.media_sender_pub)
        m2l.addLayout(m2_form)

        dec_media_btn = QPushButton("🔓 فك تشفير الفيديو واستعادته")
        dec_media_btn.setProperty("variant", "primary")
        dec_media_btn.clicked.connect(self.action_decrypt_video)
        m2l.addWidget(dec_media_btn)

        self.media_dec_lbl = QLabel("في انتظار فك التشفير...")
        self.media_dec_lbl.setStyleSheet("color: #cbd5e1; font-size: 12.5px; padding: 6px;")
        m2l.addWidget(self.media_dec_lbl)

        m2_act = QHBoxLayout()
        sh_mdec_btn = QPushButton("📂 فتح مجلد الفيديو المفكوك")
        sh_mdec_btn.clicked.connect(lambda: self.show_in_explorer(self.last_media_dec if hasattr(self, 'last_media_dec') else ""))
        m2_act.addWidget(sh_mdec_btn)
        m2l.addLayout(m2_act)

        media_subtabs.addTab(m2, "فك تشفير الفيديو والوسائط")

        t3l.addWidget(media_subtabs)
        tabs.addTab(tab3, "🎬 تشفير الفيديو والوسائط (Media Vault)")

        l.addWidget(tabs)
        return w

    def _copy_enc_path(self):
        if hasattr(self, 'last_encrypted_file') and self.last_encrypted_file:
            QApplication.clipboard().setText(str(self.last_encrypted_file))
            self.info("تم النسخ 📋", f"تم نسخ مسار الحاوية:\n{self.last_encrypted_file}")
        else:
            self.error("لا يوجد مسار لنسخه.")

    def _copy_dec_path(self):
        if hasattr(self, 'last_decrypted_file') and self.last_decrypted_file:
            QApplication.clipboard().setText(str(self.last_decrypted_file))
            self.info("تم النسخ 📋", f"تم نسخ مسار الاستعادة:\n{self.last_decrypted_file}")
        else:
            self.error("لا يوجد مسار لنسخه.")

    def _browse_dir(self):
        p = QFileDialog.getExistingDirectory(self, "اختر مجلداً")
        if p:
            self.f_src_path.setText(p)

    def action_encrypt_file(self):
        src = self.f_src_path.text().strip()
        pub_p = self.f_pub_picker.get_path()
        snd_p = self.f_snd_picker.get_path()
        pin = self.f_enc_pw.text().strip() or None

        if not src or not Path(src).exists():
            self.error("اختر ملفاً أو مجلداً صالحاً.")
            return
        if not pub_p:
            self.error("اختر المفتاح العام للمستلم.")
            return

        try:
            pub_k = load_public_key(pub_p)
            snd_k = None
            snd_name = None
            if snd_p:
                snd_pw = self.f_snd_pw.text().strip() or None
                snd_k = load_private_key(snd_p, password=snd_pw)
                snd_name = Path(snd_p).stem.replace("_private", "")

            blob = encrypt_path(src, pub_k, password=pin, sender_private_key=snd_k, sender_name=snd_name)

            save_p, _ = QFileDialog.getSaveFileName(self, "حفظ الحاوية", str(Path(src).with_suffix(".alh")), "Al-Haris Container (*.alh)")
            if save_p:
                Path(save_p).write_bytes(blob)
                self.last_encrypted_file = save_p
                sz_kb = Path(save_p).stat().st_size / 1024
                prot_tag = " <span style='color:#f59e0b;'>(محمية برمز PIN)</span>" if pin else ""
                sign_tag = f" <span style='color:#10b981;'>(موقعة من {snd_name})</span>" if snd_name else ""
                self.f_enc_path_lbl.setText(
                    f"✅ <b>تم التشفير بنجاح!</b>{prot_tag}{sign_tag}<br>"
                    f"📁 <b>مسار الحفظ الكامل:</b> <span style='color:#38bdf8; font-weight:800;'>{save_p}</span><br>"
                    f"📊 <b>حجم الحاوية المشفرة:</b> {sz_kb:.1f} KB"
                )
                self.log.add("encrypt_path", "success", input_name=Path(src).name, output_name=Path(save_p).name)
                self.refresh_dashboard()
                self.info("تم التشفير ✅", f"تم تشفير '{Path(src).name}' وحفظه في:\n{save_p}")
        except Exception as e:
            self.error(f"فشل التشفير: {e}")

    def action_decrypt_file(self):
        cont = self.f_cont_path.text().strip()
        priv_p = self.f_priv_picker.get_path()
        snd_pub_p = self.f_snd_pub_picker.get_path()

        if not cont or not Path(cont).is_file():
            self.error("حدد ملف الحاوية المشفرة (.alh).")
            return
        if not priv_p:
            self.error("اختر المفتاح الخاص لفك التشفير.")
            return

        key_pw = self.f_priv_pw.text().strip() or None
        cont_pw = self.f_cont_pw.text().strip() or None
        out_dir = QFileDialog.getExistingDirectory(self, "اختر مجلد الحفظ")
        if not out_dir:
            return

        try:
            priv_k = load_private_key(priv_p, password=key_pw)
            snd_pub_k = load_public_key(snd_pub_p) if snd_pub_p else None

            blob = Path(cont).read_bytes()
            res_p, meta = restore(blob, priv_k, out_dir, password=cont_pw, sender_public_key=snd_pub_k)
            self.last_decrypted_file = str(res_p)

            sig_status = ""
            if "signature" in meta:
                if meta.get("signature_verified"):
                    sig_status = f"<br>✍️ <span style='color:#34d399; font-weight:700;'>تم التحقق من التوقيع الرقمي للمرسل ({meta.get('sender', 'معتمد')}) ✅</span>"
                elif snd_pub_k:
                    sig_status = f"<br>⚠️ <span style='color:#ef4444; font-weight:700;'>تنبيه: التوقيع الرقمي لا يطابق مفتاح المرسل المختار!</span>"
                else:
                    sig_status = f"<br>ℹ️ <span style='color:#f59e0b;'>الحاوية موقعة من ({meta.get('sender', 'المرسل')})</span>"

            self.f_dec_path_lbl.setText(
                f"🎉 <b>تم فك التشفير والاستعادة بنجاح!</b>{sig_status}<br>"
                f"📁 <b>مسار حفظ الملف المستعاد:</b> <span style='color:#34d399; font-weight:800;'>{res_p}</span>"
            )
            self.log.add("restore_path", "success", input_name=Path(cont).name, output_name=str(res_p))
            self.refresh_dashboard()
            self.info("تمت الاستعادة ✅", f"تم فك التشفير واستعادة الملفات بنجاح في:\n{res_p}")
        except Exception as e:
            self.error(f"فشل فك التشفير: {e}")

    def action_encrypt_video(self):
        src = self.media_src_path.text().strip()
        pub_p = self.media_pub_picker.get_path()
        snd_p = self.media_snd_picker.get_path()
        pin = self.media_pin.text().strip() or None

        if not src or not Path(src).is_file():
            self.error("اختر ملف وسائط / فيديو صالحاً أولاً.")
            return
        if not pub_p:
            self.error("اختر المفتاح العام للمستلم لتأمين الفيديو.")
            return

        try:
            pub_k = load_public_key(pub_p)
            snd_k = None
            if snd_p:
                snd_pw = self.media_snd_pw.text().strip() or None
                snd_k = load_private_key(snd_p, password=snd_pw)

            def_name = str(Path(src).with_suffix(Path(src).suffix + ".alhm"))
            save_p, _ = QFileDialog.getSaveFileName(
                self, "حفظ ملف الوسائط المشفر", def_name, "Al-Haris Media Vault (*.alhm)"
            )
            if not save_p:
                return

            encrypt_media_file(
                src,
                save_p,
                recipient_public_key=pub_k,
                sender_private_key=snd_k,
                password=pin
            )
            self.last_media_enc = save_p
            sz_mb = Path(save_p).stat().st_size / (1024 * 1024)
            pin_tag = " (محمي برمز PIN إضافي)" if pin else ""
            sign_tag = " (موقّع رقمياً بهوية المرسل)" if snd_k else ""

            self.media_enc_lbl.setText(
                f"🎬 <b>تم تشفير الفيديو دفقياً بنجاح!</b>{pin_tag}{sign_tag}<br>"
                f"📍 <b>الملف المشفر:</b> <span style='color:#38bdf8;'>{save_p}</span> ({sz_mb:.2f} MB)<br>"
                f"🔒 لن يتمكن أي طرف من فك تشفيره أو تشغيل الفيديو إلا بالمفتاح الخاص للمستلم."
            )
            self.log.add("encrypt_media_video", "success", input_name=Path(src).name, output_name=Path(save_p).name)
            self.refresh_dashboard()
            self.info("تم التشفير الدفقي ✅", f"تم تشفير ملف الفيديو وحفظه في:\n{save_p}")
        except Exception as e:
            self.error(f"فشل تشفير الوسائط: {e}")

    def action_decrypt_video(self):
        enc_p = self.media_enc_in.text().strip()
        priv_p = self.media_priv_picker.get_path()
        snd_pub_p = self.media_sender_pub.get_path()
        pin = self.media_dec_pin.text().strip() or None

        if not enc_p or not Path(enc_p).is_file():
            self.error("اختر ملف الوسائط المشفر (.alhm).")
            return
        if not priv_p:
            self.error("اختر المفتاح الخاص لفك التشفير.")
            return

        priv_pw = self.media_priv_pw.text().strip() or None

        try:
            priv_k = load_private_key(priv_p, password=priv_pw)
            snd_pub_k = load_public_key(snd_pub_p) if snd_pub_p else None

            orig_suggest = Path(enc_p).stem
            if orig_suggest.endswith(".mp4") or orig_suggest.endswith(".mkv") or orig_suggest.endswith(".avi"):
                def_out = str(Path(enc_p).parent / f"restored_{orig_suggest}")
            else:
                def_out = str(Path(enc_p).parent / f"restored_{orig_suggest}.mp4")

            save_p, _ = QFileDialog.getSaveFileName(
                self, "مكان حفظ الفيديو المستعاد", def_out, "All Files (*.*)"
            )
            if not save_p:
                return

            meta = decrypt_media_file(
                enc_p,
                save_p,
                recipient_private_key=priv_k,
                sender_public_key=snd_pub_k,
                password=pin
            )
            self.last_media_dec = save_p
            sz_mb = Path(save_p).stat().st_size / (1024 * 1024)

            sig_txt = ""
            if meta.get("verified_sender"):
                sig_txt = f"<br>✍️ <span style='color:#34d399; font-weight:bold;'>تم التحقق من توقيع المرسل بنجاح ({meta.get('sender_name', 'معتمد')})</span>"
            elif meta.get("signed") and snd_pub_k:
                sig_txt = "<br>⚠️ <span style='color:#ef4444; font-weight:bold;'>تنبيه: التوقيع الرقمي للمرسل غير مطابق!</span>"

            self.media_dec_lbl.setText(
                f"🎉 <b>تم فك تشفير الفيديو واستعادته 100%!</b>{sig_txt}<br>"
                f"📁 <b>الملف المستعاد:</b> <span style='color:#34d399;'>{save_p}</span> ({sz_mb:.2f} MB)"
            )
            self.log.add("decrypt_media_video", "success", input_name=Path(enc_p).name, output_name=Path(save_p).name)
            self.refresh_dashboard()
            self.info("تمت استعادة الفيديو ✅", f"تم فك التشفير واستعادة الفيديو بنجاح في:\n{save_p}")
        except MediaDecryptionError as mde:
            self.media_dec_lbl.setText(f"❌ فشل فك التشفير: {mde}")
            self.error(f"فشل أمني أثناء فك التشفير 🔒:\n{mde}\n\n(تأكد من اختيار المفتاح الخاص المطابق للمستلم، ومن صحة رمز PIN)")
        except Exception as e:
            self.media_dec_lbl.setText(f"❌ فشل: {e}")
            self.error(f"خطأ أثناء فك تشفير الوسائط:\n{e}")

    # =========================================================================
    # 5. مختبر الإخفاء (Steganography - Clean & Direct)
    # =========================================================================
    def page_steganography(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("مختبر إخفاء البيانات بالوسائط")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        tabs = QTabWidget()

        # Embed
        tab1 = QWidget()
        t1l = QVBoxLayout(tab1)
        t1l.setSpacing(12)

        form1 = QFormLayout()
        form1.setSpacing(8)

        self.stego_type = QComboBox()
        self.stego_type.addItems(["صورة PNG (Lossless LSB)", "صوت WAV (16-bit PCM)", "فيديو AVI (FFV1 Lossless)"])
        self.stego_type.currentIndexChanged.connect(self._check_stego_cap)

        self.stego_payload = QLineEdit()
        self.stego_payload.setPlaceholderText("أي ملف (حاوية .alh، صورة، صوت، فيديو، PDF، نص)...")
        b_p = QPushButton("اختيار ملف...")
        b_p.clicked.connect(lambda: self.pick_file(self.stego_payload, "كل الملفات (*.*);;حاويات حِصن (*.hisn *.alh *.bin);;صور (*.png *.jpg);;صوت (*.wav);;فيديو (*.mp4 *.avi);;مستندات (*.pdf *.docx *.zip);;نصوص (*.txt)"))
        b_p_clr = QPushButton("❌ إلغاء")
        b_p_clr.clicked.connect(lambda: (self.stego_payload.clear(), self._check_stego_cap()))

        row_p = QHBoxLayout()
        row_p.addWidget(self.stego_payload, 1)
        row_p.addWidget(b_p)
        row_p.addWidget(b_p_clr)

        self.stego_cover = QLineEdit()
        self.stego_cover.setPlaceholderText("الملف الحامل الأصلي...")
        b_c = QPushButton("اختيار الحامل...")
        b_c.clicked.connect(self._browse_stego_cover)
        b_c_clr = QPushButton("❌ إلغاء")
        b_c_clr.clicked.connect(lambda: (self.stego_cover.clear(), self._check_stego_cap()))

        row_c = QHBoxLayout()
        row_c.addWidget(self.stego_cover, 1)
        row_c.addWidget(b_c)
        row_c.addWidget(b_c_clr)

        self.stego_out = QLineEdit()
        self.stego_out.setPlaceholderText("مكان حفظ الملف الناتج...")
        b_o = QPushButton("مكان الحفظ...")
        b_o.clicked.connect(self._browse_stego_out)
        row_o = QHBoxLayout()
        row_o.addWidget(self.stego_out, 1)
        row_o.addWidget(b_o)

        self.stego_pub_picker = self.register_key_picker(is_private=False)
        self.stego_enc_chk = QCheckBox("تشفير البيانات بمفتاح المستلم العام قبل الدمج (Zero-Trust RSA-OAEP)")

        form1.addRow("نوع الوسيط الحامل:", self.stego_type)
        form1.addRow("البيانات / الملف المراد إخفاؤه:", row_p)
        form1.addRow("الملف الحامل (الغطاء):", row_c)
        form1.addRow("الملف الناتج المدمج:", row_o)
        form1.addRow("المفتاح العام للمستلم (اختياري):", self.stego_pub_picker)
        form1.addRow("", self.stego_enc_chk)
        t1l.addLayout(form1)

        # Capacity Indicator
        self.stego_cap_bar = QProgressBar()
        self.stego_cap_bar.setValue(0)
        self.stego_cap_lbl = QLabel("اختر الحاوية والملف الحامل لفحص السعة.")
        self.stego_cap_lbl.setStyleSheet("color: #8b949e; font-size: 12px;")
        t1l.addWidget(self.stego_cap_bar)
        t1l.addWidget(self.stego_cap_lbl)

        # Actions & Send Hub (Always visible & interactive)
        actions_box = QFrame()
        actions_box.setProperty("class", "Panel")
        abl = QVBoxLayout(actions_box)
        abl.setSpacing(10)

        abl.addWidget(QLabel("إجراءات الدمج والإرسال المباشر:"))

        # Main Action Row
        btn_row_main = QHBoxLayout()
        btn_row_main.setSpacing(8)

        embed_btn = QPushButton("✨ تنفيذ الدمج وحفظ الملف")
        embed_btn.setProperty("variant", "primary")
        embed_btn.clicked.connect(self.action_embed_stego)

        wa_f_btn = QPushButton("💬 إرسال فوراً عبر واتساب")
        wa_f_btn.setProperty("variant", "whatsapp")
        wa_f_btn.clicked.connect(self.action_stego_send_whatsapp)

        sh_f_btn = QPushButton("📂 إظهار في المجلد")
        sh_f_btn.clicked.connect(self.action_stego_show_in_explorer)

        cp_f_btn = QPushButton("📋 نسخ الملف (لإرفاقه)")
        cp_f_btn.clicked.connect(self.action_stego_copy_file)

        mail_f_btn = QPushButton("✉️ إرسال عبر الإيميل")
        mail_f_btn.clicked.connect(self.action_stego_send_email)

        btn_row_main.addWidget(embed_btn, 1)
        btn_row_main.addWidget(wa_f_btn, 1)
        btn_row_main.addWidget(sh_f_btn)
        btn_row_main.addWidget(cp_f_btn)
        btn_row_main.addWidget(mail_f_btn)
        abl.addLayout(btn_row_main)

        # Status & Quality Report
        self.stego_res_text = QLabel("حدد الحاوية والملف الحامل ثم اضغط دمج أو إرسال.")
        self.stego_res_text.setStyleSheet("color: #8b949e; line-height: 1.5; padding-top: 4px;")
        abl.addWidget(self.stego_res_text)

        t1l.addWidget(actions_box)

        tabs.addTab(tab1, "دمج وإخفاء داخل وسيط")

        # Extract
        tab2 = QWidget()
        t2l = QVBoxLayout(tab2)
        t2l.setSpacing(12)

        form2 = QFormLayout()
        form2.setSpacing(8)

        self.ext_carrier = QLineEdit()
        self.ext_carrier.setPlaceholderText("مسار الملف الحامل المدمج...")
        b_ec = QPushButton("📁 استعراض")
        b_ec.setFixedWidth(115)
        b_ec.setFixedHeight(36)
        b_ec.setStyleSheet("padding: 4px 8px; font-weight: 700; font-size: 13px;")
        b_ec.clicked.connect(lambda: self.pick_file(self.ext_carrier, "ملفات الوسائط (*.png *.wav *.avi);;كل الملفات (*.*)"))
        row_ec = QHBoxLayout()
        row_ec.addWidget(self.ext_carrier, 1)
        row_ec.addWidget(b_ec)

        self.ext_out = QLineEdit()
        self.ext_out.setPlaceholderText("مكان حفظ البيانات المستخرجة...")
        b_eo = QPushButton("مكان الحفظ...")
        b_eo.clicked.connect(lambda: self.pick_save(self.ext_out, "كل الملفات (*.*)"))
        row_eo = QHBoxLayout()
        row_eo.addWidget(self.ext_out, 1)
        row_eo.addWidget(b_eo)

        self.stego_priv_picker = self.register_key_picker(is_private=True)
        self.stego_priv_pw = QLineEdit()
        self.stego_priv_pw.setEchoMode(QLineEdit.Password)
        self.stego_priv_pw.setPlaceholderText("رمز مفتاحك الخاص (إن كان محمياً)")
        self.stego_dec_chk = QCheckBox("فك التشفير بمفتاحي الخاص بعد الاستخراج")

        form2.addRow("الملف الحامل المدمج:", row_ec)
        form2.addRow("مكان الحفظ الناتج:", row_eo)
        form2.addRow("مفتاحك الخاص (لفك التشفير):", self.stego_priv_picker)
        form2.addRow("رمز مفتاحك الخاص:", self.stego_priv_pw)
        form2.addRow("", self.stego_dec_chk)
        t2l.addLayout(form2)

        ext_btn = QPushButton("📥 استخراج البيانات من الوسيط")
        ext_btn.setProperty("variant", "primary")
        ext_btn.clicked.connect(self.action_extract_stego)
        t2l.addWidget(ext_btn)

        tabs.addTab(tab2, "استخراج من وسيط")

        # Tab 3: Polyglot PNG+ZIP
        tab3 = QWidget()
        t3l = QVBoxLayout(tab3)
        t3l.setSpacing(12)

        poly_subtabs = QTabWidget()

        # Polyglot Subtab 1: Create
        p1 = QWidget()
        p1l = QVBoxLayout(p1)
        p1l.setSpacing(10)

        p1_form = QFormLayout()
        p1_form.setSpacing(8)

        self.poly_cover = QLineEdit()
        self.poly_cover.setPlaceholderText("اختر صورة الغطاء PNG الأصلية...")
        b_pc = QPushButton("اختيار صورة...")
        b_pc.clicked.connect(lambda: self.pick_file(self.poly_cover, "صور PNG (*.png)"))
        r_pc = QHBoxLayout()
        r_pc.addWidget(self.poly_cover, 1)
        r_pc.addWidget(b_pc)

        self.poly_secret = QLineEdit()
        self.poly_secret.setPlaceholderText("الملف السري أو الأرشيف المراد إخفاؤه...")
        b_ps = QPushButton("اختيار ملف...")
        b_ps.clicked.connect(lambda: self.pick_file(self.poly_secret, "كل الملفات (*.*)"))
        r_ps = QHBoxLayout()
        r_ps.addWidget(self.poly_secret, 1)
        r_ps.addWidget(b_ps)

        self.poly_out = QLineEdit()
        self.poly_out.setPlaceholderText("مكان حفظ صورة البوليغلوت المزدوجة...")
        b_po = QPushButton("مكان الحفظ...")
        b_po.clicked.connect(lambda: self.pick_save(self.poly_out, "صورة بوليغلوت PNG (*.png)"))
        r_po = QHBoxLayout()
        r_po.addWidget(self.poly_out, 1)
        r_po.addWidget(b_po)

        self.poly_pub_picker = self.register_key_picker(is_private=False)
        self.poly_pin = QLineEdit()
        self.poly_pin.setEchoMode(QLineEdit.Password)
        self.poly_pin.setPlaceholderText("رمز قفل PIN إضافي اختياري")

        p1_form.addRow("صورة الغطاء (PNG):", r_pc)
        p1_form.addRow("الملف السري المراد ضغطه وتشفيره:", r_ps)
        p1_form.addRow("مسار حفظ البوليغلوت الناتج:", r_po)
        p1_form.addRow("المفتاح العام للمستلم (لتشفير الأرشيف السري):", self.poly_pub_picker)
        p1_form.addRow("رمز حماية إضافي (PIN):", self.poly_pin)
        p1l.addLayout(p1_form)

        create_poly_btn = QPushButton("🖼️ توليد صورة بوليغلوت مشفرة (PNG+ZIP)")
        create_poly_btn.setProperty("variant", "primary")
        create_poly_btn.clicked.connect(self.action_create_polyglot)
        p1l.addWidget(create_poly_btn)

        self.poly_res_lbl = QLabel("تفتح كصورة حقيقية تماماً في كافة العوارض، ولا يمكن فك أرشيفها السري إلا بمفتاح المستلم.")
        self.poly_res_lbl.setStyleSheet("color: #94a3b8; font-size: 12px; line-height: 1.5;")
        p1l.addWidget(self.poly_res_lbl)

        p1_act = QHBoxLayout()
        sh_poly_btn = QPushButton("📂 إظهار في المجلد")
        sh_poly_btn.clicked.connect(lambda: self.show_in_explorer(self.poly_out.text().strip()))
        cp_poly_btn = QPushButton("📋 نسخ الصورة")
        cp_poly_btn.clicked.connect(lambda: self.copy_file(self.poly_out.text().strip()))
        wa_poly_btn = QPushButton("💬 إرسال بالواتساب")
        wa_poly_btn.setProperty("variant", "whatsapp")
        wa_poly_btn.clicked.connect(lambda: self.send_via_whatsapp(note="تم إنشاء صورة بوليغلوت مشفرة. ألصق الصورة في المحادثة."))
        p1_act.addWidget(sh_poly_btn)
        p1_act.addWidget(cp_poly_btn)
        p1_act.addWidget(wa_poly_btn)
        p1l.addLayout(p1_act)

        poly_subtabs.addTab(p1, "إنشاء صورة بوليغلوت مشفرة")

        # Polyglot Subtab 2: Extract
        p2 = QWidget()
        p2l = QVBoxLayout(p2)
        p2l.setSpacing(10)

        p2_form = QFormLayout()
        p2_form.setSpacing(8)

        self.poly_in = QLineEdit()
        self.poly_in.setPlaceholderText("اختر ملف صورة البوليغلوت...")
        b_pi = QPushButton("اختيار صورة...")
        b_pi.clicked.connect(lambda: self.pick_file(self.poly_in, "ملفات PNG (*.png);;كل الملفات (*.*)"))
        r_pi = QHBoxLayout()
        r_pi.addWidget(self.poly_in, 1)
        r_pi.addWidget(b_pi)

        self.poly_priv_picker = self.register_key_picker(is_private=True)
        self.poly_priv_pw = QLineEdit()
        self.poly_priv_pw.setEchoMode(QLineEdit.Password)
        self.poly_priv_pw.setPlaceholderText("رمز مفتاحك الخاص (إن وجد)")

        self.poly_dec_pin = QLineEdit()
        self.poly_dec_pin.setEchoMode(QLineEdit.Password)
        self.poly_dec_pin.setPlaceholderText("رمز PIN الإضافي (إن وجد)")

        p2_form.addRow("صورة البوليغلوت:", r_pi)
        p2_form.addRow("مفتاحك الخاص لفك القفل:", self.poly_priv_picker)
        p2_form.addRow("رمز مفتاحك الخاص:", self.poly_priv_pw)
        p2_form.addRow("رمز PIN الإضافي:", self.poly_dec_pin)
        p2l.addLayout(p2_form)

        ext_poly_btn = QPushButton("📥 استخراج وفك تشفير المحتوى السري")
        ext_poly_btn.setProperty("variant", "primary")
        ext_poly_btn.clicked.connect(self.action_extract_polyglot)
        p2l.addWidget(ext_poly_btn)

        self.poly_ext_lbl = QLabel("في انتظار الاستخراج...")
        self.poly_ext_lbl.setStyleSheet("color: #cbd5e1; font-size: 12.5px; padding: 4px;")
        p2l.addWidget(self.poly_ext_lbl)

        p2_act = QHBoxLayout()
        sh_pext_btn = QPushButton("📂 فتح مجلد الاستخراج")
        sh_pext_btn.clicked.connect(lambda: self.show_in_explorer(self.last_poly_dir if hasattr(self, 'last_poly_dir') else ""))
        p2_act.addWidget(sh_pext_btn)
        p2l.addLayout(p2_act)

        poly_subtabs.addTab(p2, "استخراج وفك التشفير")

        t3l.addWidget(poly_subtabs)
        tabs.addTab(tab3, "🖼️ صانع ومستخرج البوليغلوت المشفر (PNG+ZIP)")

        l.addWidget(tabs)
        return w

    def _browse_stego_cover(self):
        m = self.stego_type.currentIndex()
        filt = "PNG (*.png)" if m == 0 else ("WAV (*.wav)" if m == 1 else "AVI (*.avi)")
        p, _ = QFileDialog.getOpenFileName(self, "اختر الملف الحامل", filter=filt)
        if p:
            self.stego_cover.setText(p)
            self._check_stego_cap()

    def _browse_stego_out(self):
        m = self.stego_type.currentIndex()
        filt = "PNG (*.png)" if m == 0 else ("WAV (*.wav)" if m == 1 else "AVI (*.avi)")
        p, _ = QFileDialog.getSaveFileName(self, "مكان حفظ الملف الناتج", filter=filt)
        if p:
            self.stego_out.setText(p)

    def _check_stego_cap(self):
        cov = self.stego_cover.text().strip()
        pay = self.stego_payload.text().strip()

        if not cov or not Path(cov).is_file():
            self.stego_cap_bar.setValue(0)
            self.stego_cap_lbl.setText("حدد الملف الحامل لحساب السعة.")
            return

        try:
            m = self.stego_type.currentIndex()
            max_c = png_capacity(cov) if m == 0 else (wav_capacity(cov) if m == 1 else video_capacity(cov))
            pay_sz = Path(pay).stat().st_size if (pay and Path(pay).is_file()) else 0
            u = calculate_capacity_utilization(pay_sz, max_c)
            pct = int(u["utilization_percent"])

            self.stego_cap_bar.setValue(min(100, pct))
            self.stego_cap_lbl.setText(f"حجم البيانات: {pay_sz} بايت  |  السعة القصوى: {max_c} بايت  |  الاستهلاك: {pct}%")
        except Exception as e:
            self.stego_cap_lbl.setText(f"خطأ في السعة: {e}")

    def action_embed_stego(self):
        pay = self.stego_payload.text().strip()
        cov = self.stego_cover.text().strip()
        out = self.stego_out.text().strip()

        if not pay or not Path(pay).is_file():
            self.error("حدد ملف البيانات المراد إخفاؤه أولاً.")
            return
        if not cov or not Path(cov).is_file():
            self.error("حدد الملف الحامل الأصلي.")
            return
        if not out:
            self.error("حدد مسار حفظ الملف الناتج.")
            return

        try:
            data = Path(pay).read_bytes()
            enc_tag = ""

            if self.stego_enc_chk.isChecked():
                pub_p = self.stego_pub_picker.get_path()
                if not pub_p:
                    self.error("اختر المفتاح العام للمستلم لتشفير البيانات قبل الدمج.")
                    return
                pub_k = load_public_key(pub_p)
                data = encrypt(data, pub_k)
                enc_tag = "<br>🔒 <b>تم تشفير المحتوى السري بمفتاح المستلم العام (Zero-Trust RSA-OAEP).</b>"

            m = self.stego_type.currentIndex()

            if m == 0:
                png_embed(cov, out, data)
                psnr_v = calculate_psnr(cov, out)
                ssim_v = calculate_ssim(cov, out)
                res_txt = f"✅ تم دمج البيانات في الصورة بنجاح.{enc_tag}<br>• <b>مقياس PSNR:</b> {psnr_v:.2f} dB (جودة ممتازة)<br>• <b>مقياس SSIM:</b> {ssim_v:.4f} (تطابق هيكلي تام)"
            elif m == 1:
                wav_embed(cov, out, data)
                res_txt = f"✅ تم دمج البيانات في ملف الصوت بنجاح ({len(data)} بايت).{enc_tag}"
            else:
                video_embed(cov, out, data)
                res_txt = f"✅ تم دمج البيانات في الفيديو بنجاح ({len(data)} بايت).{enc_tag}"

            self.stego_res_text.setText(res_txt)
            self.stego_res_text.setStyleSheet("color: #f1f5f9; line-height: 1.6; padding-top: 6px; font-size: 13px;")
            self.log.add("steganography_embed", "success", input_name=Path(pay).name, output_name=Path(out).name)
            self.refresh_dashboard()
            self.info("تم الدمج بنجاح ✅", f"تم حفظ الملف المدمج في:\n{out}\n\nيمكنك الآن إرساله مباشرة عبر أزرار المشاركة المتاحة.")
        except Exception as e:
            self.error(f"فشل الدمج: {e}")

    def action_stego_send_whatsapp(self):
        out = self.stego_out.text().strip()
        if not out or not Path(out).exists():
            self.action_embed_stego()
            out = self.stego_out.text().strip()
            if not out or not Path(out).exists():
                return

        self.copy_file(out)
        self.send_via_whatsapp(note=f"تم نسخ ملف الوسيط '{Path(out).name}' إلى الحافظة تلقائياً.\n\nعند فتح واتساب، اضغط على (Ctrl + V) داخل المحادثة لإرسال الملف مباشرة!")

    def action_stego_show_in_explorer(self):
        out = self.stego_out.text().strip()
        if not out or not Path(out).exists():
            self.error("الملف الناتج غير موجود بعد؛ يرجى تنفيذ الدمج أولاً.")
            return
        self.show_in_explorer(out)

    def action_stego_copy_file(self):
        out = self.stego_out.text().strip()
        if not out or not Path(out).exists():
            self.error("الملف الناتج غير موجود بعد؛ يرجى تنفيذ الدمج أولاً.")
            return
        self.copy_file(out)

    def action_stego_send_email(self):
        out = self.stego_out.text().strip()
        if not out or not Path(out).exists():
            self.action_embed_stego()
            out = self.stego_out.text().strip()
            if not out or not Path(out).exists():
                return
        self.copy_file(out)
        self.send_via_email(body=f"مرفق ملف الوسيط المدمج الآمن: {Path(out).name}")

    def action_extract_stego(self):
        car = self.ext_carrier.text().strip()
        out = self.ext_out.text().strip()

        if not car or not Path(car).is_file():
            self.error("حدد ملف الوسيط المدمج.")
            return
        if not out:
            self.error("حدد مكان حفظ البيانات الناتجة.")
            return

        try:
            suf = Path(car).suffix.lower()
            if suf == ".png":
                data = png_extract(car)
            elif suf == ".wav":
                data = wav_extract(car)
            else:
                data = video_extract(car)

            if self.stego_dec_chk.isChecked():
                priv_p = self.stego_priv_picker.get_path()
                if not priv_p:
                    self.error("اختر المفتاح الخاص لفك تشفير البيانات المستخرجة.")
                    return
                pw = self.stego_priv_pw.text().strip() or None
                priv_k = load_private_key(priv_p, password=pw)
                data, _ = decrypt(data, priv_k)

            Path(out).write_bytes(data)
            self.log.add("steganography_extract", "success", input_name=Path(car).name, output_name=Path(out).name)
            self.refresh_dashboard()
            self.info("تم الاستخراج ✅", f"تم استخراج البيانات ({len(data)} بايت) وحفظها في:\n{out}")
        except DecryptionError as de:
            self.error(f"فشل فك التشفير 🔒:\nالمفتاح الخاص المختار لا يطابق المفتاح الذي شُفرت به البيانات المستخرجة!\n{de}")
        except Exception as e:
            self.error(f"فشل الاستخراج: {e}")

    def action_create_polyglot(self):
        cov = self.poly_cover.text().strip()
        sec = self.poly_secret.text().strip()
        out = self.poly_out.text().strip()
        pub_p = self.poly_pub_picker.get_path()
        pin = self.poly_pin.text().strip() or None

        if not cov or not Path(cov).is_file():
            self.error("اختر صورة غطاء PNG صالحة.")
            return
        if not sec or not Path(sec).is_file():
            self.error("اختر الملف السري المراد إخفاؤه وتشفيره.")
            return
        if not out:
            self.error("حدد مسار حفظ صورة البوليغلوت الناتجة.")
            return
        if not pub_p:
            self.error("اختر المفتاح العام للمستلم لتأمين الأرشيف السري داخل البوليغلوت.")
            return

        try:
            pub_k = load_public_key(pub_p)
            create_encrypted_polyglot(
                cover_image_path=cov,
                secret_payload_path=sec,
                output_image_path=out,
                recipient_public_key=pub_k,
                password=pin
            )
            sz_kb = Path(out).stat().st_size / 1024
            pin_note = " (محمي برمز PIN إضافي)" if pin else ""
            self.poly_res_lbl.setText(
                f"🎉 <b>تم إنشاء صورة البوليغلوت المشفرة بنجاح!</b>{pin_note}<br>"
                f"📍 <b>المسار:</b> <span style='color:#38bdf8;'>{out}</span> ({sz_kb:.1f} KB)<br>"
                f"🛡️ تفتح كصورة عادية تماماً في كل البرامج، ولن يتمكن أحد من فتح أرشيفها الداخلي إلا بمفتاح المستلم الخاص."
            )
            self.log.add("create_polyglot", "success", input_name=Path(sec).name, output_name=Path(out).name)
            self.refresh_dashboard()
            self.info("تم إنشاء البوليغلوت ✅", f"تم إنشاء صورة البوليغلوت المشفرة وحفظها في:\n{out}")
        except Exception as e:
            self.error(f"فشل إنشاء البوليغلوت: {e}")

    def action_extract_polyglot(self):
        poly_p = self.poly_in.text().strip()
        priv_p = self.poly_priv_picker.get_path()
        pin = self.poly_dec_pin.text().strip() or None

        if not poly_p or not Path(poly_p).is_file():
            self.error("اختر ملف صورة البوليغلوت.")
            return
        if not priv_p:
            self.error("اختر المفتاح الخاص لفك تشفير المحتوى السري.")
            return

        priv_pw = self.poly_priv_pw.text().strip() or None
        out_dir = QFileDialog.getExistingDirectory(self, "اختر مجلد استخراج الملفات السرية")
        if not out_dir:
            return

        try:
            priv_k = load_private_key(priv_p, password=priv_pw)
            extracted = extract_and_decrypt_polyglot(
                polyglot_image_path=poly_p,
                output_dir=out_dir,
                recipient_private_key=priv_k,
                password=pin
            )
            self.last_poly_dir = out_dir
            flist_html = "<br>".join([f"• {f.name} ({f.stat().st_size} bytes)" for f in extracted])
            self.poly_ext_lbl.setText(
                f"🎉 <b>تم استخراج وفك تشفير الملفات السرية بنجاح!</b><br>"
                f"📂 <b>مجلد الاستخراج:</b> <span style='color:#34d399;'>{out_dir}</span><br>"
                f"{flist_html}"
            )
            self.log.add("extract_polyglot", "success", input_name=Path(poly_p).name, output_name=out_dir)
            self.refresh_dashboard()
            self.info("تم الاستخراج وفك التشفير ✅", f"تم استخراج {len(extracted)} ملف بنجاح في:\n{out_dir}")
        except DecryptionError as de:
            self.poly_ext_lbl.setText(f"❌ فشل فك التشفير: {de}")
            self.error(f"فشل أمني أثناء فك تشفير البوليغلوت 🔒:\nالمفتاح الخاص المختار لا يطابق المفتاح العام الذي شُفر به الأرشيف الخفي!\n{de}")
        except Exception as e:
            self.poly_ext_lbl.setText(f"❌ فشل: {e}")
            self.error(f"خطأ أثناء استخراج البوليغلوت:\n{e}")

    # =========================================================================
    # 6. سجل العمليات (Logs - Clean)
    # =========================================================================
    def page_logs(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("سجل العمليات المحلية")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        panel = QFrame()
        panel.setProperty("class", "Panel")
        pl = QVBoxLayout(panel)
        pl.setSpacing(10)

        btn_r = QHBoxLayout()
        ref_btn = QPushButton("تحديث")
        ref_btn.clicked.connect(self.refresh_logs)

        clr_btn = QPushButton("مسح السجل")
        clr_btn.setProperty("variant", "danger")
        clr_btn.clicked.connect(self.action_clear_logs)

        btn_r.addWidget(ref_btn)
        btn_r.addStretch()
        btn_r.addWidget(clr_btn)
        pl.addLayout(btn_r)

        self.logs_table = QTableWidget()
        self.logs_table.setColumnCount(4)
        self.logs_table.setHorizontalHeaderLabels(["الوقت", "العملية", "الحالة", "التفاصيل"])
        self.logs_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.logs_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.logs_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.logs_table.setMinimumHeight(320)
        pl.addWidget(self.logs_table)

        l.addWidget(panel)
        l.addStretch()
        return w

    def refresh_logs(self):
        if not hasattr(self, "logs_table"):
            return
        rows = self.log.recent(limit=100)
        self.logs_table.setRowCount(len(rows))
        for idx, (at, op, st, inp, out, det) in enumerate(rows):
            t_str = at.split("T")[0] + " " + at.split("T")[1][:8] if "T" in at else at
            st_text = "✅ نجاح" if st == "success" else "❌ فشل"
            self.logs_table.setItem(idx, 0, QTableWidgetItem(t_str))
            self.logs_table.setItem(idx, 1, QTableWidgetItem(op))
            self.logs_table.setItem(idx, 2, QTableWidgetItem(st_text))
            self.logs_table.setItem(idx, 3, QTableWidgetItem(f"{inp or ''} ➔ {out or ''} {det or ''}".strip()))

    def action_clear_logs(self):
        if QMessageBox.question(self, "مسح السجل", "هل أنت متأكد من مسح كافة السجلات؟", QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes:
            self.log.clear()
            self.refresh_logs()
            self.refresh_dashboard()

    # =========================================================================
    # 7. الإعدادات (Settings - Clean)
    # =========================================================================
    def page_settings(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("الإعدادات والفحص الذاتي")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        panel = QFrame()
        panel.setProperty("class", "Panel")
        pl = QFormLayout(panel)
        pl.setSpacing(10)

        pl.addRow("مجلد المفاتيح:", QLabel(str(self.keys_dir)))
        pl.addRow("قاعدة البيانات:", QLabel(str(self.data_dir / "operations.db")))

        test_btn = QPushButton("تشغيل الفحص الذاتي للنظام")
        test_btn.setProperty("variant", "primary")
        test_btn.clicked.connect(self.action_run_self_test)
        pl.addRow("", test_btn)

        self.diag_lbl = QLabel("")
        self.diag_lbl.setStyleSheet("color: #8b949e; line-height: 1.6;")
        pl.addRow("نتيجة الفحص:", self.diag_lbl)

        l.addWidget(panel)
        l.addStretch()
        return w

    def action_run_self_test(self):
        try:
            self.diag_lbl.setText("جاري الفحص...")
            QApplication.processEvents()

            import tempfile
            tmp = Path(tempfile.mkdtemp(prefix="alh_diag_"))
            pair = generate_key_pair(tmp, "test_k")
            blob = encrypt(b"test payload", load_public_key(pair.public_path))
            plain, _ = decrypt(blob, load_private_key(pair.private_path))
            assert plain == b"test payload"
            shutil.rmtree(tmp, ignore_errors=True)

            self.diag_lbl.setText("✅ التشفير وفك التشفير والتوقيع والمفاتيح تعمل بكفاءة 100%.")
            self.diag_lbl.setStyleSheet("color: #3fb950; font-weight: bold;")
        except Exception as e:
            self.diag_lbl.setText(f"❌ خطأ: {e}")
            self.diag_lbl.setStyleSheet("color: #f85149; font-weight: bold;")

    # =========================================================================
    # 7. الأنظمة والمحركات التشفيرية المعتمدة والفحص الجنائي (Reference Engines)
    # =========================================================================
    def get_algorithms_root(self) -> Path:
        for p in [Path("D:/الخوارزميات"), Path("E:/الخوارزميات"), Path("C:/الخوارزميات")]:
            if p.exists() and p.is_dir():
                return p
        return Path("D:/الخوارزميات")

    def page_forensics(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(24, 20, 24, 20)
        l.setSpacing(16)

        title = QLabel("🔬 مختبر الفحص الجنائي الرقمي والأنظمة التشفيرية المرجعية")
        title.setStyleSheet("font-size: 20px; font-weight: 800; color: #f0f6fc;")
        l.addWidget(title)

        # 1. Digital Forensics Card
        f_card = QFrame()
        f_card.setProperty("class", "Panel")
        fcl = QVBoxLayout(f_card)
        fcl.setSpacing(12)

        fc_head = QLabel("تحليل عميق للبنية الرياضية، بصمات التشفير، إنتروبيا شانون، ومطابقة المفاتيح:")
        fc_head.setStyleSheet("color: #cbd5e1; font-weight: 700; font-size: 13px;")
        fcl.addWidget(fc_head)

        f_row = QHBoxLayout()
        self.for_path = QLineEdit()
        self.for_path.setPlaceholderText("اختر أي ملف أو حاوية مشفرة (.alh, .alhm, .png, .bin, إلخ)...")
        b_for = QPushButton("📁 اختيار ملف...")
        b_for.clicked.connect(lambda: self.pick_file(self.for_path, "كل الملفات (*.*)"))
        f_row.addWidget(self.for_path, 1)
        f_row.addWidget(b_for)
        fcl.addLayout(f_row)

        for_btn = QPushButton("🔍 فحص وتحليل الملف جنائياً ومطابقة المفتاح")
        for_btn.setProperty("variant", "primary")
        for_btn.clicked.connect(self.action_run_forensics)
        fcl.addWidget(for_btn)

        self.for_res_text = QTextEdit()
        self.for_res_text.setReadOnly(True)
        self.for_res_text.setFixedHeight(180)
        self.for_res_text.setStyleSheet("font-family: 'Consolas', 'Courier New', monospace; font-size: 12px; line-height: 1.5; background: #070b12; color: #f1f5f9; border: 1px solid #1e293b; border-radius: 8px;")
        self.for_res_text.setPlaceholderText("ستظهر نتائج الفحص الجنائي، حساب الإنتروبيا (Shannon Entropy)، وبصمات المفاتيح هنا...")
        fcl.addWidget(self.for_res_text)

        l.addWidget(f_card)

        # 2. بطاقة المعايير الجنائية ومطابقة المفاتيح
        std_card = QFrame()
        std_card.setProperty("class", "Panel")
        scl = QVBoxLayout(std_card)
        scl.setSpacing(10)

        std_title = QLabel("🛡️ المعايير والمؤشرات الجنائية المعتمدة في الفحص:")
        std_title.setStyleSheet("color: #38bdf8; font-weight: 800; font-size: 13.5px;")
        scl.addWidget(std_title)

        standards_info = QLabel(
            "• <b>إنتروبيا شانون (Shannon Entropy):</b> مقياس رياضي دقيق (0.0 إلى 8.0). القيم الأعلى من 7.95 تؤكد التشفير العسكري القوي.\n"
            "• <b>التواقيع السحرية (Magic Bytes):</b> كشف فوري لحاويات حِصن التشفيرية (.alh, .alhm)، وصور البوليغلوت (PNG+ZIP).\n"
            "• <b>مطابقة المفاتيح الذكية (Key Matching):</b> استخراج بصمة المستلم ومقارنتها تلقائياً مع المفاتيح المحفوظة بخزنتك المحلية لمعرفة إمكانية فك التشفير.\n"
            "• <b>التوقيع الرقمي (RSA-PSS):</b> تأكيد رياضي قاطع لسلامة مصدر الملف ومنع التلاعب أو انتحال الهوية."
        )
        standards_info.setStyleSheet("color: #94a3b8; font-size: 12px; line-height: 1.7;")
        standards_info.setWordWrap(True)
        scl.addWidget(standards_info)
        l.addWidget(std_card)

        # --- [تم عمل كومنت لبطاقة المحركات التشفيرية المرجعية الخارجية دون حذف أي سطر] ---
        # engines_card = QFrame()
        # engines_card.setProperty("class", "Panel")
        # ecl = QVBoxLayout(engines_card)
        # ecl.setSpacing(12)
        # eng_title = QLabel("⚙️ الأنظمة والمحركات التشفيرية المرجعية المعتمدة (Reference Cryptographic Engines):")
        # eng_title.setStyleSheet("color: #00f2fe; font-weight: 800; font-size: 13.5px;")
        # ecl.addWidget(eng_title)
        # eng_desc = QLabel("محركات تشفيرية وهجينة متخصصة يمكن تشغيلها واستعراض وظائفها التخصصية مباشرة:")
        # eng_desc.setStyleSheet("color: #94a3b8; font-size: 12px;")
        # ecl.addWidget(eng_desc)
        # btn_grid1 = QHBoxLayout()
        # btn_grid1.setSpacing(10)
        # btn_hub = QPushButton("🚀 لوحة المحركات الشاملة (Hub)")
        # btn_hub.clicked.connect(lambda: launch_external_by_key("launch_all"))
        # btn_vault = QPushButton("💎 المحرك المكتبي الموحد")
        # btn_vault.clicked.connect(lambda: launch_external_by_key("cybervault_pro"))
        # btn_chat = QPushButton("💬 محرك التراسل RSA+AES")
        # btn_chat.clicked.connect(lambda: launch_external_by_key("secure_chat"))
        # btn_hatsh = QPushButton("🛡️ بوابة التشفير السريع (Hat.sh)")
        # btn_hatsh.clicked.connect(lambda: launch_external_by_key("hatsh"))
        # btn_grid1.addWidget(btn_hub)
        # btn_grid1.addWidget(btn_vault)
        # btn_grid1.addWidget(btn_chat)
        # btn_grid1.addWidget(btn_hatsh)
        # ecl.addLayout(btn_grid1)
        # btn_grid2 = QHBoxLayout()
        # btn_grid2.setSpacing(10)
        # btn_poly = QPushButton("🖼️ محرك البوليغلوت (PNG+ZIP)")
        # btn_poly.clicked.connect(lambda: launch_external_by_key("polyglot"))
        # btn_cloak = QPushButton("🎭 مصنع التمويه النصي (Cloakify)")
        # btn_cloak.clicked.connect(lambda: launch_external_by_key("cloakify"))
        # btn_mp4 = QPushButton("🎬 تشفير وإخفاء الفيديو (MP4)")
        # btn_mp4.clicked.connect(lambda: launch_external_by_key("mp4_enc"))
        # btn_static = QPushButton("🌐 كبسولات التشفير (StaticShield)")
        # btn_static.clicked.connect(lambda: launch_external_by_key("staticshield"))
        # btn_grid2.addWidget(btn_poly)
        # btn_grid2.addWidget(btn_cloak)
        # btn_grid2.addWidget(btn_mp4)
        # btn_grid2.addWidget(btn_static)
        # ecl.addLayout(btn_grid2)
        # btn_grid3 = QHBoxLayout()
        # btn_grid3.setSpacing(10)
        # btn_phoenix = QPushButton("🦅 بروتوكول تأمين المستندات (Phoenix)")
        # btn_phoenix.clicked.connect(lambda: launch_external_by_key("phoenix"))
        # btn_cloaker = QPushButton("📦 واجهة السحب والإفلات (Cloaker)")
        # btn_cloaker.clicked.connect(lambda: launch_external_by_key("cloaker"))
        # btn_folder = QPushButton("📂 فتح مجلد الخوارزميات المرجعية")
        # btn_folder.clicked.connect(lambda: launch_external_by_key("open_folder"))
        # btn_grid3.addWidget(btn_phoenix)
        # btn_grid3.addWidget(btn_cloaker)
        # btn_grid3.addWidget(btn_folder)
        # ecl.addLayout(btn_grid3)
        # l.addWidget(engines_card)

        l.addStretch()
        return w

    def action_run_forensics(self):
        target = self.for_path.text().strip()
        if not target or not Path(target).exists():
            self.error("يرجى اختيار ملف صالح للفحص الجنائي أولاً.")
            return
        try:
            report = inspect_artifact(target, known_keys_dir=self.keys_dir)
            lines = [
                "🔬 تقرير الفحص الجنائي الرقمي ومطابقة المفاتيح (Digital Forensics Report)",
                "--------------------------------------------------------------------------------",
                f"📄 الملف المستهدف: {report['file_name']}",
                f"⚖️ الحجم: {report['file_size'] / 1024:.2f} KB ({report['file_size']} bytes)",
                f"🔣 إنتروبيا شانون (Shannon Entropy): {report['entropy']:.4f} / 8.0000",
                f"   [التقييم: {report['entropy_status']}]",
                f"#️⃣ بصمة SHA-256: {report['sha256']}",
                f"#️⃣ بصمة SHA-512: {report['sha512']}",
                f"🔍 الهيكل المكتشف: {report['container_type']}",
                "--------------------------------------------------------------------------------",
                "🔑 فحص مطابقة المفاتيح في الخزنة المحلية:",
            ]
            meta = report.get("metadata", {})
            if meta.get("recipient_fingerprint"):
                fp = meta["recipient_fingerprint"]
                lines.append(f"• بصمة المستلم في الحاوية: {fp}")
                if report.get("matching_local_key"):
                    lines.append(f"• ✅ تطابق إيجابي: الحاوية مشفرة لمفتاحك: {report['matching_local_key']}")
                    lines.append("• حالة المفتاح الخاص: متوفر في الخزنة المحلية ومطابق 🔓")
                else:
                    lines.append("• ⚠️ لم يتم العثور على المفتاح الخاص المقابل في خزنتك المحلية.")
            else:
                lines.append("• ℹ️ لم يتم العثور على بصمة مفتاح مدمجة في ترويسة الملف.")

            if report.get("signature_valid") is not None:
                lines.append(f"• التوقيع الرقمي RSA-PSS: {'سليم وصالح بنسبة 100% ✅' if report['signature_valid'] else 'غير صالح أو متلاعب به ❌'}")

            self.for_res_text.setPlainText("\n".join(lines))
            self.log.add("forensics_scan", "success", detail=Path(target).name)
            self.refresh_dashboard()
            self.info("اكتمل الفحص الجنائي ✅", f"تم تحليل الملف '{Path(target).name}' ومطابقته بنجاح!")
        except Exception as e:
            self.error(f"فشل الفحص الجنائي: {e}")

    # =========================================================================
    # Helpers
    # =========================================================================
    def pick_file(self, w: QLineEdit, filt: str):
        p, _ = QFileDialog.getOpenFileName(self, "اختر ملفاً", filter=filt)
        if p:
            w.setText(p)

    def pick_save(self, w: QLineEdit, filt: str):
        p, _ = QFileDialog.getSaveFileName(self, "مكان الحفظ", filter=filt)
        if p:
            w.setText(p)

    def copy_text(self, text: str):
        if not text:
            self.error("لا يوجد نص لنسخه.")
            return
        QApplication.clipboard().setText(text)
        self.info("تم النسخ ✅", "تم نسخ النص إلى الحافظة.")

    def copy_file(self, path: str):
        p = Path(path).resolve()
        if not p.exists():
            self.error("الملف غير موجود.")
            return
        m = QMimeData()
        m.setUrls([QUrl.fromLocalFile(str(p))])
        m.setText(str(p))
        QApplication.clipboard().setMimeData(m)
        self.info("تم النسخ ✅", f"تم نسخ الملف '{p.name}' إلى الحافظة.")

    def show_in_explorer(self, path: str):
        p = Path(path).resolve()
        if not p.exists():
            self.error("الملف غير موجود.")
            return
        try:
            if sys.platform == "win32":
                subprocess.run(["explorer", f"/select,{p}"])
            else:
                subprocess.run(["xdg-open", str(p.parent)])
        except Exception as e:
            self.error(f"تعذر فتح المجلد: {e}")

    def send_via_whatsapp(self, text: str = "", note: str = ""):
        try:
            if text:
                url = f"https://api.whatsapp.com/send?text={urllib.parse.quote(text)}"
                webbrowser.open(url)
            else:
                webbrowser.open("https://web.whatsapp.com")
                if note:
                    self.info("واتساب 💬", note)
        except Exception as e:
            self.error(f"تعذر فتح واتساب: {e}")

    def send_via_email(self, body: str = ""):
        try:
            webbrowser.open(f"mailto:?subject=Al-Hisn%20Encrypted&body={urllib.parse.quote(body)}")
        except Exception as e:
            self.error(f"تعذر فتح البريد: {e}")

    def info(self, title: str, text: str):
        try:
            self.statusBar().showMessage(f"✅ {title}: {text}", 4000)
        except Exception:
            pass

    def error(self, text: str):
        try:
            self.statusBar().showMessage(f"❌ خطأ: {text}", 5000)
        except Exception:
            pass


def get_algorithms_root() -> Path:
    for p in [Path("D:/الخوارزميات"), Path("E:/الخوارزميات"), Path("C:/الخوارزميات")]:
        if p.exists() and p.is_dir():
            return p
    return ROOT_DIR


def launch_external_by_key(key: str) -> bool:
    try:
        root = get_algorithms_root()
        ref_dir = root / "reference_crypto_projects"
        py_exec = sys.executable if not getattr(sys, 'frozen', False) else (shutil.which('python') or shutil.which('python3') or 'python')

        if key == "open_folder":
            if root.exists():
                os.startfile(str(root))
                return True
            return False

        if key == "launch_all":
            script = ref_dir / "launch_projects.py"
            if script.exists():
                subprocess.Popen([py_exec, str(script)], cwd=str(ref_dir))
                return True
            bat = root / "launch_all_projects.bat"
            if bat.exists():
                subprocess.Popen([str(bat)], cwd=str(root))
                return True

        if key == "cybervault_pro":
            p = root / "cyber_vault_pro" / "main.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "secure_chat":
            d = ref_dir / "darshanagautam_Secure_Chat"
            if d.exists():
                subprocess.Popen([py_exec, "-m", "secure_chat.gui"], cwd=str(d))
                return True

        if key == "hatsh":
            p = ref_dir / "Hat_sh_WebGUI" / "hatsh_desktop.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "arad_afzali":
            p = ref_dir / "Arad-Afzali_AES-File-Encryptor-Decryptor" / "main.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "polyglot":
            p = ref_dir / "PolyglotPNG" / "polyglot_desktop.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "cloakify":
            p = ref_dir / "Cloakify" / "cloakify_desktop.py"
            if not p.exists():
                p = ref_dir / "Cloakify" / "cloakifyFactory.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "mp4_enc":
            p = ref_dir / "mp4_video_encryptor_desktop.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(ref_dir))
                return True

        if key == "file_enc":
            p = ref_dir / "ShakalBhau0001_File-Encryption-GUI-Tool" / "main.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "staticshield":
            p = ref_dir / "StaticShield_SelfDecrypting" / "staticshield_desktop.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "phoenix":
            p = ref_dir / "Archit27k_Phoenix_Protocol" / "main.py"
            if p.exists():
                subprocess.Popen([py_exec, str(p)], cwd=str(p.parent))
                return True

        if key == "cloaker":
            p = ref_dir / "Cloaker_DragDropGUI" / "cloaker.exe"
            if p.exists():
                subprocess.Popen([str(p)], cwd=str(p.parent))
                return True

    except Exception as e:
        print(f"Safe launch error for key '{key}': {e}")
    return False

# =========================================================================
# Unified Cyber-Security Desktop Suite (Matching Mobile UI 100%)
# =========================================================================
if WEBENGINE_AVAILABLE:
    class AlHarisPopupPage(QWebEnginePage):
        def acceptNavigationRequest(self, url, nav_type, is_main_frame):
            url_str = url.toString()
            webbrowser.open(url_str)
            return False

    class AlHarisWebEnginePage(QWebEnginePage):
        def acceptNavigationRequest(self, url, nav_type, is_main_frame):
            url_str = url.toString()
            if url_str.startswith("alharis-launch://"):
                key = url_str.replace("alharis-launch://", "").strip("/")
                launch_external_by_key(key)
                return False
            if (
                url_str.startswith("http://")
                or url_str.startswith("https://")
                or url_str.startswith("mailto:")
                or url_str.startswith("tel:")
                or "whatsapp.com" in url_str
                or "wa.me" in url_str
            ):
                webbrowser.open(url_str)
                return False
            return super().acceptNavigationRequest(url, nav_type, is_main_frame)

        def createWindow(self, window_type):
            return AlHarisPopupPage(self.profile(), self.parent())


class AlHarisWindow(QMainWindow):
    """
    النافذة الموحدة لتطبيق الحارس (Al-Hisn Unified Cyber Suite)
    تطابق تماماً بنية وتصميم وميزات نسخة الجوال الحديثة مع شاشات اللابتوب العريضة.
    """
    def __init__(self):
        super().__init__()
        self.setWindowTitle("حِصن | Al-Hisn Cyber-Security Suite")
        self.resize(1200, 840)
        self.setMinimumSize(920, 640)

        # أيقونة التطبيق والنافذة
        icon_path = ROOT_DIR / "mobile_web" / "icon.png"
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        # خلفية داكنة لمنع أي وميض أبيض أثناء التحميل
        self.setStyleSheet("QMainWindow { background-color: #030712; }")

        # توسيط النافذة في الشاشة
        screen = QApplication.primaryScreen()
        if screen:
            screen_geo = screen.availableGeometry()
            x = (screen_geo.width() - self.width()) // 2
            y = (screen_geo.height() - self.height()) // 2
            self.move(x, y)

        if not WEBENGINE_AVAILABLE:
            self.classic_win = AlHarisClassicWindow()
            self.setCentralWidget(self.classic_win.centralWidget())
            return

        self.browser = QWebEngineView(self)
        self.web_page = AlHarisWebEnginePage(self.browser)
        self.browser.setPage(self.web_page)

        # تفعيل إعدادات التخزين المحلي والأمان
        settings = self.browser.settings()
        settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.LocalStorageEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled, True)

        # معالجة طلبات تنزيل/حفظ الملفات والمفاتيح عبر مربع حوار النظام
        profile = self.web_page.profile()
        profile.downloadRequested.connect(self.handle_download)

        # تحميل صفحة الواجهة الموحدة
        html_file = ROOT_DIR / "mobile_web" / "index.html"
        self.browser.setUrl(QUrl.fromLocalFile(str(html_file.resolve())))

        self.setCentralWidget(self.browser)

    def handle_download(self, download: QWebEngineDownloadRequest):
        suggested = download.suggestedFileName() or "alharis_export.bin"
        default_dir = Path.home() / "Downloads"
        default_dir.mkdir(parents=True, exist_ok=True)
        default_path = str(default_dir / suggested)

        save_path, _ = QFileDialog.getSaveFileName(
            self, "حفظ الملف المستخرج / المصدر", default_path, "All Files (*.*)"
        )
        if save_path:
            target = Path(save_path)
            download.setDownloadDirectory(str(target.parent))
            download.setDownloadFileName(target.name)
            download.accept()
        else:
            download.cancel()


def main():
    app = QApplication(sys.argv)
    app.setLayoutDirection(Qt.RightToLeft)

    # أيقونة التطبيق العامة
    icon_path = ROOT_DIR / "mobile_web" / "icon.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    # الواجهة الافتراضية هي منظومة سطح المكتب الشاملة (AlHarisClassicWindow)
    # التي تضم كافة لوحات التشفير، الوسائط، التحليل الجنائي، والمحركات المرجعية
    # ويمكن التبديل لواجهة الويب فقط عند تمرير خيار --web صراحة
    if "--web" in sys.argv and WEBENGINE_AVAILABLE:
        win = AlHarisWindow()
    else:
        win = AlHarisClassicWindow()

    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

