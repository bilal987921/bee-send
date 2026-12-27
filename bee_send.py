import json
import os
import sys
from pathlib import Path
from typing import Dict, List

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from bee_send_core import (
    APP_VERSION,
    DEFAULT_PORT,
    DEFAULT_RELAY_PORT,
    TransferControl,
    collect_items,
    format_size,
    generate_secret_code,
    get_local_ip,
    run_receiver_lan,
    run_receiver_relay,
    run_sender_lan,
    run_sender_relay,
)

SETTINGS_PATH = Path.home() / ".bee_send_settings.json"


def resource_path(relative_path: str) -> str:
    base_path = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, relative_path)


def load_settings() -> Dict:
    defaults = {
        "port": DEFAULT_PORT,
        "relay": f"127.0.0.1:{DEFAULT_RELAY_PORT}",
        "save_dir": str(Path.home() / "Downloads"),
    }
    try:
        if SETTINGS_PATH.exists():
            data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            defaults.update({k: data[k] for k in defaults if k in data})
    except Exception:
        pass
    return defaults


def save_settings(data: Dict):
    try:
        SETTINGS_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


# ---------- Background Transfer Worker ----------
class TransferWorker(QThread):
    status = Signal(str)
    progress = Signal(float, float, str, int, int, str)  # pct, MB/s, ETA, cur_file, total_files, name
    finished_ok = Signal(str)
    cancelled = Signal(str)
    failed = Signal(str)

    def __init__(self, role: str, mode: str, kwargs: Dict):
        super().__init__()
        self.role = role
        self.mode = mode
        self.kwargs = kwargs
        self.control = TransferControl()

    def toggle_pause(self) -> bool:
        if self.control.paused:
            self.control.resume()
            return False
        self.control.pause()
        return True

    def cancel(self):
        self.control.cancel()

    def run(self):
        try:
            on_status = self.status.emit
            on_progress = self.progress.emit
            if self.role == "send":
                if self.mode == "relay":
                    ok, msg = run_sender_relay(
                        entries=self.kwargs["entries"],
                        secret_code=self.kwargs["secret_code"],
                        relay_addr=self.kwargs["relay_addr"],
                        control=self.control,
                        on_status=on_status,
                        on_progress=on_progress,
                    )
                else:
                    ok, msg = run_sender_lan(
                        entries=self.kwargs["entries"],
                        secret_code=self.kwargs["secret_code"],
                        port=self.kwargs["port"],
                        streams=self.kwargs["streams"],
                        control=self.control,
                        on_status=on_status,
                        on_progress=on_progress,
                    )
            else:
                if self.mode == "relay":
                    ok, msg = run_receiver_relay(
                        secret_code=self.kwargs["secret_code"],
                        relay_addr=self.kwargs["relay_addr"],
                        save_dir=self.kwargs["save_dir"],
                        control=self.control,
                        on_status=on_status,
                        on_progress=on_progress,
                    )
                else:
                    ok, msg = run_receiver_lan(
                        host_ip=self.kwargs["host_ip"],
                        port=self.kwargs["port"],
                        secret_code=self.kwargs["secret_code"],
                        save_dir=self.kwargs["save_dir"],
                        control=self.control,
                        on_status=on_status,
                        on_progress=on_progress,
                    )

            if self.control.stopped or not ok:
                self.cancelled.emit(msg)
            else:
                self.finished_ok.emit(msg)
        except Exception as exc:
            if self.control.stopped:
                self.cancelled.emit("هەڵوەشێنرایەوە.")
            else:
                self.failed.emit(str(exc))


# ---------- Multi-File & Folder Drop Zone ----------
class SendDropZone(QFrame):
    paths_dropped = Signal(list)

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        self.setObjectName("DropZone")
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(130)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(5)

        icon = QLabel("⚡")
        icon.setObjectName("DropIcon")
        icon.setAlignment(Qt.AlignCenter)
        icon.setFixedSize(46, 46)

        title = QLabel("Drop files or entire folders (up to 100 GB+)")
        title.setObjectName("DropTitle")
        title.setAlignment(Qt.AlignCenter)

        sub = QLabel("فایل یان فۆڵدەر ڕاکێشە بۆ ئێرە — AES-256-GCM • Pause/Resume • Auto-Resume")
        sub.setObjectName("DropSub")
        sub.setAlignment(Qt.AlignCenter)

        layout.addWidget(icon, alignment=Qt.AlignCenter)
        layout.addWidget(title)
        layout.addWidget(sub)

    def mousePressEvent(self, event):
        paths, _ = QFileDialog.getOpenFileNames(self, "هەڵبژاردنی فایلەکان بۆ ناردن")
        if paths:
            self.paths_dropped.emit(paths)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.setProperty("dragging", True)
            self.style().unpolish(self)
            self.style().polish(self)

    def dragLeaveEvent(self, event):
        self.setProperty("dragging", False)
        self.style().unpolish(self)
        self.style().polish(self)

    def dropEvent(self, event: QDropEvent):
        self.setProperty("dragging", False)
        self.style().unpolish(self)
        self.style().polish(self)
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.paths_dropped.emit(paths)


# ---------- Main Window ----------
class BeeSendWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"Bee Send v{APP_VERSION} — Secure P2P & Internet Transfer")
        self.resize(940, 680)
        self.setMinimumSize(800, 580)

        self.logo_png = resource_path("bee_logo.png")
        if os.path.exists(self.logo_png):
            self.setWindowIcon(QIcon(self.logo_png))

        self.settings = load_settings()
        self.queue_entries: List[Dict] = []
        self.worker: TransferWorker | None = None

        self._build_ui()
        self._apply_styles()

    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        main = QHBoxLayout(root)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)

        # Sidebar
        sb = QFrame()
        sb.setObjectName("Sidebar")
        sb.setFixedWidth(225)
        sbl = QVBoxLayout(sb)
        sbl.setContentsMargins(14, 18, 14, 16)
        sbl.setSpacing(8)

        brand = QHBoxLayout()
        logo = QLabel()
        logo.setFixedSize(42, 42)
        if os.path.exists(self.logo_png):
            logo.setPixmap(QPixmap(self.logo_png).scaled(40, 40, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        else:
            logo.setText("🐝")
        btxt = QVBoxLayout()
        t1 = QLabel("Bee Send")
        t1.setObjectName("BrandTitle")
        t2 = QLabel(f"v{APP_VERSION} • Turbo P2P")
        t2.setObjectName("BrandSub")
        btxt.addWidget(t1)
        btxt.addWidget(t2)
        brand.addWidget(logo)
        brand.addLayout(btxt)
        sbl.addLayout(brand)
        sbl.addSpacing(18)

        self.btn_send_tab = QPushButton("📤  Send (ناردن)")
        self.btn_recv_tab = QPushButton("📥  Receive (وەرگرتن)")
        self.btn_set_tab = QPushButton("⚙  Settings (ڕێکخستن)")
        for idx, b in enumerate([self.btn_send_tab, self.btn_recv_tab, self.btn_set_tab]):
            b.setObjectName("NavBtn")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _, i=idx: self.switch_tab(i))
            sbl.addWidget(b)

        sbl.addStretch()
        self.ip_lbl = QLabel(f"Local IP:\n{get_local_ip()}:{self.settings['port']}")
        self.ip_lbl.setObjectName("BrandSub")
        sbl.addWidget(self.ip_lbl)

        self.stack = QStackedWidget()
        self.stack.setObjectName("ContentArea")
        self.stack.addWidget(self._page_send())
        self.stack.addWidget(self._page_receive())
        self.stack.addWidget(self._page_settings())

        main.addWidget(sb)
        main.addWidget(self.stack, 1)
        self.switch_tab(0)

    def _page_send(self):
        p = QWidget()
        l = QVBoxLayout(p)
        l.setContentsMargins(24, 18, 24, 18)
        l.setSpacing(11)

        title = QLabel("Send Files & Folders")
        title.setObjectName("PageTitle")
        l.addWidget(title)

        self.drop_zone = SendDropZone()
        self.drop_zone.paths_dropped.connect(self.add_paths)
        l.addWidget(self.drop_zone)

        qbar = QHBoxLayout()
        add_files_btn = QPushButton("➕ Add Files")
        add_files_btn.setObjectName("GhostBtn")
        add_files_btn.clicked.connect(self.pick_files)

        add_folder_btn = QPushButton("📁 Add Folder")
        add_folder_btn.setObjectName("GhostBtn")
        add_folder_btn.clicked.connect(self.pick_folder)

        clear_btn = QPushButton("🗑 Clear")
        clear_btn.setObjectName("GhostBtn")
        clear_btn.clicked.connect(self.clear_queue)

        self.queue_summary = QLabel("0 files • 0.00 B")
        self.queue_summary.setObjectName("MutedText")

        qbar.addWidget(add_files_btn)
        qbar.addWidget(add_folder_btn)
        qbar.addWidget(clear_btn)
        qbar.addStretch()
        qbar.addWidget(self.queue_summary)
        l.addLayout(qbar)

        self.queue_list = QListWidget()
        self.queue_list.setObjectName("QueueList")
        self.queue_list.setMinimumHeight(110)
        l.addWidget(self.queue_list, 1)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 14, 14, 14)
        cl.setSpacing(10)

        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("شێوازی ناردن:"))
        self.send_mode = QComboBox()
        self.send_mode.addItems(["LAN / Direct IP (Turbo)", "Internet Code (No IP / Relay)"])
        self.send_mode.currentIndexChanged.connect(self._sync_send_mode)
        mode_row.addWidget(self.send_mode, 1)

        self.streams_combo = QComboBox()
        self.streams_combo.addItems(["4 Streams (Fast)", "8 Streams (Turbo)", "1 Stream (Safe)"])
        self.streams_combo.setFixedWidth(150)
        mode_row.addWidget(self.streams_combo)
        cl.addLayout(mode_row)

        code_row = QHBoxLayout()
        self.code_input = QLineEdit(generate_secret_code())
        self.code_input.setReadOnly(True)
        copy_btn = QPushButton("📋 کۆپی")
        copy_btn.setObjectName("GhostBtn")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.code_input.text()))
        regen_btn = QPushButton("🔄 کۆدی نوێ")
        regen_btn.setObjectName("GhostBtn")
        regen_btn.clicked.connect(lambda: self.code_input.setText(generate_secret_code()))
        code_row.addWidget(QLabel("کۆدی نهێنی:"))
        code_row.addWidget(self.code_input, 1)
        code_row.addWidget(copy_btn)
        code_row.addWidget(regen_btn)
        cl.addLayout(code_row)

        btn_row = QHBoxLayout()
        self.start_send_btn = QPushButton("🚀 دەستپێکردنی ناردن")
        self.start_send_btn.setObjectName("PrimaryBtn")
        self.start_send_btn.setCursor(Qt.PointingHandCursor)
        self.start_send_btn.clicked.connect(self.start_sending)

        self.pause_send_btn = QPushButton("⏸ وەستانی کاتی")
        self.pause_send_btn.setObjectName("GhostBtn")
        self.pause_send_btn.setEnabled(False)
        self.pause_send_btn.clicked.connect(self.toggle_pause)

        self.cancel_send_btn = QPushButton("⏹ هەڵوەشاندنەوە")
        self.cancel_send_btn.setObjectName("DangerBtn")
        self.cancel_send_btn.setEnabled(False)
        self.cancel_send_btn.clicked.connect(self.cancel_transfer)

        btn_row.addWidget(self.start_send_btn, 1)
        btn_row.addWidget(self.pause_send_btn)
        btn_row.addWidget(self.cancel_send_btn)
        cl.addLayout(btn_row)

        self.send_prog = QProgressBar()
        self.send_prog.setFixedHeight(10)
        self.send_prog.setTextVisible(False)
        self.send_stats = QLabel("ئامادەیە • AES-256-GCM + Auto-Resume چالاکە")
        self.send_stats.setObjectName("MutedText")
        cl.addWidget(self.send_prog)
        cl.addWidget(self.send_stats)

        l.addWidget(card)
        return p

    def _page_receive(self):
        p = QWidget()
        l = QVBoxLayout(p)
        l.setContentsMargins(24, 18, 24, 18)
        l.setSpacing(12)

        title = QLabel("Receive Files & Folders")
        title.setObjectName("PageTitle")
        l.addWidget(title)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 18, 18, 18)
        cl.setSpacing(12)

        cl.addWidget(QLabel("شێوازی وەرگرتن:"))
        self.recv_mode = QComboBox()
        self.recv_mode.addItems(["LAN / Direct IP (Turbo)", "Internet Code (No IP / Relay)"])
        self.recv_mode.currentIndexChanged.connect(self._sync_recv_mode)
        cl.addWidget(self.recv_mode)

        self.recv_ip_lbl = QLabel("IPـی نێرەر:")
        self.recv_ip = QLineEdit()
        self.recv_ip.setPlaceholderText("IPـی نێرەر بنووسە (بۆ نموونە: 192.168.1.15)")
        cl.addWidget(self.recv_ip_lbl)
        cl.addWidget(self.recv_ip)

        cl.addWidget(QLabel("کۆدی نهێنی:"))
        self.recv_code = QLineEdit()
        self.recv_code.setPlaceholderText("کۆدی نهێنی بنووسە (بۆ نموونە: BEE-4821-A9)")
        cl.addWidget(self.recv_code)

        folder_row = QHBoxLayout()
        self.save_lbl = QLabel(f"فۆڵدەری خەزنکردن: {self.settings['save_dir']}")
        self.save_lbl.setObjectName("MutedText")
        pick_dir = QPushButton("گۆڕینی فۆڵدەر")
        pick_dir.setObjectName("GhostBtn")
        pick_dir.clicked.connect(self.pick_save_dir)
        folder_row.addWidget(self.save_lbl, 1)
        folder_row.addWidget(pick_dir)
        cl.addLayout(folder_row)

        btn_row = QHBoxLayout()
        self.start_recv_btn = QPushButton("⬇ دەستپێکردنی وەرگرتن")
        self.start_recv_btn.setObjectName("PrimaryBtn")
        self.start_recv_btn.setCursor(Qt.PointingHandCursor)
        self.start_recv_btn.clicked.connect(self.start_receiving)

        self.pause_recv_btn = QPushButton("⏸ وەستانی کاتی")
        self.pause_recv_btn.setObjectName("GhostBtn")
        self.pause_recv_btn.setEnabled(False)
        self.pause_recv_btn.clicked.connect(self.toggle_pause)

        self.cancel_recv_btn = QPushButton("⏹ هەڵوەشاندنەوە")
        self.cancel_recv_btn.setObjectName("DangerBtn")
        self.cancel_recv_btn.setEnabled(False)
        self.cancel_recv_btn.clicked.connect(self.cancel_transfer)

        btn_row.addWidget(self.start_recv_btn, 1)
        btn_row.addWidget(self.pause_recv_btn)
        btn_row.addWidget(self.cancel_recv_btn)
        cl.addLayout(btn_row)

        self.recv_prog = QProgressBar()
        self.recv_prog.setFixedHeight(10)
        self.recv_prog.setTextVisible(False)
        self.recv_stats = QLabel("ئامادەیە بۆ وەرگرتن")
        self.recv_stats.setObjectName("MutedText")
        cl.addWidget(self.recv_prog)
        cl.addWidget(self.recv_stats)

        l.addWidget(card)
        l.addStretch()
        return p

    def _page_settings(self):
        p = QWidget()
        l = QVBoxLayout(p)
        l.setContentsMargins(24, 18, 24, 18)
        l.setSpacing(12)

        title = QLabel("Settings & Security")
        title.setObjectName("PageTitle")
        l.addWidget(title)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 18, 18, 18)
        cl.setSpacing(10)

        cl.addWidget(QLabel("سێرڤەری Relay بۆ ناردن لە ئینتەرنێتەوە (host:port):"))
        self.relay_input = QLineEdit(str(self.settings["relay"]))
        self.relay_input.setPlaceholderText("نموونە: my-relay.example.com:49155")
        cl.addWidget(self.relay_input)

        cl.addWidget(QLabel("پۆرتی LAN / Direct IP:"))
        self.port_input = QLineEdit(str(self.settings["port"]))
        cl.addWidget(self.port_input)

        save_btn = QPushButton("💾 سەیڤکردنی ڕێکخستنەکان")
        save_btn.setObjectName("PrimaryBtn")
        save_btn.clicked.connect(self.on_save_settings)
        cl.addWidget(save_btn)

        sec_info = QLabel(
            "🛡 سیکیوریتی v2.0:\n"
            "• کۆدکردنی AES-256-GCM بە کلیلی PBKDF2-SHA256 (100,000 rounds)\n"
            "• پشکنینی کۆدی نهێنی بە شێوازی constant-time (hmac.compare_digest)\n"
            "• tokenی تایبەت بۆ هەر کەناڵێکی داتا (ڕێگری لە hijack)\n"
            "• سنووری قەبارەی چوارچێوەکان (ڕێگری لە OOM crash)\n"
            "• پاراستن لە path traversal و skipکردنی symlink لە فۆڵدەرەکاندا\n"
            "• سێرڤەری bee_relay.py هیچ فایلێک لەسەر دیسک خەزن ناکات و ناتوانێت داتاکان بخوێنێتەوە"
        )
        sec_info.setObjectName("MutedText")
        sec_info.setWordWrap(True)
        cl.addSpacing(8)
        cl.addWidget(sec_info)

        l.addWidget(card)
        l.addStretch()
        return p

    def _sync_send_mode(self):
        is_relay = self.send_mode.currentIndex() == 1
        self.streams_combo.setVisible(not is_relay)

    def _sync_recv_mode(self):
        is_relay = self.recv_mode.currentIndex() == 1
        self.recv_ip_lbl.setVisible(not is_relay)
        self.recv_ip.setVisible(not is_relay)

    def switch_tab(self, idx: int):
        self.stack.setCurrentIndex(idx)
        self.btn_send_tab.setChecked(idx == 0)
        self.btn_recv_tab.setChecked(idx == 1)
        self.btn_set_tab.setChecked(idx == 2)

    def pick_files(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "هەڵبژاردنی فایلەکان")
        if paths:
            self.add_paths(paths)

    def pick_folder(self):
        d = QFileDialog.getExistingDirectory(self, "هەڵبژاردنی فۆڵدەر")
        if d:
            self.add_paths([d])

    def add_paths(self, paths: List[str]):
        new_entries = collect_items(paths)
        existing_abs = {e["abs"] for e in self.queue_entries}
        for e in new_entries:
            if e["abs"] not in existing_abs:
                self.queue_entries.append(e)
                existing_abs.add(e["abs"])
                self.queue_list.addItem(QListWidgetItem(f"{e['rel']}   ({format_size(e['size'])})"))
        total_sz = sum(e["size"] for e in self.queue_entries)
        self.queue_summary.setText(f"{len(self.queue_entries)} files • {format_size(total_sz)}")

    def clear_queue(self):
        self.queue_entries.clear()
        self.queue_list.clear()
        self.queue_summary.setText("0 files • 0.00 B")

    def pick_save_dir(self):
        d = QFileDialog.getExistingDirectory(self, "فۆڵدەری خەزنکردن هەڵبژێرە")
        if d:
            self.settings["save_dir"] = d
            save_settings(self.settings)
            self.save_lbl.setText(f"فۆڵدەری خەزنکردن: {d}")

    def on_save_settings(self):
        try:
            port = int(self.port_input.text().strip())
            if not (1024 <= port <= 65535):
                raise ValueError
        except ValueError:
            QMessageBox.warning(self, "ئاگاداری", "پۆرتەکە دەبێت لە نێوان 1024 و 65535 بێت!")
            return
        self.settings["port"] = port
        self.settings["relay"] = self.relay_input.text().strip() or f"127.0.0.1:{DEFAULT_RELAY_PORT}"
        save_settings(self.settings)
        self.ip_lbl.setText(f"Local IP:\n{get_local_ip()}:{self.settings['port']}")
        QMessageBox.information(self, "Bee Send", "ڕێکخستنەکان سەیڤ کران!")

    def _set_busy(self, busy: bool, role: str):
        if role == "send":
            self.start_send_btn.setEnabled(not busy)
            self.pause_send_btn.setEnabled(busy)
            self.cancel_send_btn.setEnabled(busy)
            self.pause_send_btn.setText("⏸ وەستانی کاتی")
        else:
            self.start_recv_btn.setEnabled(not busy)
            self.pause_recv_btn.setEnabled(busy)
            self.cancel_recv_btn.setEnabled(busy)
            self.pause_recv_btn.setText("⏸ وەستانی کاتی")

    def start_sending(self):
        if not self.queue_entries:
            QMessageBox.warning(self, "ئاگاداری", "تکایە سەرەتا فایل یان فۆڵدەر هەڵبژێرە!")
            return
        mode = "relay" if self.send_mode.currentIndex() == 1 else "lan"
        streams = int(self.streams_combo.currentText().split()[0])
        self._set_busy(True, "send")
        self.send_prog.setValue(0)
        self.worker = TransferWorker(
            "send",
            mode,
            {
                "entries": list(self.queue_entries),
                "secret_code": self.code_input.text().strip(),
                "port": int(self.settings["port"]),
                "streams": streams,
                "relay_addr": self.settings["relay"],
            },
        )
        self.worker.status.connect(self.send_stats.setText)
        self.worker.progress.connect(self.on_send_progress)
        self.worker.finished_ok.connect(lambda m: self._on_done("send", m))
        self.worker.cancelled.connect(lambda m: self._on_cancelled("send", m))
        self.worker.failed.connect(lambda m: self._on_err("send", m))
        self.worker.start()

    def start_receiving(self):
        mode = "relay" if self.recv_mode.currentIndex() == 1 else "lan"
        if not self.recv_code.text().strip():
            QMessageBox.warning(self, "ئاگاداری", "تکایە کۆدی نهێنی بنووسە!")
            return
        if mode == "lan" and not self.recv_ip.text().strip():
            QMessageBox.warning(self, "ئاگاداری", "تکایە IPـی نێرەر بنووسە!")
            return
        self._set_busy(True, "recv")
        self.recv_prog.setValue(0)
        self.worker = TransferWorker(
            "recv",
            mode,
            {
                "host_ip": self.recv_ip.text().strip(),
                "port": int(self.settings["port"]),
                "secret_code": self.recv_code.text().strip(),
                "save_dir": self.settings["save_dir"],
                "relay_addr": self.settings["relay"],
            },
        )
        self.worker.status.connect(self.recv_stats.setText)
        self.worker.progress.connect(self.on_recv_progress)
        self.worker.finished_ok.connect(lambda m: self._on_done("recv", m))
        self.worker.cancelled.connect(lambda m: self._on_cancelled("recv", m))
        self.worker.failed.connect(lambda m: self._on_err("recv", m))
        self.worker.start()

    def toggle_pause(self):
        if not self.worker:
            return
        is_paused = self.worker.toggle_pause()
        label = "▶ بەردەوامبوون" if is_paused else "⏸ وەستانی کاتی"
        self.pause_send_btn.setText(label)
        self.pause_recv_btn.setText(label)
        if is_paused:
            if self.worker.role == "send":
                self.send_stats.setText("⏸ وەستانی کاتی (Paused)...")
            else:
                self.recv_stats.setText("⏸ وەستانی کاتی (Paused)...")

    def cancel_transfer(self):
        if self.worker:
            self.worker.cancel()

    def on_send_progress(self, pct, mbps, eta, cur_f, tot_f, name):
        self.send_prog.setValue(int(pct))
        self.send_stats.setText(
            f"فایل {cur_f}/{tot_f} ({Path(name).name})  •  {pct:.1f}%  •  {mbps:.1f} MB/s  •  ETA: {eta}"
        )

    def on_recv_progress(self, pct, mbps, eta, cur_f, tot_f, name):
        self.recv_prog.setValue(int(pct))
        self.recv_stats.setText(
            f"فایل {cur_f}/{tot_f} ({Path(name).name})  •  {pct:.1f}%  •  {mbps:.1f} MB/s  •  ETA: {eta}"
        )

    def _on_done(self, role: str, msg: str):
        self._set_busy(False, role)
        if role == "send":
            self.send_prog.setValue(100)
            self.send_stats.setText(msg)
        else:
            self.recv_prog.setValue(100)
            self.recv_stats.setText("✓ تەواو بوو!")
        QMessageBox.information(self, "Bee Send", msg)

    def _on_cancelled(self, role: str, msg: str):
        self._set_busy(False, role)
        if role == "send":
            self.send_stats.setText(f"⏹ {msg}")
        else:
            self.recv_stats.setText(f"⏹ {msg}")

    def _on_err(self, role: str, msg: str):
        self._set_busy(False, role)
        if role == "send":
            self.send_stats.setText(f"هەڵە: {msg}")
        else:
            self.recv_stats.setText(f"هەڵە: {msg}")
        QMessageBox.critical(self, "هەڵە", msg)

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(1500)
        event.accept()

    def _apply_styles(self):
        self.setStyleSheet("""
            QMainWindow, #ContentArea {
                background-color: #161513; color: #f4f4f5;
                font-family: "Segoe UI", "Tahoma", sans-serif;
            }
            #Sidebar { background-color: #1d1b18; border-right: 1px solid #332e26; }
            #BrandTitle { font-size: 16px; font-weight: 700; color: #ffffff; }
            #BrandSub { font-size: 11px; color: #9ca3af; }
            #PageTitle { font-size: 21px; font-weight: 700; color: #ffffff; }
            #MutedText { font-size: 12px; color: #a1a1aa; }
            #NavBtn {
                text-align: left; padding: 10px 12px; border-radius: 8px; border: none;
                background: transparent; color: #c4c4cc; font-size: 13px; font-weight: 500;
            }
            #NavBtn:hover { background-color: #23201c; color: #ffffff; }
            #NavBtn:checked { background-color: #3a3019; color: #facc15; font-weight: 600; }
            #DropZone {
                background-color: #242019; border: 1.5px solid #574627; border-radius: 14px;
            }
            #DropZone[dragging="true"] { border: 2px dashed #eab308; background-color: #3a3019; }
            #DropIcon {
                background-color: #3a3019; color: #facc15; font-size: 20px; border-radius: 23px;
            }
            #DropTitle { font-size: 15px; font-weight: 700; color: #ffffff; }
            #DropSub { font-size: 12px; color: #a1a1aa; }
            #QueueList {
                background-color: #1b1915; border: 1px solid #332e26; border-radius: 10px;
                padding: 6px; color: #e4e4e7; font-size: 12px;
            }
            #Card { background-color: #211f1b; border: 1px solid #332e26; border-radius: 12px; }
            QLineEdit, QComboBox {
                background-color: #161513; color: #f4f4f5; border: 1px solid #3d362c;
                border-radius: 8px; padding: 8px 10px; font-size: 13px;
            }
            #PrimaryBtn {
                background-color: #eab308; color: #161513; border: none; border-radius: 8px;
                padding: 10px 16px; font-size: 13px; font-weight: 700;
            }
            #PrimaryBtn:hover { background-color: #facc15; }
            #PrimaryBtn:disabled { background-color: #3f3a2e; color: #777; }
            #GhostBtn {
                background-color: #2b2721; color: #e4e4e7; border: 1px solid #3d362c;
                border-radius: 8px; padding: 8px 14px; font-size: 12px; font-weight: 600;
            }
            #GhostBtn:hover { background-color: #3a342b; }
            #GhostBtn:disabled { color: #666; }
            #DangerBtn {
                background-color: #3f1d1d; color: #fca5a5; border: 1px solid #7f1d1d;
                border-radius: 8px; padding: 8px 14px; font-size: 12px; font-weight: 600;
            }
            #DangerBtn:hover { background-color: #5c2424; }
            #DangerBtn:disabled { background-color: #231b1b; color: #666; border-color: #332a2a; }
            QProgressBar { background-color: #2e2922; border-radius: 5px; border: none; }
            QProgressBar::chunk { background-color: #eab308; border-radius: 5px; }
        """)


def main():
    app = QApplication(sys.argv)
    win = BeeSendWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
