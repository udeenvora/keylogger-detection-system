import customtkinter as ctk
from tkinter import messagebox, filedialog, scrolledtext
import threading
import time
import json
import os
import subprocess

from whitelist_manager import WhitelistManager

ALERTS_FILE = 'alerts.txt'


class KeyloggerDetectorApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        self.title("AI Keylogger Detection System")
        self.geometry("1000x700")

        self.whitelist      = WhitelistManager()
        self.agent_process  = None
        self.monitoring     = False
        self._alert_file_pos = 0   # FIX: track how far we've read alerts.txt

        self.setup_ui()
        self.poll_alerts()

    # ── UI setup (unchanged) ───────────────────────────────────────────────────

    def setup_ui(self):
        ctk.CTkLabel(self, text="🛡️ AI Keylogger Detection System",
                     font=("Arial", 24, "bold")).pack(pady=20)

        status_frame = ctk.CTkFrame(self)
        status_frame.pack(pady=10, padx=20, fill="x")
        self.status_label = ctk.CTkLabel(status_frame, text="● Status: Stopped",
                                         font=("Arial", 14))
        self.status_label.pack(pady=10)

        button_frame = ctk.CTkFrame(self)
        button_frame.pack(pady=10, padx=20, fill="x")

        self.start_btn = ctk.CTkButton(button_frame, text="▶ Start Monitoring",
                                       command=self.start_monitoring,
                                       fg_color="green", width=200)
        self.start_btn.pack(side="left", padx=10, pady=10)

        self.stop_btn = ctk.CTkButton(button_frame, text="⏸ Stop Monitoring",
                                      command=self.stop_monitoring,
                                      fg_color="red", state="disabled", width=200)
        self.stop_btn.pack(side="left", padx=10, pady=10)

        self.csv_scan_btn = ctk.CTkButton(button_frame, text="📄 CSV Scan",
                                          command=self.csv_scan, width=200)
        self.csv_scan_btn.pack(side="left", padx=10, pady=10)

        self.clear_btn = ctk.CTkButton(button_frame, text="🗑️ Clear",
                                       command=self.clear_alerts, width=150)
        self.clear_btn.pack(side="left", padx=10, pady=10)

        ctk.CTkLabel(self, text="🚨 Live Alerts",
                     font=("Arial", 16, "bold")).pack(pady=(20, 5))

        self.alerts_text = scrolledtext.ScrolledText(
            self, wrap="word", font=("Consolas", 10),
            bg="#1e1e1e", fg="#00ff00", height=20, state="disabled")
        self.alerts_text.pack(pady=10, padx=20, fill="both", expand=True)

        ctk.CTkLabel(self,
                     text="AI-powered behavioral detection | No signature database required",
                     font=("Arial", 10)).pack(pady=10)

    # ── Monitoring control ─────────────────────────────────────────────────────

    def start_monitoring(self):
        if self.monitoring:
            return
        try:
            # Reset file position and wipe old alerts so we start clean
            open(ALERTS_FILE, 'w').close()
            self._alert_file_pos = 0

            self.agent_process = subprocess.Popen(
                ['python', 'agent_runner.py'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            )
            self.monitoring = True
            self.status_label.configure(text="● Status: Running",
                                        text_color="green")
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            self.add_alert_message("✓ Monitoring started successfully")

        except Exception as e:
            messagebox.showerror("Error", f"Failed to start monitoring: {e}")

    def stop_monitoring(self):
        if not self.monitoring:
            return
        try:
            if self.agent_process:
                self.agent_process.terminate()
                self.agent_process.wait(timeout=5)
            self.monitoring = False
            self.status_label.configure(text="● Status: Stopped",
                                        text_color="red")
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            self.add_alert_message("⏸ Monitoring stopped")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to stop monitoring: {e}")

    # ── Alert polling ──────────────────────────────────────────────────────────

    def poll_alerts(self):
        """
        FIX: Use a file-position cursor (_alert_file_pos) so we only read
        NEW lines written since the last poll — never re-process old ones.
        Previously the whole file was re-read every 2s, causing duplicates.
        """
        try:
            if os.path.exists(ALERTS_FILE):
                with open(ALERTS_FILE, 'r', encoding='utf-8') as f:
                    f.seek(self._alert_file_pos)       # jump to where we left off
                    new_lines = f.readlines()
                    self._alert_file_pos = f.tell()    # save new end position

                for line in new_lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        alert = json.loads(line)
                        self.add_alert_message(self.format_alert(alert))
                    except json.JSONDecodeError:
                        # Plain-text lines (e.g. from agent stdout) shown as-is
                        self.add_alert_message(line)

        except Exception:
            pass

        self.after(2000, self.poll_alerts)

    # ── Alert display ──────────────────────────────────────────────────────────

    def add_alert_message(self, message: str):
        self.alerts_text.configure(state="normal")
        self.alerts_text.insert("end",
                                f"[{time.strftime('%H:%M:%S')}] {message}\n")
        self.alerts_text.see("end")
        self.alerts_text.configure(state="disabled")

    def format_alert(self, alert: dict) -> str:
        emoji = {'HIGH': '🔴', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(
            alert.get('confidence', 'LOW'), '⚪')
        path = (alert.get('process_path') or 'Unknown')
        path_display = path[:60] + '...' if len(path) > 60 else path
        lines = [
            f"{emoji} {alert.get('confidence','?')} — "
            f"{alert.get('process_name','Unknown')} (PID {alert.get('pid','?')})",
            f"   Score: {alert.get('score', 0)}  |  "
            f"Category: {alert.get('category','?')}",
            f"   Path: {path_display}",
            f"   Signals: {alert.get('signal_summary','None')}",
        ]
        return "\n".join(lines)

    def clear_alerts(self):
        self.alerts_text.configure(state="normal")
        self.alerts_text.delete(1.0, "end")
        self.alerts_text.configure(state="disabled")
        try:
            open(ALERTS_FILE, 'w').close()
            self._alert_file_pos = 0   # reset cursor too
        except Exception:
            pass

    # ── CSV scan ───────────────────────────────────────────────────────────────

    def csv_scan(self):
        filepath = filedialog.askopenfilename(
            title="Select CSV file",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        if not filepath:
            return
        try:
            import predict
            result = predict.predict_from_csv(filepath)
            if result:
                messagebox.showinfo("Scan Result", f"Malware detected!\n{result}")
            else:
                messagebox.showinfo("Scan Result", "No malware detected")
        except Exception as e:
            messagebox.showerror("Error", f"CSV scan failed: {e}")

    # ── Whitelist helper ───────────────────────────────────────────────────────

    def mark_process_trusted(self, process_info):
        try:
            self.whitelist.add_to_whitelist(process_info, method='path')
            messagebox.showinfo("Success",
                                f"Added {process_info['name']} to whitelist")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to whitelist: {e}")

    def on_closing(self):
        if self.monitoring:
            self.stop_monitoring()
        self.destroy()


def main():
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")
    app = KeyloggerDetectorApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()


if __name__ == "__main__":
    main()