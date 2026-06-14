import os
import sys
import ctypes
import threading
from datetime import datetime
import customtkinter as ctk
from tkinter import filedialog, messagebox

PROGRESS_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_char_p, ctypes.c_int)

class GuardrecUI(ctk.CTk):
    def __init__(self, dll_path):
        super().__init__()
        
        self.engine = ctypes.CDLL(dll_path)
        self.engine.isolate_network_interfaces.restype = ctypes.c_int
        self.engine.execute_system_scan.argtypes = [
            ctypes.c_char_p, ctypes.c_double, ctypes.c_int, PROGRESS_CALLBACK, ctypes.POINTER(ctypes.c_int)
        ]
        
        self.title("Guardrec Antivirus 1.0v")
        self.geometry("960x600")
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        self.detected_list = []
        self.stop_flag = ctypes.c_int(0)
        self.worker = None
        self.current_mode = "quick"
        
        self.vault_path = os.path.join(os.path.expanduser("~"), "Guardrec_Quarantine")
        os.makedirs(self.vault_path, exist_ok=True)
        
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        self.brand = ctk.CTkLabel(self.sidebar, text="GUARDREC AV", font=ctk.CTkFont(size=16, weight="bold"))
        self.brand.pack(pady=25, padx=20)
        
        self.nav_scan = ctk.CTkButton(self.sidebar, text="Scan Panel", command=lambda: self.view_frame("scan"))
        self.nav_scan.pack(pady=8, padx=20, fill="x")
        
        self.nav_vault = ctk.CTkButton(self.sidebar, text="Quarantine", command=lambda: self.view_frame("vault"))
        self.nav_vault.pack(pady=8, padx=20, fill="x")
        
        self.nav_about = ctk.CTkButton(self.sidebar, text="License & Credits", command=lambda: self.view_frame("about"))
        self.nav_about.pack(pady=8, padx=20, fill="x")
        
        self.main_view = ctk.CTkFrame(self, corner_radius=4)
        self.main_view.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.main_view.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        self.frames = {}
        self.init_scan_interface()
        self.init_vault_interface()
        self.init_about_interface()
        self.view_frame("scan")

    def view_frame(self, name):
        self.frames[name].tkraise()
        if name == "vault":
            self.load_quarantine_logs()

    def init_scan_interface(self):
        frame = ctk.CTkFrame(self.main_view, fg_color="transparent")
        self.frames["scan"] = frame
        frame.grid(row=0, column=0, sticky="nsew")
        
        actions = ctk.CTkFrame(frame, fg_color="transparent")
        actions.pack(pady=15)
        
        self.btn_quick = ctk.CTkButton(actions, text="Quick Scan", command=self.run_quick_scan)
        self.btn_quick.grid(row=0, column=0, padx=6)
        
        self.btn_deep = ctk.CTkButton(actions, text="Deep Scan", command=self.run_deep_scan)
        self.btn_deep.grid(row=0, column=1, padx=6)
        
        self.btn_custom = ctk.CTkButton(actions, text="Custom Scan", command=self.run_custom_scan)
        self.btn_custom.grid(row=0, column=2, padx=6)
        
        self.btn_stop = ctk.CTkButton(actions, text="Stop", fg_color="#a94442", hover_color="#843534", state="disabled", command=self.stop_active_scan)
        self.btn_stop.grid(row=0, column=3, padx=6)
        
        # Setting state="disabled" makes the text field completely Read-Only to keyboard entry
        self.console = ctk.CTkTextbox(frame, font=("Consolas", 11), state="disabled")
        self.console.pack(pady=15, fill="both", expand=True, padx=25)
        
        progress_group = ctk.CTkFrame(frame, fg_color="transparent")
        progress_group.pack(pady=10, fill="x", padx=25)
        
        self.p_bar = ctk.CTkProgressBar(progress_group)
        self.p_bar.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.p_bar.set(0)
        
        self.p_label = ctk.CTkLabel(progress_group, text="0%", font=("Consolas", 12, "bold"))
        self.p_label.pack(side="right")
        
        self.action_panel = ctk.CTkFrame(frame, fg_color="transparent")
        self.action_panel.pack(pady=10)
        self.btn_quarantine = ctk.CTkButton(self.action_panel, text="Quarantine Selected", fg_color="#337ab7", state="disabled", command=self.move_to_quarantine)
        self.btn_quarantine.grid(row=0, column=0, padx=10)

    def init_vault_interface(self):
        frame = ctk.CTkFrame(self.main_view, fg_color="transparent")
        self.frames["vault"] = frame
        frame.grid(row=0, column=0, sticky="nsew")
        
        self.vault_box = ctk.CTkTextbox(frame, font=("Consolas", 11), state="disabled")
        self.vault_box.pack(pady=15, fill="both", expand=True, padx=25)
        
        controls = ctk.CTkFrame(frame, fg_color="transparent")
        controls.pack(pady=15)
        
        ctk.CTkButton(controls, text="Delete Permanently", fg_color="#a94442", hover_color="#843534", command=self.delete_vault_permanently).grid(row=0, column=0, padx=10)
        ctk.CTkButton(controls, text="Refresh", command=self.load_quarantine_logs).grid(row=0, column=1, padx=10)

    def init_about_interface(self):
        frame = ctk.CTkFrame(self.main_view, fg_color="transparent")
        self.frames["about"] = frame
        frame.grid(row=0, column=0, sticky="nsew")
        
        about_box = ctk.CTkTextbox(frame, font=("Consolas", 11))
        about_box.pack(pady=20, fill="both", expand=True, padx=25)
        
        info_text = (
            "============================================================\n"
            "                 GUARDREC ANTIVIRUS 1.0v\n"
            "============================================================\n\n"
     

            "DEVELOPMENT CREDITS:\n"
            "-------------------\n"
            "  * GUI Build   : Developed in Python using CustomTkinter\n"
            "  * Engine : Engineered in native C++ (Win32 API)\n"
            "  * Feature Logic: Shannon Entropy and Network Isolation Swaps\n\n"

            "SYSTEM LICENSE:\n"
            "--------------\n"
            "Copyright (c) 2026 Guardrec Security Systems.\n\n"
            "Permission is hereby granted, free of charge, to any person obtaining\n"
            "a copy of this software and associated documentation files, to deal\n"
            "in the Software without restriction, including without limitation the\n"
            "rights to use, copy, modify, merge, publish, distribute, sublicense,\n"
            "and/or sell copies of the Software.\n\n"
            "THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND,\n"
            "EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF\n"
            "MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.\n"
            "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY\n"
            "CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,\n"
            "TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE\n"
            "SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n"
        )
        about_box.insert("end", info_text)
        about_box.configure(state="disabled")

    def insert_to_console(self, text):
        self.console.configure(state="normal")
        self.console.insert("end", text)
        self.console.configure(state="disabled")
        self.console.see("end")

    def engine_progress_bridge(self, file_path_bytes, progress_val):
        try:
            file_path = file_path_bytes.decode(sys.getfilesystemencoding(), errors='replace')
            
            is_threat = progress_val < 0
            actual_progress = abs(progress_val)
            
            self.p_bar.set(actual_progress / 100.0)
            self.p_label.configure(text=f"{actual_progress}%")
            
            if is_threat:
                self.insert_to_console(f"[!!] DETECTED: {file_path}\n")
                self.detected_list.append(file_path)
                if self.current_mode == "quick":
                    self.insert_to_console("[!] Triggering Network Disconnect...\n")
                    self.engine.isolate_network_interfaces()
            else:
                self.insert_to_console(f"Scanning: {file_path}\n")
        except:
            pass

    def stop_active_scan(self):
        self.stop_flag.value = 1
        self.insert_to_console("[!] Halting scan loop...\n")

    def run_quick_scan(self):
        target = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
        self.start_engine_thread("quick", target, max_files=1500)

    def run_deep_scan(self):
        target = os.environ.get('SystemDrive', 'C:') + '\\'
        self.start_engine_thread("deep", target, max_files=-1)

    def run_custom_scan(self):
        path = filedialog.askdirectory()
        if path:
            self.start_engine_thread("custom", os.path.normpath(path), max_files=-1)

    def start_engine_thread(self, mode, path, max_files):
        self.btn_quick.configure(state="disabled")
        self.btn_deep.configure(state="disabled")
        self.btn_custom.configure(state="disabled")
        self.btn_quarantine.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        
        self.p_bar.set(0)
        self.p_label.configure(text="0%")
        
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")
        
        self.detected_list.clear()
        self.stop_flag.value = 0
        self.current_mode = mode
        
        self.worker = threading.Thread(target=self.scan_manager, args=(path, max_files), daemon=True)
        self.worker.start()

    def scan_manager(self, path, max_files):
        try:
            self.insert_to_console(f"[*] Directing Engine to target: {path}\n Do not panic if it freezes for a long time as it will take a lot of time")
            entropy_cutoff = 7.2 if self.current_mode == "quick" else 6.8
            
            callback_func = PROGRESS_CALLBACK(self.engine_progress_bridge)
            raw_target_path = path.encode(sys.getfilesystemencoding(), errors='ignore')
            
            self.engine.execute_system_scan(
                raw_target_path, 
                ctypes.c_double(entropy_cutoff), 
                ctypes.c_int(max_files), 
                callback_func, 
                ctypes.byref(self.stop_flag)
            )

        except Exception as e:
            self.insert_to_console(f"[-] App tracking error: {str(e)}\n")
        finally:
            self.insert_to_console(f"\n[*] Scan summary completed.")
            self.insert_to_console(f"\n[-->] Total Threats Flagged: {len(self.detected_list)}\n")
            
            if self.detected_list:
                self.btn_quarantine.configure(state="normal")
                
            self.btn_quick.configure(state="normal")
            self.btn_deep.configure(state="normal")
            self.btn_custom.configure(state="normal")
            self.btn_stop.configure(state="disabled")

    def move_to_quarantine(self):
        count = 0
        db_log = os.path.join(self.vault_path, "history.db")
        
        for file in self.detected_list:
            if not os.path.exists(file):
                continue
            try:
                filename = os.path.basename(file)
                new_location = os.path.join(self.vault_path, f"{filename}.locked")
                
                with open(file, "rb") as src:
                    data = src.read()
                
                with open(new_location, "wb") as dest:
                    dest.write(b"GUARDREC_LOCKED_FILE\n" + data)
                
                os.remove(file)
                
                with open(db_log, "a", encoding="utf-8") as log:
                    log.write(f"{file}|{new_location}|{datetime.now()}\n")
                
                self.insert_to_console(f"[+] Isolated: {filename}\n")
                count += 1
            except Exception as e:
                self.insert_to_console(f"[-] Failed to isolate file: {e}\n")
                
        messagebox.showinfo("Guardrec AV", f"Quarantined {count} files successfully.")
        self.btn_quarantine.configure(state="disabled")
        self.detected_list.clear()

    def load_quarantine_logs(self):
        self.vault_box.configure(state="normal")
        self.vault_box.delete("1.0", "end")
        db_log = os.path.join(self.vault_path, "history.db")
        
        if not os.path.exists(db_log) or os.path.getsize(db_log) == 0:
            self.vault_box.insert("end", "Quarantine folder is empty.")
            self.vault_box.configure(state="disabled")
            return
            
        with open(db_log, "r", encoding="utf-8") as f:
            for line in f:
                if "|" in line:
                    orig, _, time = line.strip().split("|")
                    self.vault_box.insert("end", f"File: {os.path.basename(orig)}\nPath: {orig}\nDate: {time}\n{'-'*60}\n")
        self.vault_box.configure(state="disabled")

    def delete_vault_permanently(self):
        try:
            removed = 0
            for file in os.listdir(self.vault_path):
                target = os.path.join(self.vault_path, file)
                if os.path.isfile(target):
                    os.remove(target)
                    removed += 1
            self.load_quarantine_logs()
            messagebox.showinfo("Guardrec AV", f"Permanently deleted {removed} files from storage.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to clear vault: {e}")

if __name__ == "__main__":
    # Crucial adjustment for PyInstaller directory lookup when packaged
    if getattr(sys, 'frozen', False):
        base_dir = sys._MEIPASS
    else:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        
    dll = os.path.join(base_dir, "scanner.dll")
    app = GuardrecUI(dll)
    app.mainloop()