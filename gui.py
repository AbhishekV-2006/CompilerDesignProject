import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox, simpledialog
import contextlib
import io
import sys
import os

from sql_injection_detector import SQLInjectionDetector
from parser import Parser
from interpreter import Interpreter

class CompilerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("C++ SQL Injection Detection IDE")
        self.root.geometry("1100x700")
        
        # Configure fonts
        self.code_font = ('Consolas', 12)
        self.ui_font = ('Segoe UI', 10)
        
        # Main container with panes
        self.paned_window = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        self.paned_window.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 0))
        
        # Left Frame: Editor
        self.left_frame = ttk.LabelFrame(self.paned_window, text="C++ Code Editor")
        self.paned_window.add(self.left_frame, weight=1)
        
        self.editor = scrolledtext.ScrolledText(self.left_frame, wrap=tk.NONE, font=self.code_font, undo=True)
        self.editor.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Right Frame: Output
        self.right_frame = ttk.LabelFrame(self.paned_window, text="Analysis / Execution Output")
        self.paned_window.add(self.right_frame, weight=1)
        
        self.output_console = scrolledtext.ScrolledText(self.right_frame, wrap=tk.WORD, font=self.code_font, bg="#1e1e1e", fg="#ffffff")
        self.output_console.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.output_console.config(state=tk.DISABLED)
        
        # Bottom controls container
        self.bottom_frame = ttk.Frame(self.root)
        self.bottom_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Controls
        self.btn_load = ttk.Button(self.bottom_frame, text="Load File", command=self.load_file)
        self.btn_load.pack(side=tk.LEFT, padx=5)
        
        self.btn_clear = ttk.Button(self.bottom_frame, text="Clear Editor", command=self.clear_editor)
        self.btn_clear.pack(side=tk.LEFT, padx=5)

        self.btn_clear_out = ttk.Button(self.bottom_frame, text="Clear Output", command=self.clear_output)
        self.btn_clear_out.pack(side=tk.LEFT, padx=5)
        
        # Run / Execution Buttons
        self.btn_run = ttk.Button(self.bottom_frame, text="Run (Dynamic Simulation)", command=self.run_code, style="Accent.TButton")
        self.btn_run.pack(side=tk.RIGHT, padx=5)

        self.btn_analyze = ttk.Button(self.bottom_frame, text="Compile (Static Analysis)", command=self.analyze_code)
        self.btn_analyze.pack(side=tk.RIGHT, padx=5)
        
        # Configure button styles
        style = ttk.Style()
        style.configure("Accent.TButton", font=('Segoe UI', 10, 'bold'), foreground="blue")
        
        # Default text (C++ syntax)
        default_code = '''#include <iostream>\\n#include <string>\\n\\nvoid main() {\\n    std::string user_id;\\n    std::cout << "Enter User ID: ";\\n    std::cin >> user_id;\\n\\n    std::string query = "SELECT * FROM users WHERE id = " + user_id;\\n    execute_sql(query);\\n}'''
        self.editor.insert("1.0", default_code.replace('\\n', '\n'))

    def load_file(self):
        filepath = filedialog.askopenfilename(
            title="Select Source File", 
            filetypes=(("Text/C++ files", "*.txt *.cpp *.h"), ("All files", "*.*"))
        )
        if filepath:
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                    self.editor.delete("1.0", tk.END)
                    self.editor.insert("1.0", content)
            except Exception as e:
                messagebox.showerror("Error", f"Failed to load file: {str(e)}")

    def clear_editor(self):
        self.editor.delete("1.0", tk.END)

    def clear_output(self):
        self.output_console.config(state=tk.NORMAL)
        self.output_console.delete("1.0", tk.END)
        self.output_console.config(state=tk.DISABLED)

    def write_output(self, text):
        self.output_console.config(state=tk.NORMAL)
        self.output_console.insert(tk.END, text + "\n")
        self.output_console.see(tk.END)
        self.output_console.config(state=tk.DISABLED)

    def get_user_input(self, prompt_text=""):
        req = simpledialog.askstring("Input Required", prompt_text, parent=self.root)
        return req if req is not None else ""

    def analyze_code(self):
        code = self.editor.get("1.0", tk.END).strip()
        if not code:
            messagebox.showwarning("Warning", "Editor is empty!")
            return
        
        self.clear_output()
        self.write_output("Starting Static Analysis...")
        self.write_output("=" * 50)
        
        f = io.StringIO()
        with contextlib.redirect_stdout(f):
            try:
                detector = SQLInjectionDetector(code, filename="<gui_editor>")
                detector.compile()
            except Exception as e:
                print(f"\\nFATAL ERROR during analysis: {e}")
                import traceback
                traceback.print_exc()

        output_str = f.getvalue()
        if output_str:
            self.write_output(output_str)

        self.write_output("=" * 50)
        self.write_output("Static Analysis Complete.")

    def run_code(self):
        code = self.editor.get("1.0", tk.END).strip()
        if not code:
            messagebox.showwarning("Warning", "Editor is empty!")
            return
        
        self.clear_output()
        
        f = io.StringIO()
        with contextlib.redirect_stdout(f):
            try:
                parser = Parser()
                ast = parser.parse(code)
                
                interpreter = Interpreter(ast, input_func=self.get_user_input)
                interpreter.run()
            except SyntaxError as e:
                print(f"Syntax Error: {e}")
            except Exception as e:
                print(f"FATAL ERROR during runtime: {e}")
                import traceback
                traceback.print_exc()

        output_str = f.getvalue()
        if output_str:
            self.write_output(output_str)


if __name__ == "__main__":
    if sys.platform == "win32":
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
            
    root = tk.Tk()
    app = CompilerGUI(root)
    root.mainloop()
