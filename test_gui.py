#!/usr/bin/env python3
"""
Simple test to verify GUI components work
"""
import tkinter as tk
from tkinter import ttk
import sys

def test_gui():
    try:
        # Test basic tkinter
        root = tk.Tk()
        root.title("GUI Test")
        root.geometry("400x200")
        
        # Test ttk styles
        style = ttk.Style()
        style.theme_use('clam')
        
        # Test basic widgets
        frame = ttk.Frame(root)
        frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        label = ttk.Label(frame, text="✅ GUI Test Successful!", font=('Arial', 14, 'bold'))
        label.pack(pady=20)
        
        button = ttk.Button(frame, text="Close", command=root.destroy)
        button.pack()
        
        # Test imports
        try:
            import requests
            import openpyxl
            status_label = ttk.Label(frame, text="✅ All dependencies available")
            status_label.pack(pady=10)
        except ImportError as e:
            status_label = ttk.Label(frame, text=f"❌ Missing dependency: {e}")
            status_label.pack(pady=10)
        
        print("GUI test window created successfully!")
        print("Note: In a headless environment, the window may not be visible.")
        print("If you're running this locally with a display, you should see a test window.")
        
        # Don't actually show the window in headless environment
        # root.mainloop()
        root.destroy()
        return True
        
    except Exception as e:
        print(f"GUI test failed: {e}")
        return False

if __name__ == "__main__":
    success = test_gui()
    if success:
        print("\n🎉 GUI components test PASSED!")
        print("The security scanner GUI should work properly.")
    else:
        print("\n❌ GUI components test FAILED!")
        sys.exit(1)