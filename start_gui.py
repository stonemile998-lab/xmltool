#!/usr/bin/env python3
"""
Security Assessment Tool - GUI Launcher
Simple launcher for the web-based GUI
"""
import os
import sys
import webbrowser
import time
import threading
import subprocess

def check_dependencies():
    """Check if required dependencies are installed"""
    missing = []
    
    try:
        import requests
    except ImportError:
        missing.append('requests')
    
    try:
        import flask
    except ImportError:
        missing.append('flask')
    
    try:
        import openpyxl
    except ImportError:
        missing.append('openpyxl')
    
    if missing:
        print("❌ Missing dependencies:", ', '.join(missing))
        print("📦 Install with: pip install --break-system-packages " + ' '.join(missing))
        return False
    
    return True

def open_browser():
    """Open browser after a short delay"""
    time.sleep(2)
    try:
        webbrowser.open('http://localhost:5000')
        print("🌐 Opening browser...")
    except:
        print("🌐 Manual access: http://localhost:5000")

def main():
    print("🛡️ Security Assessment Tool - Web GUI Launcher")
    print("=" * 55)
    
    # Check dependencies
    print("\n📋 Checking dependencies...")
    if not check_dependencies():
        print("\n❌ Please install missing dependencies first.")
        sys.exit(1)
    
    print("✅ All dependencies are available!")
    
    # Check if web GUI file exists
    if not os.path.exists('web_gui.py'):
        print("❌ web_gui.py not found in current directory")
        sys.exit(1)
    
    print("\n🚀 Starting Security Assessment Tool Web GUI...")
    print("📍 URL: http://localhost:5000")
    print("⚠️  For authorized testing only!")
    print("\n💡 Tip: Press Ctrl+C to stop the server")
    print("-" * 55)
    
    # Start browser in background
    browser_thread = threading.Thread(target=open_browser)
    browser_thread.daemon = True
    browser_thread.start()
    
    try:
        # Start the web GUI
        subprocess.run([sys.executable, 'web_gui.py'], check=True)
    except KeyboardInterrupt:
        print("\n\n👋 Security Assessment Tool stopped.")
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Failed to start web GUI: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()