# 🛡️ Security Assessment Tool - Quick Start Guide

## 🚀 Get Started in 3 Steps

### 1. Install Dependencies
```bash
pip install --break-system-packages requests flask openpyxl
```

### 2. Launch the Web GUI
```bash
python start_gui.py
```
*Or manually:*
```bash
python web_gui.py
```

### 3. Open Your Browser
Navigate to: `http://localhost:5000`

---

## 📋 Available Tools

| Tool | Command | Description |
|------|---------|-------------|
| **Web GUI** | `python web_gui.py` | Modern web interface (recommended) |
| **Desktop GUI** | `python security_scanner_gui.py` | Desktop app (requires tkinter) |
| **Command Line** | `python security_scanner.py <URL>` | Terminal interface |
| **Demo Test** | `python demo_test.py` | Test functionality |
| **Quick Launcher** | `python start_gui.py` | Auto-start web GUI |

---

## 🎯 What It Does

- **XXE Vulnerability Detection** - Tests for XML External Entity vulnerabilities
- **XML-RPC Discovery** - Finds and analyzes XML-RPC endpoints
- **Security Headers Analysis** - Checks for missing security headers
- **Comprehensive Reporting** - JSON export with detailed findings

---

## 🌐 Web Interface Features

✅ **Modern Dark Theme UI**  
✅ **Real-time Progress Tracking**  
✅ **Tabbed Results Display**  
✅ **One-click Export**  
✅ **Mobile Responsive**  
✅ **Cross-platform Compatible**  

---

## ⚠️ Legal Notice

**FOR AUTHORIZED TESTING ONLY**

Only use this tool on:
- Systems you own
- Systems you have explicit permission to test
- Authorized penetration testing engagements

Unauthorized use may violate laws and regulations.

---

## 🆘 Quick Help

**Can't start the web GUI?**
1. Check dependencies: `python demo_test.py`
2. Try the launcher: `python start_gui.py`
3. Manual start: `python web_gui.py`

**Need command line only?**
```bash
python security_scanner.py https://example.com --output results.json
```

**GUI not loading?**
- Check if port 5000 is available
- Try opening `http://localhost:5000` manually
- Use `python start_gui.py` for auto-browser opening

---

## 📊 Example Scan Results

The tool will report findings in these categories:

🔴 **Critical** - Immediate action required  
🟠 **High** - High priority security issues  
🟡 **Medium** - Medium priority concerns  
🟢 **Low** - Informational findings  

---

## 🎉 Ready to Scan!

1. Start: `python start_gui.py`
2. Enter target URL
3. Click "🚀 Start Security Scan"
4. Review results in tabs
5. Export with "💾 Export Results"

**Happy scanning! 🛡️**