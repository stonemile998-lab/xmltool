# Security Assessment Tool

A comprehensive security scanning tool with both command-line and graphical user interfaces for authorized penetration testing and security assessments.

## Features

- **XXE (XML External Entity) Vulnerability Detection**
- **XML-RPC Endpoint Discovery and Analysis**
- **Security Headers Assessment**
- **Modern Dark Theme GUI**
- **Real-time Progress Tracking**
- **Detailed Reporting with Export Functionality**

## Installation

1. Clone or download the repository
2. Install required dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Web GUI Version (Recommended)

Run the web-based graphical interface:
```bash
python web_gui.py
```

Then open your browser and go to `http://localhost:5000`

The Web GUI provides:
- **Modern dark theme responsive web interface**
- **Real-time scan progress with animated progress bar**
- **Tabbed results view** (Summary, XXE Analysis, XML-RPC, Headers, Raw JSON)
- **Export functionality** to save results as JSON
- **Color-coded severity indicators**
- **Stop/resume scan capabilities**
- **Mobile-friendly responsive design**
- **Cross-platform compatibility**

### Desktop GUI Version (Alternative)

Run the desktop graphical interface (requires tkinter):
```bash
python security_scanner_gui.py
```

Note: The desktop GUI requires tkinter which may not be available in all environments. The web GUI is recommended for better compatibility.

### Command Line Version

Run the command-line version:
```bash
python security_scanner.py https://example.com
```

Options:
- `--timeout 15` - Set request timeout in seconds
- `--output results.json` - Save results to file

## Security Features Detected

### XXE (XML External Entity) Vulnerabilities
- Detects XML processing endpoints
- Tests for entity processing delays
- Identifies vulnerable XML libraries
- Provides mitigation recommendations

### XML-RPC Endpoints
- Discovers common XML-RPC paths
- Tests endpoint functionality
- Evaluates security risks
- Checks for rate limiting
- Identifies dangerous methods

### Security Headers Analysis
- Checks for missing security headers
- Validates header configurations
- Provides security recommendations

## GUI Interface Overview

### Main Sections:

1. **Target Configuration**
   - URL input with automatic protocol detection
   - Configurable timeout settings

2. **Control Panel**
   - Start/Stop scan buttons
   - Export results functionality
   - Clear results option

3. **Progress Tracking**
   - Real-time progress bar
   - Current operation status
   - Estimated completion time

4. **Results Tabs**
   - **Summary**: Color-coded overview of findings
   - **XXE Analysis**: Detailed XXE vulnerability information
   - **XML-RPC**: XML-RPC endpoint analysis
   - **Headers**: Security headers assessment
   - **Raw JSON**: Complete scan results in JSON format

## Color Coding

- 🔴 **Critical**: Immediate attention required
- 🟠 **High**: High priority security issues
- 🟡 **Medium**: Medium priority concerns
- 🟢 **Low**: Low priority or informational

## Legal Notice

⚠️ **IMPORTANT**: This tool is designed for authorized security testing only. Only use this tool on systems you own or have explicit permission to test. Unauthorized use may violate laws and regulations.

## Example Usage

### Web GUI:
1. Launch the web GUI: `python web_gui.py`
2. Open browser to `http://localhost:5000`
3. Enter target URL (e.g., `https://example.com`)
4. Adjust timeout if needed (default: 10 seconds)
5. Click "🚀 Start Security Scan"
6. Monitor progress in real-time with animated progress bar
7. Review results in different tabs
8. Export results using "💾 Export Results"

### Command Line:
1. Run: `python security_scanner.py https://example.com`
2. View results in terminal or save with `--output results.json`

## Technical Requirements

- Python 3.6+
- tkinter (usually included with Python)
- Internet connection for target scanning
- Required packages: requests, openpyxl, lxml

## Troubleshooting

**Common Issues:**

1. **Connection timeouts**: Increase timeout value for slower targets
2. **Permission errors**: Ensure you have permission to test the target
3. **Missing dependencies**: Run `pip install -r requirements.txt`
4. **GUI not appearing**: Ensure tkinter is installed and properly configured

## Contributing

This tool is designed for educational and authorized testing purposes. Contributions should focus on improving detection accuracy and user experience while maintaining ethical use guidelines.

## Disclaimer

The authors and contributors of this tool are not responsible for any misuse or damage caused by this software. Users are solely responsible for ensuring they have proper authorization before conducting any security assessments.