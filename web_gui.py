#!/usr/bin/env python3
"""
Security Assessment Tool - Web GUI Version
A legitimate security scanning tool for authorized testing environments
"""
from flask import Flask, render_template, request, jsonify, send_file
import json
import threading
import time
from datetime import datetime
import os
from security_scanner import SecurityScanner

app = Flask(__name__)
app.secret_key = 'security_scanner_secret_key_2024'

# Global variables for scan state
scan_state = {
    'scanning': False,
    'progress': 0,
    'message': 'Ready to scan',
    'results': None,
    'error': None
}

def run_security_scan(url, timeout):
    """Run the security scan in background"""
    global scan_state
    
    try:
        scan_state['scanning'] = True
        scan_state['progress'] = 0
        scan_state['message'] = 'Initializing scanner...'
        scan_state['error'] = None
        
        scanner = SecurityScanner(url, timeout)
        
        scan_state['progress'] = 10
        scan_state['message'] = 'Checking XXE vulnerabilities...'
        xxe_results = scanner.check_xxe_patterns(url)
        
        scan_state['progress'] = 40
        scan_state['message'] = 'Scanning XML-RPC endpoints...'
        xmlrpc_results = scanner.check_xmlrpc_endpoints()
        
        scan_state['progress'] = 70
        scan_state['message'] = 'Checking security headers...'
        headers_results = scanner.security_headers_check()
        
        scan_state['progress'] = 90
        scan_state['message'] = 'Generating report...'
        
        # Create comprehensive report
        report = {
            'target': url,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'findings': {}
        }
        
        if xxe_results['xxe_indicators']:
            report['findings']['xxe'] = xxe_results
        
        if xmlrpc_results:
            report['findings']['xmlrpc'] = xmlrpc_results
        
        if headers_results:
            report['findings']['security_headers'] = headers_results
        
        scan_state['progress'] = 100
        scan_state['message'] = 'Scan completed!'
        scan_state['results'] = report
        
    except Exception as e:
        scan_state['error'] = str(e)
        scan_state['message'] = f'Scan failed: {str(e)}'
    finally:
        scan_state['scanning'] = False

@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')

@app.route('/start_scan', methods=['POST'])
def start_scan():
    """Start a new security scan"""
    global scan_state
    
    if scan_state['scanning']:
        return jsonify({'error': 'Scan already in progress'})
    
    data = request.get_json()
    url = data.get('url', '').strip()
    timeout = int(data.get('timeout', 10))
    
    if not url:
        return jsonify({'error': 'Please enter a target URL'})
    
    # Validate URL format
    if not (url.startswith('http://') or url.startswith('https://')):
        url = 'https://' + url
    
    # Reset scan state
    scan_state = {
        'scanning': True,
        'progress': 0,
        'message': 'Starting scan...',
        'results': None,
        'error': None
    }
    
    # Start scan in background thread
    thread = threading.Thread(target=run_security_scan, args=(url, timeout))
    thread.daemon = True
    thread.start()
    
    return jsonify({'success': True, 'message': 'Scan started'})

@app.route('/scan_status')
def scan_status():
    """Get current scan status"""
    return jsonify(scan_state)

@app.route('/stop_scan', methods=['POST'])
def stop_scan():
    """Stop the current scan"""
    global scan_state
    scan_state['scanning'] = False
    scan_state['message'] = 'Scan stopped by user'
    scan_state['progress'] = 0
    return jsonify({'success': True})

@app.route('/export_results')
def export_results():
    """Export scan results as JSON"""
    if not scan_state['results']:
        return jsonify({'error': 'No results to export'})
    
    filename = f"security_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    filepath = os.path.join('/tmp', filename)
    
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(scan_state['results'], f, indent=2, ensure_ascii=False)
    
    return send_file(filepath, as_attachment=True, download_name=filename)

@app.route('/clear_results', methods=['POST'])
def clear_results():
    """Clear scan results"""
    global scan_state
    scan_state['results'] = None
    scan_state['error'] = None
    scan_state['progress'] = 0
    scan_state['message'] = 'Ready to scan'
    return jsonify({'success': True})

# Create templates directory and files
def create_templates():
    """Create HTML templates"""
    os.makedirs('templates', exist_ok=True)
    
    # Main HTML template
    html_content = '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🛡️ Security Assessment Tool</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1e1e1e 0%, #2d2d2d 100%);
            color: #ffffff;
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        
        .header {
            text-align: center;
            margin-bottom: 30px;
            padding: 20px;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            background: linear-gradient(45deg, #0078d4, #00bcf2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        
        .subtitle {
            color: #cccccc;
            font-style: italic;
        }
        
        .card {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 20px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(10px);
        }
        
        .input-group {
            display: flex;
            gap: 15px;
            margin-bottom: 15px;
            align-items: center;
        }
        
        .input-group label {
            min-width: 120px;
            font-weight: 600;
        }
        
        .input-group input {
            flex: 1;
            padding: 12px 15px;
            border: 2px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
            font-size: 14px;
            transition: all 0.3s ease;
        }
        
        .input-group input:focus {
            outline: none;
            border-color: #0078d4;
            background: rgba(255, 255, 255, 0.15);
        }
        
        .button-group {
            display: flex;
            gap: 15px;
            flex-wrap: wrap;
        }
        
        .btn {
            padding: 12px 25px;
            border: none;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .btn-primary {
            background: linear-gradient(45deg, #0078d4, #00bcf2);
            color: white;
        }
        
        .btn-primary:hover {
            background: linear-gradient(45deg, #106ebe, #0099d4);
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(0, 120, 212, 0.3);
        }
        
        .btn-danger {
            background: linear-gradient(45deg, #d13438, #ff6b6b);
            color: white;
        }
        
        .btn-success {
            background: linear-gradient(45deg, #107c10, #4caf50);
            color: white;
        }
        
        .btn-secondary {
            background: rgba(255, 255, 255, 0.1);
            color: white;
            border: 1px solid rgba(255, 255, 255, 0.2);
        }
        
        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            transform: none !important;
        }
        
        .progress-container {
            margin: 20px 0;
        }
        
        .progress-bar {
            width: 100%;
            height: 20px;
            background: rgba(255, 255, 255, 0.1);
            border-radius: 10px;
            overflow: hidden;
            margin-bottom: 10px;
        }
        
        .progress-fill {
            height: 100%;
            background: linear-gradient(45deg, #0078d4, #00bcf2);
            width: 0%;
            transition: width 0.3s ease;
            position: relative;
        }
        
        .progress-fill::after {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: linear-gradient(
                90deg,
                transparent,
                rgba(255, 255, 255, 0.2),
                transparent
            );
            animation: shimmer 2s infinite;
        }
        
        @keyframes shimmer {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(100%); }
        }
        
        .progress-text {
            font-size: 14px;
            color: #cccccc;
        }
        
        .tabs {
            display: flex;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 10px 10px 0 0;
            overflow: hidden;
        }
        
        .tab {
            padding: 15px 25px;
            cursor: pointer;
            background: rgba(255, 255, 255, 0.05);
            border: none;
            color: #cccccc;
            font-size: 14px;
            font-weight: 600;
            transition: all 0.3s ease;
            flex: 1;
            text-align: center;
        }
        
        .tab.active {
            background: #0078d4;
            color: white;
        }
        
        .tab:hover:not(.active) {
            background: rgba(255, 255, 255, 0.1);
            color: white;
        }
        
        .tab-content {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 0 0 15px 15px;
            padding: 25px;
            min-height: 400px;
            max-height: 600px;
            overflow-y: auto;
        }
        
        .results-container {
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 13px;
            line-height: 1.6;
            white-space: pre-wrap;
        }
        
        .severity-critical { color: #ff4444; font-weight: bold; }
        .severity-high { color: #ff8800; font-weight: bold; }
        .severity-medium { color: #ffeb3b; font-weight: bold; }
        .severity-low { color: #4caf50; font-weight: bold; }
        .header-text { color: #0078d4; font-weight: bold; font-size: 14px; }
        
        .status-bar {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            background: rgba(0, 0, 0, 0.8);
            padding: 10px 20px;
            font-size: 12px;
            color: #cccccc;
            backdrop-filter: blur(10px);
        }
        
        .loading {
            display: inline-block;
            width: 16px;
            height: 16px;
            border: 2px solid rgba(255, 255, 255, 0.3);
            border-radius: 50%;
            border-top-color: #0078d4;
            animation: spin 1s linear infinite;
            margin-right: 8px;
        }
        
        @keyframes spin {
            to { transform: rotate(360deg); }
        }
        
        .alert {
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 20px;
            border-left: 4px solid;
        }
        
        .alert-success {
            background: rgba(76, 175, 80, 0.1);
            border-color: #4caf50;
            color: #4caf50;
        }
        
        .alert-error {
            background: rgba(244, 67, 54, 0.1);
            border-color: #f44336;
            color: #f44336;
        }
        
        .alert-warning {
            background: rgba(255, 193, 7, 0.1);
            border-color: #ffc107;
            color: #ffc107;
        }
        
        /* Scrollbar styling */
        ::-webkit-scrollbar {
            width: 8px;
        }
        
        ::-webkit-scrollbar-track {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 4px;
        }
        
        ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.2);
            border-radius: 4px;
        }
        
        ::-webkit-scrollbar-thumb:hover {
            background: rgba(255, 255, 255, 0.3);
        }
        
        @media (max-width: 768px) {
            .input-group {
                flex-direction: column;
                align-items: stretch;
            }
            
            .input-group label {
                min-width: auto;
                margin-bottom: 5px;
            }
            
            .button-group {
                justify-content: center;
            }
            
            .tabs {
                flex-direction: column;
            }
            
            .tab {
                border-radius: 0;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Security Assessment Tool</h1>
            <p class="subtitle">Authorized Testing Only</p>
        </div>
        
        <div class="card">
            <h2>Target Configuration</h2>
            <div class="input-group">
                <label for="url">Target URL:</label>
                <input type="text" id="url" value="https://example.com" placeholder="https://example.com">
            </div>
            <div class="input-group">
                <label for="timeout">Timeout (seconds):</label>
                <input type="number" id="timeout" value="10" min="1" max="60">
            </div>
        </div>
        
        <div class="card">
            <div class="button-group">
                <button class="btn btn-primary" id="startBtn" onclick="startScan()">
                    🚀 Start Security Scan
                </button>
                <button class="btn btn-danger" id="stopBtn" onclick="stopScan()" disabled>
                    ⏹️ Stop Scan
                </button>
                <button class="btn btn-success" id="exportBtn" onclick="exportResults()" disabled>
                    💾 Export Results
                </button>
                <button class="btn btn-secondary" id="clearBtn" onclick="clearResults()">
                    🗑️ Clear Results
                </button>
            </div>
        </div>
        
        <div class="card">
            <h2>Scan Progress</h2>
            <div class="progress-container">
                <div class="progress-bar">
                    <div class="progress-fill" id="progressFill"></div>
                </div>
                <div class="progress-text" id="progressText">Ready to scan</div>
            </div>
        </div>
        
        <div class="card">
            <div class="tabs">
                <button class="tab active" onclick="showTab('summary')">📊 Summary</button>
                <button class="tab" onclick="showTab('xxe')">🔍 XXE Analysis</button>
                <button class="tab" onclick="showTab('xmlrpc')">⚙️ XML-RPC</button>
                <button class="tab" onclick="showTab('headers')">🛡️ Headers</button>
                <button class="tab" onclick="showTab('raw')">📄 Raw JSON</button>
            </div>
            <div class="tab-content">
                <div id="results" class="results-container">Ready to display scan results...</div>
            </div>
        </div>
    </div>
    
    <div class="status-bar">
        <span id="statusText">Ready</span>
    </div>
    
    <script>
        let currentTab = 'summary';
        let scanResults = null;
        let updateInterval = null;
        
        function startScan() {
            const url = document.getElementById('url').value.trim();
            const timeout = document.getElementById('timeout').value;
            
            if (!url) {
                showAlert('Please enter a target URL', 'error');
                return;
            }
            
            fetch('/start_scan', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({url: url, timeout: timeout})
            })
            .then(response => response.json())
            .then(data => {
                if (data.error) {
                    showAlert(data.error, 'error');
                } else {
                    showAlert('Scan started successfully!', 'success');
                    document.getElementById('startBtn').disabled = true;
                    document.getElementById('stopBtn').disabled = false;
                    document.getElementById('exportBtn').disabled = true;
                    startProgressUpdates();
                }
            })
            .catch(error => {
                showAlert('Failed to start scan: ' + error, 'error');
            });
        }
        
        function stopScan() {
            fetch('/stop_scan', {method: 'POST'})
            .then(response => response.json())
            .then(data => {
                showAlert('Scan stopped', 'warning');
                document.getElementById('startBtn').disabled = false;
                document.getElementById('stopBtn').disabled = true;
                stopProgressUpdates();
            });
        }
        
        function exportResults() {
            window.open('/export_results', '_blank');
        }
        
        function clearResults() {
            fetch('/clear_results', {method: 'POST'})
            .then(response => response.json())
            .then(data => {
                scanResults = null;
                document.getElementById('results').innerHTML = 'Ready to display scan results...';
                document.getElementById('progressFill').style.width = '0%';
                document.getElementById('progressText').textContent = 'Ready to scan';
                document.getElementById('statusText').textContent = 'Ready';
                document.getElementById('exportBtn').disabled = true;
                showAlert('Results cleared', 'success');
            });
        }
        
        function startProgressUpdates() {
            updateInterval = setInterval(updateScanStatus, 1000);
        }
        
        function stopProgressUpdates() {
            if (updateInterval) {
                clearInterval(updateInterval);
                updateInterval = null;
            }
        }
        
        function updateScanStatus() {
            fetch('/scan_status')
            .then(response => response.json())
            .then(data => {
                document.getElementById('progressFill').style.width = data.progress + '%';
                document.getElementById('progressText').textContent = data.message;
                document.getElementById('statusText').textContent = data.message;
                
                if (!data.scanning) {
                    document.getElementById('startBtn').disabled = false;
                    document.getElementById('stopBtn').disabled = true;
                    stopProgressUpdates();
                    
                    if (data.results) {
                        scanResults = data.results;
                        document.getElementById('exportBtn').disabled = false;
                        displayResults();
                        showAlert('Scan completed successfully!', 'success');
                    } else if (data.error) {
                        showAlert('Scan failed: ' + data.error, 'error');
                    }
                }
            })
            .catch(error => {
                console.error('Failed to update status:', error);
            });
        }
        
        function showTab(tabName) {
            currentTab = tabName;
            
            // Update tab buttons
            document.querySelectorAll('.tab').forEach(tab => {
                tab.classList.remove('active');
            });
            event.target.classList.add('active');
            
            // Display content for selected tab
            displayResults();
        }
        
        function displayResults() {
            const resultsDiv = document.getElementById('results');
            
            if (!scanResults) {
                resultsDiv.innerHTML = 'No scan results available.';
                return;
            }
            
            let content = '';
            
            switch (currentTab) {
                case 'summary':
                    content = generateSummary(scanResults);
                    break;
                case 'xxe':
                    content = generateXXEResults(scanResults);
                    break;
                case 'xmlrpc':
                    content = generateXMLRPCResults(scanResults);
                    break;
                case 'headers':
                    content = generateHeadersResults(scanResults);
                    break;
                case 'raw':
                    content = JSON.stringify(scanResults, null, 2);
                    break;
            }
            
            resultsDiv.innerHTML = content;
        }
        
        function generateSummary(report) {
            let html = '<div class="header-text">Security Assessment Summary</div>';
            html += '='.repeat(50) + '\\n\\n';
            html += `Target: ${report.target}\\n`;
            html += `Scan Time: ${report.timestamp}\\n\\n`;
            
            if (!report.findings || Object.keys(report.findings).length === 0) {
                html += '<span class="severity-low">✅ No security issues detected!</span>';
                return html;
            }
            
            // Count findings by severity
            let criticalCount = 0, highCount = 0, mediumCount = 0, lowCount = 0;
            
            for (const [findingType, findings] of Object.entries(report.findings)) {
                if (findingType === 'xxe') {
                    const level = findings.vulnerability_level || 'low';
                    if (level === 'high') highCount++;
                    else if (level === 'medium') mediumCount++;
                    else lowCount++;
                } else if (findingType === 'xmlrpc') {
                    findings.forEach(endpoint => {
                        const risk = endpoint.risk_level || 'low';
                        if (risk === 'critical') criticalCount++;
                        else if (risk === 'high') highCount++;
                        else if (risk === 'medium') mediumCount++;
                        else lowCount++;
                    });
                }
            }
            
            html += '<div class="header-text">Findings by Severity:</div>';
            if (criticalCount > 0) html += `<span class="severity-critical">🔴 Critical: ${criticalCount}</span>\\n`;
            if (highCount > 0) html += `<span class="severity-high">🟠 High: ${highCount}</span>\\n`;
            if (mediumCount > 0) html += `<span class="severity-medium">🟡 Medium: ${mediumCount}</span>\\n`;
            if (lowCount > 0) html += `<span class="severity-low">🟢 Low: ${lowCount}</span>\\n`;
            
            html += '\\nDetailed findings available in other tabs.';
            
            return html;
        }
        
        function generateXXEResults(report) {
            if (!report.findings.xxe) {
                return 'No XXE vulnerabilities detected.';
            }
            
            const xxe = report.findings.xxe;
            let html = '<div class="header-text">XXE (XML External Entity) Analysis</div>';
            html += '='.repeat(40) + '\\n\\n';
            html += `Endpoint: ${xxe.endpoint}\\n`;
            html += `Vulnerability Level: ${xxe.vulnerability_level.toUpperCase()}\\n\\n`;
            
            if (xxe.xxe_indicators && xxe.xxe_indicators.length > 0) {
                html += 'Indicators Found:\\n';
                xxe.xxe_indicators.forEach(indicator => {
                    html += `• ${indicator}\\n`;
                });
                html += '\\n';
            }
            
            if (xxe.technical_details && Object.keys(xxe.technical_details).length > 0) {
                html += 'Technical Details:\\n';
                for (const [key, value] of Object.entries(xxe.technical_details)) {
                    html += `• ${key}: ${value}\\n`;
                }
                html += '\\n';
            }
            
            if (xxe.recommendations && xxe.recommendations.length > 0) {
                html += 'Recommendations:\\n';
                xxe.recommendations.forEach(rec => {
                    html += `• ${rec}\\n`;
                });
            }
            
            return html;
        }
        
        function generateXMLRPCResults(report) {
            if (!report.findings.xmlrpc) {
                return 'No XML-RPC endpoints detected.';
            }
            
            const xmlrpc = report.findings.xmlrpc;
            let html = '<div class="header-text">XML-RPC Endpoint Analysis</div>';
            html += '='.repeat(40) + '\\n\\n';
            
            xmlrpc.forEach((endpoint, i) => {
                html += `Endpoint #${i + 1}\\n`;
                html += `URL: ${endpoint.url}\\n`;
                html += `Risk Level: ${endpoint.risk_level.toUpperCase()}\\n`;
                html += `Vulnerability Score: ${endpoint.vulnerability_score}\\n\\n`;
                
                if (endpoint.indicators && endpoint.indicators.length > 0) {
                    html += 'Indicators:\\n';
                    endpoint.indicators.forEach(indicator => {
                        html += `• ${indicator}\\n`;
                    });
                    html += '\\n';
                }
                
                if (endpoint.security_recommendations && endpoint.security_recommendations.length > 0) {
                    html += 'Recommendations:\\n';
                    endpoint.security_recommendations.forEach(rec => {
                        html += `• ${rec}\\n`;
                    });
                    html += '\\n' + '-'.repeat(40) + '\\n\\n';
                }
            });
            
            return html;
        }
        
        function generateHeadersResults(report) {
            if (!report.findings.security_headers) {
                return 'No security headers analysis available.';
            }
            
            const headers = report.findings.security_headers;
            let html = '<div class="header-text">Security Headers Analysis</div>';
            html += '='.repeat(40) + '\\n\\n';
            
            if (headers.present_headers && Object.keys(headers.present_headers).length > 0) {
                html += '✅ Present Security Headers:\\n';
                for (const [header, value] of Object.entries(headers.present_headers)) {
                    html += `• ${header}: ${value}\\n`;
                }
                html += '\\n';
            }
            
            if (headers.missing_headers && headers.missing_headers.length > 0) {
                html += '❌ Missing Security Headers:\\n';
                headers.missing_headers.forEach(header => {
                    html += `• ${header}\\n`;
                });
                html += '\\n';
            }
            
            if (headers.recommendations && headers.recommendations.length > 0) {
                html += 'Recommendations:\\n';
                headers.recommendations.forEach(rec => {
                    html += `• ${rec}\\n`;
                });
            }
            
            return html;
        }
        
        function showAlert(message, type) {
            // Remove existing alerts
            document.querySelectorAll('.alert').forEach(alert => alert.remove());
            
            const alertDiv = document.createElement('div');
            alertDiv.className = `alert alert-${type}`;
            alertDiv.textContent = message;
            
            document.querySelector('.container').insertBefore(alertDiv, document.querySelector('.card'));
            
            // Auto-hide after 5 seconds
            setTimeout(() => {
                alertDiv.remove();
            }, 5000);
        }
        
        // Initialize page
        document.addEventListener('DOMContentLoaded', function() {
            // Set focus on URL input
            document.getElementById('url').focus();
        });
    </script>
</body>
</html>'''
    
    with open('templates/index.html', 'w', encoding='utf-8') as f:
        f.write(html_content)

if __name__ == '__main__':
    create_templates()
    print("🌐 Starting Security Assessment Tool Web GUI...")
    print("🔗 Access the tool at: http://localhost:5000")
    print("⚠️  This tool is for authorized testing only!")
    
    app.run(host='0.0.0.0', port=5000, debug=False)