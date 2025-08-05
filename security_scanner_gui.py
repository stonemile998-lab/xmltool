#!/usr/bin/env python3
"""
Security Assessment Tool - GUI Version
A legitimate security scanning tool for authorized testing environments
"""
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import json
import time
from datetime import datetime
import webbrowser
from security_scanner import SecurityScanner

class ModernSecurityScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Security Assessment Tool")
        self.root.geometry("1200x800")
        self.root.configure(bg='#1e1e1e')
        
        # Configure modern dark theme
        self.setup_styles()
        
        # Variables
        self.scanning = False
        self.scanner = None
        self.current_report = None
        
        # Create main interface
        self.create_widgets()
        
        # Center the window
        self.center_window()
    
    def setup_styles(self):
        """Setup modern dark theme styles"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        colors = {
            'bg': '#1e1e1e',
            'fg': '#ffffff',
            'select_bg': '#404040',
            'select_fg': '#ffffff',
            'accent': '#0078d4',
            'success': '#107c10',
            'warning': '#ff8c00',
            'error': '#d13438',
            'border': '#323130'
        }
        
        # Configure ttk styles
        style.configure('Dark.TFrame', background=colors['bg'])
        style.configure('Dark.TLabel', background=colors['bg'], foreground=colors['fg'])
        style.configure('Title.TLabel', background=colors['bg'], foreground=colors['fg'], 
                       font=('Segoe UI', 16, 'bold'))
        style.configure('Subtitle.TLabel', background=colors['bg'], foreground=colors['fg'], 
                       font=('Segoe UI', 12, 'bold'))
        style.configure('Dark.TButton', background=colors['accent'], foreground=colors['fg'])
        style.configure('Success.TButton', background=colors['success'], foreground=colors['fg'])
        style.configure('Dark.TEntry', fieldbackground='#323130', foreground=colors['fg'], 
                       bordercolor=colors['border'])
        
        # Configure progressbar
        style.configure('Dark.Horizontal.TProgressbar', background=colors['accent'])
    
    def create_widgets(self):
        """Create the main GUI widgets"""
        # Main container
        main_frame = ttk.Frame(self.root, style='Dark.TFrame')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Header
        self.create_header(main_frame)
        
        # Input section
        self.create_input_section(main_frame)
        
        # Control buttons
        self.create_control_section(main_frame)
        
        # Progress section
        self.create_progress_section(main_frame)
        
        # Results section
        self.create_results_section(main_frame)
        
        # Status bar
        self.create_status_bar()
    
    def create_header(self, parent):
        """Create the header section"""
        header_frame = ttk.Frame(parent, style='Dark.TFrame')
        header_frame.pack(fill=tk.X, pady=(0, 20))
        
        title_label = ttk.Label(header_frame, text="🛡️ Security Assessment Tool", 
                               style='Title.TLabel')
        title_label.pack(side=tk.LEFT)
        
        subtitle_label = ttk.Label(header_frame, text="Authorized Testing Only", 
                                  style='Dark.TLabel', font=('Segoe UI', 10, 'italic'))
        subtitle_label.pack(side=tk.RIGHT, pady=(5, 0))
    
    def create_input_section(self, parent):
        """Create the input section"""
        input_frame = ttk.LabelFrame(parent, text="Target Configuration", style='Dark.TFrame')
        input_frame.pack(fill=tk.X, pady=(0, 20))
        input_frame.configure(padding="15")
        
        # URL input
        url_frame = ttk.Frame(input_frame, style='Dark.TFrame')
        url_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(url_frame, text="Target URL:", style='Dark.TLabel').pack(side=tk.LEFT)
        self.url_var = tk.StringVar(value="https://example.com")
        self.url_entry = ttk.Entry(url_frame, textvariable=self.url_var, 
                                  style='Dark.TEntry', width=50)
        self.url_entry.pack(side=tk.LEFT, padx=(10, 0), fill=tk.X, expand=True)
        
        # Timeout input
        timeout_frame = ttk.Frame(input_frame, style='Dark.TFrame')
        timeout_frame.pack(fill=tk.X)
        
        ttk.Label(timeout_frame, text="Timeout (seconds):", style='Dark.TLabel').pack(side=tk.LEFT)
        self.timeout_var = tk.StringVar(value="10")
        timeout_entry = ttk.Entry(timeout_frame, textvariable=self.timeout_var, 
                                 style='Dark.TEntry', width=10)
        timeout_entry.pack(side=tk.LEFT, padx=(10, 0))
    
    def create_control_section(self, parent):
        """Create the control buttons section"""
        control_frame = ttk.Frame(parent, style='Dark.TFrame')
        control_frame.pack(fill=tk.X, pady=(0, 20))
        
        # Start scan button
        self.scan_button = ttk.Button(control_frame, text="🚀 Start Security Scan", 
                                     command=self.start_scan, style='Dark.TButton')
        self.scan_button.pack(side=tk.LEFT, padx=(0, 10))
        
        # Stop scan button
        self.stop_button = ttk.Button(control_frame, text="⏹️ Stop Scan", 
                                     command=self.stop_scan, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=(0, 10))
        
        # Export results button
        self.export_button = ttk.Button(control_frame, text="💾 Export Results", 
                                       command=self.export_results, state=tk.DISABLED)
        self.export_button.pack(side=tk.LEFT, padx=(0, 10))
        
        # Clear results button
        self.clear_button = ttk.Button(control_frame, text="🗑️ Clear Results", 
                                      command=self.clear_results)
        self.clear_button.pack(side=tk.RIGHT)
    
    def create_progress_section(self, parent):
        """Create the progress section"""
        progress_frame = ttk.LabelFrame(parent, text="Scan Progress", style='Dark.TFrame')
        progress_frame.pack(fill=tk.X, pady=(0, 20))
        progress_frame.configure(padding="15")
        
        # Progress bar
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_frame, variable=self.progress_var, 
                                           style='Dark.Horizontal.TProgressbar')
        self.progress_bar.pack(fill=tk.X, pady=(0, 10))
        
        # Progress label
        self.progress_label = ttk.Label(progress_frame, text="Ready to scan", 
                                       style='Dark.TLabel')
        self.progress_label.pack()
    
    def create_results_section(self, parent):
        """Create the results section"""
        results_frame = ttk.LabelFrame(parent, text="Scan Results", style='Dark.TFrame')
        results_frame.pack(fill=tk.BOTH, expand=True)
        results_frame.configure(padding="15")
        
        # Create notebook for different result tabs
        self.notebook = ttk.Notebook(results_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Summary tab
        self.create_summary_tab()
        
        # XXE tab
        self.create_xxe_tab()
        
        # XML-RPC tab
        self.create_xmlrpc_tab()
        
        # Security Headers tab
        self.create_headers_tab()
        
        # Raw JSON tab
        self.create_raw_tab()
    
    def create_summary_tab(self):
        """Create the summary tab"""
        summary_frame = ttk.Frame(self.notebook)
        self.notebook.add(summary_frame, text="📊 Summary")
        
        self.summary_text = scrolledtext.ScrolledText(summary_frame, 
                                                     bg='#1e1e1e', fg='#ffffff',
                                                     font=('Consolas', 11),
                                                     wrap=tk.WORD)
        self.summary_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Configure text tags for colored output
        self.summary_text.tag_config('critical', foreground='#d13438', font=('Consolas', 11, 'bold'))
        self.summary_text.tag_config('high', foreground='#ff8c00', font=('Consolas', 11, 'bold'))
        self.summary_text.tag_config('medium', foreground='#ffeb3b', font=('Consolas', 11, 'bold'))
        self.summary_text.tag_config('low', foreground='#4caf50', font=('Consolas', 11, 'bold'))
        self.summary_text.tag_config('header', foreground='#0078d4', font=('Consolas', 12, 'bold'))
    
    def create_xxe_tab(self):
        """Create the XXE vulnerabilities tab"""
        xxe_frame = ttk.Frame(self.notebook)
        self.notebook.add(xxe_frame, text="🔍 XXE Analysis")
        
        self.xxe_text = scrolledtext.ScrolledText(xxe_frame, 
                                                 bg='#1e1e1e', fg='#ffffff',
                                                 font=('Consolas', 10),
                                                 wrap=tk.WORD)
        self.xxe_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def create_xmlrpc_tab(self):
        """Create the XML-RPC tab"""
        xmlrpc_frame = ttk.Frame(self.notebook)
        self.notebook.add(xmlrpc_frame, text="⚙️ XML-RPC")
        
        self.xmlrpc_text = scrolledtext.ScrolledText(xmlrpc_frame, 
                                                    bg='#1e1e1e', fg='#ffffff',
                                                    font=('Consolas', 10),
                                                    wrap=tk.WORD)
        self.xmlrpc_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def create_headers_tab(self):
        """Create the security headers tab"""
        headers_frame = ttk.Frame(self.notebook)
        self.notebook.add(headers_frame, text="🛡️ Headers")
        
        self.headers_text = scrolledtext.ScrolledText(headers_frame, 
                                                     bg='#1e1e1e', fg='#ffffff',
                                                     font=('Consolas', 10),
                                                     wrap=tk.WORD)
        self.headers_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def create_raw_tab(self):
        """Create the raw JSON tab"""
        raw_frame = ttk.Frame(self.notebook)
        self.notebook.add(raw_frame, text="📄 Raw JSON")
        
        self.raw_text = scrolledtext.ScrolledText(raw_frame, 
                                                 bg='#1e1e1e', fg='#ffffff',
                                                 font=('Consolas', 9),
                                                 wrap=tk.WORD)
        self.raw_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    def create_status_bar(self):
        """Create the status bar"""
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, 
                              style='Dark.TLabel', font=('Segoe UI', 9))
        status_bar.pack(side=tk.BOTTOM, fill=tk.X, padx=20, pady=(0, 10))
    
    def center_window(self):
        """Center the window on screen"""
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f'{width}x{height}+{x}+{y}')
    
    def start_scan(self):
        """Start the security scan in a separate thread"""
        url = self.url_var.get().strip()
        if not url:
            messagebox.showerror("Error", "Please enter a target URL")
            return
        
        try:
            timeout = int(self.timeout_var.get())
        except ValueError:
            messagebox.showerror("Error", "Please enter a valid timeout value")
            return
        
        # Validate URL format
        if not (url.startswith('http://') or url.startswith('https://')):
            url = 'https://' + url
            self.url_var.set(url)
        
        # Update UI state
        self.scanning = True
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.export_button.config(state=tk.DISABLED)
        
        # Clear previous results
        self.clear_results()
        
        # Start scan in thread
        self.scan_thread = threading.Thread(target=self.run_scan, args=(url, timeout))
        self.scan_thread.daemon = True
        self.scan_thread.start()
    
    def run_scan(self, url, timeout):
        """Run the actual security scan"""
        try:
            self.update_progress(0, "Initializing scanner...")
            self.scanner = SecurityScanner(url, timeout)
            
            self.update_progress(10, "Checking XXE vulnerabilities...")
            xxe_results = self.scanner.check_xxe_patterns(url)
            
            self.update_progress(40, "Scanning XML-RPC endpoints...")
            xmlrpc_results = self.scanner.check_xmlrpc_endpoints()
            
            self.update_progress(70, "Checking security headers...")
            headers_results = self.scanner.security_headers_check()
            
            self.update_progress(90, "Generating report...")
            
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
            
            self.current_report = report
            
            self.update_progress(100, "Scan completed!")
            
            # Update UI with results
            self.root.after(0, self.display_results, report)
            
        except Exception as e:
            self.root.after(0, self.scan_error, str(e))
        finally:
            self.root.after(0, self.scan_finished)
    
    def update_progress(self, value, message):
        """Update progress bar and message"""
        self.root.after(0, self._update_progress_ui, value, message)
    
    def _update_progress_ui(self, value, message):
        """Update progress UI elements"""
        self.progress_var.set(value)
        self.progress_label.config(text=message)
        self.status_var.set(message)
    
    def display_results(self, report):
        """Display scan results in the GUI"""
        # Display summary
        self.display_summary(report)
        
        # Display detailed results
        if 'xxe' in report['findings']:
            self.display_xxe_results(report['findings']['xxe'])
        
        if 'xmlrpc' in report['findings']:
            self.display_xmlrpc_results(report['findings']['xmlrpc'])
        
        if 'security_headers' in report['findings']:
            self.display_headers_results(report['findings']['security_headers'])
        
        # Display raw JSON
        self.display_raw_json(report)
        
        # Enable export button
        self.export_button.config(state=tk.NORMAL)
    
    def display_summary(self, report):
        """Display summary of findings"""
        self.summary_text.delete(1.0, tk.END)
        
        # Header
        self.summary_text.insert(tk.END, f"Security Assessment Summary\n", 'header')
        self.summary_text.insert(tk.END, f"{'='*50}\n\n")
        self.summary_text.insert(tk.END, f"Target: {report['target']}\n")
        self.summary_text.insert(tk.END, f"Scan Time: {report['timestamp']}\n\n")
        
        if not report['findings']:
            self.summary_text.insert(tk.END, "✅ No security issues detected!\n", 'low')
            return
        
        # Count findings by severity
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        
        for finding_type, findings in report['findings'].items():
            if finding_type == 'xxe':
                level = findings.get('vulnerability_level', 'low')
                if level == 'high':
                    high_count += 1
                elif level == 'medium':
                    medium_count += 1
                else:
                    low_count += 1
            elif finding_type == 'xmlrpc':
                for endpoint in findings:
                    risk = endpoint.get('risk_level', 'low')
                    if risk == 'critical':
                        critical_count += 1
                    elif risk == 'high':
                        high_count += 1
                    elif risk == 'medium':
                        medium_count += 1
                    else:
                        low_count += 1
        
        # Display counts
        self.summary_text.insert(tk.END, "Findings by Severity:\n", 'header')
        if critical_count > 0:
            self.summary_text.insert(tk.END, f"🔴 Critical: {critical_count}\n", 'critical')
        if high_count > 0:
            self.summary_text.insert(tk.END, f"🟠 High: {high_count}\n", 'high')
        if medium_count > 0:
            self.summary_text.insert(tk.END, f"🟡 Medium: {medium_count}\n", 'medium')
        if low_count > 0:
            self.summary_text.insert(tk.END, f"🟢 Low: {low_count}\n", 'low')
        
        self.summary_text.insert(tk.END, "\nDetailed findings available in other tabs.\n")
    
    def display_xxe_results(self, xxe_data):
        """Display XXE vulnerability results"""
        self.xxe_text.delete(1.0, tk.END)
        
        self.xxe_text.insert(tk.END, "XXE (XML External Entity) Analysis\n")
        self.xxe_text.insert(tk.END, "="*40 + "\n\n")
        
        self.xxe_text.insert(tk.END, f"Endpoint: {xxe_data['endpoint']}\n")
        self.xxe_text.insert(tk.END, f"Vulnerability Level: {xxe_data['vulnerability_level'].upper()}\n\n")
        
        if xxe_data['xxe_indicators']:
            self.xxe_text.insert(tk.END, "Indicators Found:\n")
            for indicator in xxe_data['xxe_indicators']:
                self.xxe_text.insert(tk.END, f"• {indicator}\n")
            self.xxe_text.insert(tk.END, "\n")
        
        if xxe_data['technical_details']:
            self.xxe_text.insert(tk.END, "Technical Details:\n")
            for key, value in xxe_data['technical_details'].items():
                self.xxe_text.insert(tk.END, f"• {key}: {value}\n")
            self.xxe_text.insert(tk.END, "\n")
        
        if xxe_data['recommendations']:
            self.xxe_text.insert(tk.END, "Recommendations:\n")
            for rec in xxe_data['recommendations']:
                self.xxe_text.insert(tk.END, f"• {rec}\n")
    
    def display_xmlrpc_results(self, xmlrpc_data):
        """Display XML-RPC results"""
        self.xmlrpc_text.delete(1.0, tk.END)
        
        self.xmlrpc_text.insert(tk.END, "XML-RPC Endpoint Analysis\n")
        self.xmlrpc_text.insert(tk.END, "="*40 + "\n\n")
        
        for i, endpoint in enumerate(xmlrpc_data, 1):
            self.xmlrpc_text.insert(tk.END, f"Endpoint #{i}\n")
            self.xmlrpc_text.insert(tk.END, f"URL: {endpoint['url']}\n")
            self.xmlrpc_text.insert(tk.END, f"Risk Level: {endpoint['risk_level'].upper()}\n")
            self.xmlrpc_text.insert(tk.END, f"Vulnerability Score: {endpoint['vulnerability_score']}\n\n")
            
            if endpoint['indicators']:
                self.xmlrpc_text.insert(tk.END, "Indicators:\n")
                for indicator in endpoint['indicators']:
                    self.xmlrpc_text.insert(tk.END, f"• {indicator}\n")
                self.xmlrpc_text.insert(tk.END, "\n")
            
            if endpoint['security_recommendations']:
                self.xmlrpc_text.insert(tk.END, "Recommendations:\n")
                for rec in endpoint['security_recommendations']:
                    self.xmlrpc_text.insert(tk.END, f"• {rec}\n")
                self.xmlrpc_text.insert(tk.END, "\n" + "-"*40 + "\n\n")
    
    def display_headers_results(self, headers_data):
        """Display security headers results"""
        self.headers_text.delete(1.0, tk.END)
        
        self.headers_text.insert(tk.END, "Security Headers Analysis\n")
        self.headers_text.insert(tk.END, "="*40 + "\n\n")
        
        if headers_data.get('present_headers'):
            self.headers_text.insert(tk.END, "✅ Present Security Headers:\n")
            for header, value in headers_data['present_headers'].items():
                self.headers_text.insert(tk.END, f"• {header}: {value}\n")
            self.headers_text.insert(tk.END, "\n")
        
        if headers_data.get('missing_headers'):
            self.headers_text.insert(tk.END, "❌ Missing Security Headers:\n")
            for header in headers_data['missing_headers']:
                self.headers_text.insert(tk.END, f"• {header}\n")
            self.headers_text.insert(tk.END, "\n")
        
        if headers_data.get('recommendations'):
            self.headers_text.insert(tk.END, "Recommendations:\n")
            for rec in headers_data['recommendations']:
                self.headers_text.insert(tk.END, f"• {rec}\n")
    
    def display_raw_json(self, report):
        """Display raw JSON report"""
        self.raw_text.delete(1.0, tk.END)
        json_str = json.dumps(report, indent=2, ensure_ascii=False)
        self.raw_text.insert(tk.END, json_str)
    
    def stop_scan(self):
        """Stop the current scan"""
        self.scanning = False
        self.update_progress(0, "Scan stopped by user")
        self.scan_finished()
    
    def scan_finished(self):
        """Clean up after scan completion"""
        self.scanning = False
        self.scan_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
    
    def scan_error(self, error_msg):
        """Handle scan errors"""
        messagebox.showerror("Scan Error", f"An error occurred during scanning:\n{error_msg}")
        self.update_progress(0, "Scan failed")
    
    def export_results(self):
        """Export scan results to JSON file"""
        if not self.current_report:
            messagebox.showwarning("No Results", "No scan results to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Save scan results"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    json.dump(self.current_report, f, indent=2, ensure_ascii=False)
                messagebox.showinfo("Export Successful", f"Results saved to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to save file:\n{str(e)}")
    
    def clear_results(self):
        """Clear all results from the interface"""
        for text_widget in [self.summary_text, self.xxe_text, self.xmlrpc_text, 
                           self.headers_text, self.raw_text]:
            text_widget.delete(1.0, tk.END)
        
        self.progress_var.set(0)
        self.progress_label.config(text="Ready to scan")
        self.status_var.set("Ready")
        self.export_button.config(state=tk.DISABLED)
        self.current_report = None

def main():
    """Main function to run the GUI"""
    root = tk.Tk()
    app = ModernSecurityScannerGUI(root)
    
    # Handle window closing
    def on_closing():
        if app.scanning:
            if messagebox.askokcancel("Quit", "A scan is in progress. Do you want to quit?"):
                app.scanning = False
                root.destroy()
        else:
            root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    root.mainloop()

if __name__ == "__main__":
    main()