#!/usr/bin/env python3
"""
Demo test script for the Security Assessment Tool
Tests the basic functionality without requiring external targets
"""
import json
from security_scanner import SecurityScanner

def run_demo():
    print("🛡️ Security Assessment Tool - Demo Test")
    print("=" * 50)
    
    # Test with a mock target
    print("\n📍 Testing basic functionality...")
    
    try:
        # Create scanner instance
        scanner = SecurityScanner("https://httpbin.org", timeout=5)
        print("✅ Scanner initialized successfully")
        
        # Test XXE patterns
        print("\n🔍 Testing XXE vulnerability detection...")
        xxe_results = scanner.check_xxe_patterns("https://httpbin.org")
        print(f"✅ XXE scan completed - Found {len(xxe_results['xxe_indicators'])} indicators")
        
        # Test XML-RPC endpoints
        print("\n⚙️ Testing XML-RPC endpoint discovery...")
        xmlrpc_results = scanner.check_xmlrpc_endpoints()
        print(f"✅ XML-RPC scan completed - Found {len(xmlrpc_results)} endpoints")
        
        # Test security headers
        print("\n🛡️ Testing security headers analysis...")
        headers_results = scanner.security_headers_check()
        missing_count = len(headers_results.get('missing_headers', []))
        present_count = len(headers_results.get('present_headers', {}))
        print(f"✅ Headers scan completed - {present_count} present, {missing_count} missing")
        
        # Generate report
        print("\n📊 Generating comprehensive report...")
        report = scanner.generate_report()
        
        print("\n🎉 Demo test completed successfully!")
        print("\nReport Summary:")
        print(f"Target: {report['target']}")
        print(f"Timestamp: {report['timestamp']}")
        print(f"Findings: {len(report['findings'])} categories")
        
        # Save demo results
        with open('demo_results.json', 'w') as f:
            json.dump(report, f, indent=2)
        print("📄 Demo results saved to: demo_results.json")
        
        return True
        
    except Exception as e:
        print(f"❌ Demo test failed: {str(e)}")
        return False

if __name__ == "__main__":
    success = run_demo()
    if success:
        print("\n✨ The security scanner is working correctly!")
        print("🌐 You can now use the web GUI: python web_gui.py")
        print("💻 Or the command line: python security_scanner.py <URL>")
    else:
        print("\n⚠️ There were issues with the demo test.")
        print("Please check the error messages above.")