#!/usr/bin/env python3
"""
Security Assessment Tool
A legitimate security scanning tool for authorized testing environments
"""
import openpyxl
import requests
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse, parse_qs
import re
import json
import time
from typing import List, Dict, Optional
import argparse
import logging
# Removed unused import for RobotFileParser

class SecurityScanner:
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Security-Scanner/1.0 (Authorized Testing)'
        })
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)

    def check_xxe_patterns(self, endpoint: str) -> Dict:
        results = {
            'endpoint': endpoint,
            'xxe_indicators': [],
            'vulnerability_level': 'low',
            'technical_details': {},
            'recommendations': []
        }
        xml_endpoints = self._discover_xml_endpoints()
        for xml_endpoint in xml_endpoints:
            try:
                headers = {'Content-Type': 'application/xml'}
                response = self.session.post(xml_endpoint, 
                                             data='<?xml version="1.0"?><test>data</test>',
                                             headers=headers, timeout=self.timeout)
                if response.status_code not in [404, 405, 415]:
                    results['xxe_indicators'].append(f'XML processing detected at {xml_endpoint}')
                    results['vulnerability_level'] = 'medium'
                xml_error_patterns = [
                    r'XML parsing error',
                    r'libxml2 error',
                    r'xerces.*exception',
                    r'msxml.*error',
                    r'SAXParseException',
                    r'DOMException',
                    r'XMLSyntaxError',
                    r'Entity.*not defined',
                    r'External entity.*',
                    r'DOCTYPE.*not allowed'
                ]
                for pattern in xml_error_patterns:
                    if re.search(pattern, response.text, re.IGNORECASE):
                        results['xxe_indicators'].append(f'XML parser error pattern: {pattern}')
                        results['vulnerability_level'] = 'high'
                baseline_time = self._measure_response_time(xml_endpoint, '<?xml version="1.0"?><test>normal</test>')
                entity_xml = '''<?xml version="1.0"?>
                <!DOCTYPE test [<!ENTITY internal "test">]>
                <test>&internal;</test>'''
                entity_time = self._measure_response_time(xml_endpoint, entity_xml)
                if entity_time - baseline_time > 0.5:
                    results['xxe_indicators'].append('Entity processing delay detected')
                    results['technical_details']['timing_difference'] = f'{entity_time - baseline_time:.2f}s'
            except requests.RequestException as e:
                self.logger.debug(f"XML test failed for {xml_endpoint}: {e}")
        tech_stack = self._analyze_technology_stack(endpoint)
        vulnerable_xml_libs = ['libxml2', 'xerces-c', 'msxml', 'system.xml', 'jaxp']
        for lib in vulnerable_xml_libs:
            if lib in tech_stack:
                results['xxe_indicators'].append(f'Potentially vulnerable XML library: {lib}')
                results['technical_details']['detected_libraries'] = tech_stack
        if results['xxe_indicators']:
            results['recommendations'] = [
                'Disable XML external entity processing (XXE)',
                'Use secure XML parsers with entity resolution disabled',
                'Implement XML input validation and sanitization',
                'Consider switching to JSON for data exchange',
                'Use allowlists for permitted XML elements/attributes',
                'Enable XML schema validation'
            ]
        return results

    def check_xmlrpc_endpoints(self) -> List[Dict]:
        xmlrpc_paths = [
            '/xmlrpc.php', '/wp/xmlrpc.php', '/wordpress/xmlrpc.php',
            '/blog/xmlrpc.php', '/xmlrpc', '/rpc', '/api/xmlrpc',
            '/xmlrpc/xmlrpc.php', '/cms/xmlrpc.php', '/site/xmlrpc.php',
            '/web/xmlrpc.php', '/rpc/xmlrpc', '/api/rpc', '/xmlrpc.py',
            '/xmlrpc.jsp', '/xmlrpc.asp', '/xmlrpc.aspx'
        ]
        found_endpoints = []
        for path in xmlrpc_paths:
            url = urljoin(self.target_url, path)
            endpoint_info = self._analyze_xmlrpc_endpoint(url)
            if endpoint_info:
                found_endpoints.append(endpoint_info)
        discovered_paths = self._discover_xmlrpc_from_files()
        for path in discovered_paths:
            url = urljoin(self.target_url, path)
            endpoint_info = self._analyze_xmlrpc_endpoint(url)
            if endpoint_info and url not in [ep['url'] for ep in found_endpoints]:
                found_endpoints.append(endpoint_info)
        return found_endpoints

    def _analyze_xmlrpc_endpoint(self, url: str) -> Optional[Dict]:
        try:
            get_response = self.session.get(url, timeout=self.timeout)
            if get_response.status_code != 200:
                return None
            content = get_response.text.lower()
            indicators = []
            vulnerability_score = 0
            xmlrpc_signatures = [
                'xml-rpc server accepts post requests only',
                'xmlrpc server accepts post requests only',
                'xml rpc server',
                'xmlrpc',
                'methodcall',
                'methodresponse'
            ]
            for signature in xmlrpc_signatures:
                if signature in content:
                    indicators.append(f'XML-RPC signature: {signature}')
                    vulnerability_score += 1
            if not indicators:
                return None
            xmlrpc_test_call = '''<?xml version="1.0"?>
            <methodCall>
                <methodName>system.listMethods</methodName>
            </methodCall>'''
            try:
                post_response = self.session.post(
                    url, 
                    data=xmlrpc_test_call,
                    headers={'Content-Type': 'text/xml'},
                    timeout=self.timeout
                )
                if post_response.status_code == 200:
                    indicators.append('XML-RPC accepts POST requests')
                    vulnerability_score += 2
                    if 'methodresponse' in post_response.text.lower():
                        indicators.append('Method enumeration possible')
                        vulnerability_score += 3
                    vulnerable_methods = [
                        'system.multicall',
                        'pingback.ping',
                        'wp.getUsersBlogs',
                        'wp.getUsers',
                        'metaWeblog.getUsersBlogs'
                    ]
                    for method in vulnerable_methods:
                        if method.lower() in post_response.text.lower():
                            indicators.append(f'Vulnerable method available: {method}')
                            vulnerability_score += 2
            except requests.RequestException:
                pass
            rate_limit_result = self._test_xmlrpc_rate_limiting(url)
            if rate_limit_result:
                indicators.extend(rate_limit_result['indicators'])
                vulnerability_score += rate_limit_result['score']
            if vulnerability_score >= 8:
                risk_level = 'critical'
            elif vulnerability_score >= 5:
                risk_level = 'high'
            elif vulnerability_score >= 3:
                risk_level = 'medium'
            else:
                risk_level = 'low'
            return {
                'url': url,
                'status_code': get_response.status_code,
                'indicators': indicators,
                'vulnerability_score': vulnerability_score,
                'risk_level': risk_level,
                'security_recommendations': [
                    'Disable XML-RPC if not required',
                    'Implement strong rate limiting (max 5 requests/minute)',
                    'Use IP-based access restrictions',
                    'Enable XML-RPC authentication filtering',
                    'Monitor for brute force attacks',
                    'Keep CMS software updated',
                    'Disable dangerous methods (system.multicall, pingback.ping)',
                    'Implement Web Application Firewall rules'
                ]
            }
        except requests.RequestException as e:
            self.logger.debug(f"XML-RPC analysis failed for {url}: {e}")
            return None

    def security_headers_check(self) -> Dict:
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            headers = response.headers
            security_headers = {
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': ['DENY', 'SAMEORIGIN'],
                'X-XSS-Protection': '1; mode=block',
                'Strict-Transport-Security': 'max-age',
                'Content-Security-Policy': 'default-src',
                'Referrer-Policy': 'strict-origin'
            }
            results = {
                'present_headers': {},
                'missing_headers': [],
                'recommendations': []
            }
            for header, expected in security_headers.items():
                header_value = headers.get(header)
                if header_value:
                    results['present_headers'][header] = header_value
                else:
                    results['missing_headers'].append(header)
            if results['missing_headers']:
                results['recommendations'] = [
                    'Implement missing security headers',
                    'Review Content Security Policy',
                    'Enable HTTPS with HSTS',
                    'Configure proper frame options'
                ]
            return results
        except requests.RequestException as e:
            self.logger.error(f"Failed to check security headers: {e}")
            return {}

    def generate_report(self) -> Dict:
        report = {
            'target': self.target_url,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'findings': {}
        }
        self.logger.info("Checking for XXE vulnerabilities...")
        xxe_results = self.check_xxe_patterns(self.target_url)
        if xxe_results['xxe_indicators']:
            report['findings']['xxe'] = xxe_results
        self.logger.info("Scanning for XML-RPC endpoints...")
        xmlrpc_results = self.check_xmlrpc_endpoints()
        if xmlrpc_results:
            report['findings']['xmlrpc'] = xmlrpc_results
        self.logger.info("Checking security headers...")
        headers_results = self.security_headers_check()
        if headers_results:
            report['findings']['security_headers'] = headers_results
        return report

    def _discover_xml_endpoints(self) -> List[str]:
        endpoints = [self.target_url]
        common_xml_paths = ['/api', '/soap', '/webservice', '/ws', '/xml', '/feed', '/rss']
        for path in common_xml_paths:
            endpoints.append(urljoin(self.target_url, path))
        return endpoints

    def _measure_response_time(self, url: str, data: str) -> float:
        try:
            start_time = time.time()
            self.session.post(url, data=data, headers={'Content-Type': 'application/xml'}, timeout=self.timeout)
            return time.time() - start_time
        except requests.RequestException:
            return 0.0

    def _analyze_technology_stack(self, endpoint: str) -> List[str]:
        tech_indicators = []
        try:
            response = self.session.get(endpoint, timeout=self.timeout)
            tech_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-Technology']
            for header in tech_headers:
                if header in response.headers:
                    tech_indicators.append(response.headers[header].lower())
            content = response.text.lower()
            tech_patterns = ['libxml2', 'xerces', 'msxml', 'jaxp', 'dom4j', 'saxon']
            for pattern in tech_patterns:
                if pattern in content:
                    tech_indicators.append(pattern)
        except requests.RequestException:
            pass
        return tech_indicators

    def _discover_xmlrpc_from_files(self) -> List[str]:
        paths = []
        try:
            robots_url = urljoin(self.target_url, '/robots.txt')
            response = self.session.get(robots_url, timeout=self.timeout)
            if response.status_code == 200:
                for line in response.text.split('\n'):
                    if 'xmlrpc' in line.lower():
                        match = re.search(r'[:\s]+(/.+)', line)
                        if match:
                            paths.append(match.group(1))
        except requests.RequestException:
            pass
        return paths

    def _test_xmlrpc_rate_limiting(self, url: str) -> Optional[Dict]:
        test_call = '''<?xml version="1.0"?>
        <methodCall>
            <methodName>system.listMethods</methodName>
        </methodCall>'''
        try:
            responses = []
            for i in range(5):
                response = self.session.post(
                    url,
                    data=test_call,
                    headers={'Content-Type': 'text/xml'},
                    timeout=self.timeout
                )
                responses.append(response.status_code)
            if all(status == 200 for status in responses):
                return {
                    'indicators': ['No rate limiting detected'],
                    'score': 3
                }
            elif any(status == 429 for status in responses):
                return {
                    'indicators': ['Rate limiting implemented'],
                    'score': -1
                }
        except requests.RequestException:
            pass
        return None

def main():
    parser = argparse.ArgumentParser(description='Security Assessment Tool')
    parser.add_argument('url', help='Target URL to scan')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout in seconds')
    parser.add_argument('--output', '-o', help='Output file for results (JSON format)')
    args = parser.parse_args()
    parsed_url = urlparse(args.url)
    if not parsed_url.scheme or not parsed_url.netloc:
        print("Error: Please provide a valid URL (e.g., https://example.com)")
        return
    print(f"Starting security assessment of: {args.url}")
    print("Note: This tool is for authorized testing only!")
    scanner = SecurityScanner(args.url, args.timeout)
    report = scanner.generate_report()
    if report['findings']:
        print("\n=== SECURITY ASSESSMENT RESULTS ===")
        print(json.dumps(report, indent=2))
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\nResults saved to: {args.output}")
    else:
        print("\nNo security issues detected.")

if __name__ == "__main__":
    main()