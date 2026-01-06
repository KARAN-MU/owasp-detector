#!/usr/bin/env python3
"""
OWASP Injection Detector - Syntax + Semantic Analysis
"""

import re
import ast
import sys
import os

class SyntaxMatcher:
    def scan(self, code):
        findings = []
        lines = code.split('\n')
        
        sql_patterns = [
            (r"(?i)select\s.*from", "SQL_SELECT"),
            (r"(?i)union\s+select", "SQL_UNION"),
        ]
        
        danger_patterns = [
            (r"eval\s*\(", "EVAL"),
            (r"exec\s*\(", "EXEC"),
            (r"system\s*\(", "SYSTEM"),
        ]
        
        for i, line in enumerate(lines, 1):
            for pattern, vuln_type in sql_patterns:
                if re.search(pattern, line):
                    findings.append({
                        'type': 'SYNTAX', 'issue': vuln_type, 'line': i,
                        'code': line.strip(), 'confidence': 'LOW'
                    })
            
            for pattern, vuln_type in danger_patterns:
                if re.search(pattern, line):
                    findings.append({
                        'type': 'SYNTAX', 'issue': vuln_type, 'line': i,
                        'code': line.strip(), 'confidence': 'MEDIUM'
                    })
        
        return findings

class SemanticAnalyzer:
    def scan(self, code):
        findings = []
        try:
            tree = ast.parse(code)
        except:
            return findings
        
        input_vars = self._find_inputs(tree)
        danger_calls = self._find_dangers(tree)
        
        for call in danger_calls:
            for inp in input_vars:
                if inp['line'] < call['line']:
                    findings.append({
                        'type': 'SEMANTIC',
                        'issue': call['type'] + '_INJECTION',
                        'line': call['line'], 'code': call['name'],
                        'confidence': 'HIGH',
                        'data_flow': f"{inp['var']}:{inp['line']} → {call['name']}:{call['line']}",
                        'message': f"User input '{inp['var']}' may reach {call['type'].lower()} execution"
                    })
        
        return findings
    
    def _find_inputs(self, tree):
        inputs = []
        class InputFinder(ast.NodeVisitor):
            def visit_Assign(self, node):
                if isinstance(node.value, ast.Call):
                    if isinstance(node.value.func, ast.Name):
                        if node.value.func.id == 'input':
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    inputs.append({'var': target.id, 'line': node.lineno})
                self.generic_visit(node)
        InputFinder().visit(tree)
        return inputs
    
    def _find_dangers(self, tree):
        dangers = []
        class DangerFinder(ast.NodeVisitor):
            def visit_Call(self, node):
                func_name = self._get_name(node.func)
                if 'execute' in func_name:
                    dangers.append({'name': func_name, 'type': 'SQL', 'line': node.lineno})
                elif 'system' in func_name or 'popen' in func_name:
                    dangers.append({'name': func_name, 'type': 'COMMAND', 'line': node.lineno})
                elif 'eval' in func_name or 'exec' in func_name:
                    dangers.append({'name': func_name, 'type': 'CODE', 'line': node.lineno})
                self.generic_visit(node)
            def _get_name(self, node):
                if isinstance(node, ast.Name):
                    return node.id
                elif isinstance(node, ast.Attribute):
                    return node.attr
                return ''
        DangerFinder().visit(tree)
        return dangers

class OWASPDetector:
    def __init__(self):
        self.syntax = SyntaxMatcher()
        self.semantic = SemanticAnalyzer()
    
    def analyze(self, code):
        return self.syntax.scan(code) + self.semantic.scan(code)

def scan_file(filename):
    with open(filename, 'r') as f:
        code = f.read()
    detector = OWASPDetector()
    results = detector.analyze(code)
    for r in results:
        r['file'] = filename
    return results

def scan_directory(directory):
    all_results = []
    for root, dirs, files in os.walk(directory):
        for file in files:
            if file.endswith('.py'):
                filepath = os.path.join(root, file)
                all_results.extend(scan_file(filepath))
    return all_results

def print_results(results):
    if not results:
        print("✅ No vulnerabilities found")
        return
    
    syntax = [r for r in results if r['type'] == 'SYNTAX']
    semantic = [r for r in results if r['type'] == 'SEMANTIC']
    
    if syntax:
        print("\n🔍 SYNTAX ANALYSIS (Pattern Matching):")
        for r in syntax:
            print(f"  Line {r['line']}: [{r['issue']}] {r['code'][:40]}...")
            print(f"    Confidence: {r['confidence']}")
    
    if semantic:
        print("\n🧠 SEMANTIC ANALYSIS (Understanding):")
        for r in semantic:
            print(f"  Line {r['line']}: [{r['issue']}]")
            print(f"    {r['message']}")
            print(f"    Data Flow: {r['data_flow']}")
            print(f"    Confidence: {r['confidence']}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scanner.py <file_or_directory>")
        print("Example: python scanner.py test.py")
        print("Example: python scanner.py ./project")
        sys.exit(1)
    
    target = sys.argv[1]
    if not os.path.exists(target):
        print(f"Error: {target} not found")
        sys.exit(1)
    
    print(f"🔍 Scanning: {target}")
    
    if os.path.isfile(target):
        results = scan_file(target)
    else:
        results = scan_directory(target)
    
    print_results(results)
    
    syntax_count = len([r for r in results if r['type'] == 'SYNTAX'])
    semantic_count = len([r for r in results if r['type'] == 'SEMANTIC'])
    print(f"\n{'='*60}")
    print(f"📊 SUMMARY: {syntax_count + semantic_count} findings")
    print(f"  Syntax: {syntax_count} (pattern matching)")
    print(f"  Semantic: {semantic_count} (data flow understanding)")
    print(f"{'='*60}")