import re
from typing import Dict, Any

class SQLInjectionSanitizer:
    """
    Sanitizer module designed to detect, classify, and eventually sanitize
    common SQL injection payloads and a small set of adjacent injection patterns in raw strings.
    """
    
    # Common SQL Injection attack patterns and signatures
    SQLI_PATTERNS = {
        'Tautology (Always True)': r"(\b(?:\d+|'.*?'|\".*?\")\s*=\s*(?:\d+|'.*?'|\".*?\")\b)|(\bOR\b\s+['\"]?[A-Za-z0-9_]+['\"]?\s*=\s*['\"]?[A-Za-z0-9_]+['\"]?)",
        'Union Based': r"(?i)\bUNION\b\s+(?:ALL\s+)?\bSELECT\b",
        'Comment Injection': r"(--)|(/\*.*?\*/)|(#\s)",
        'Boolean Inference / Blind': r"(?i)\bAND\b\s+.*?=\s*.*?",
        'Time Based / Heavy Queries': r"(?i)\b(?:SLEEP|WAITFOR\s+DELAY|BENCHMARK|PG_SLEEP)\b\s*\(",
        'Stacked Queries / Statement Chaining': r"(?i);.*\b(?:DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|CREATE)\b",
        'System Commands / Execution': r"(?i)\b(?:xp_cmdshell|exec|execute|sp_executesql)\b",
        'Database Schema / Meta queries': r"(?i)\b(?:information_schema|sysobjects|syscolumns|pg_tables)\b",
        'Destructive Statements': r"(?i)\b(?:DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM|UPDATE\s+.*?SET)\b",
        'NoSQL Operator Injection': r"(?i)\$(?:ne|gt|gte|lt|lte|in|nin|or|and|where)\b",
        'Shell Metacharacter Injection': r"(?i)(?:;|\|\||&&)\s*(?:cat|curl|wget|bash|sh|powershell|cmd|nc)\b",
        'Path Traversal': r"(?:\.\./|\.\.\\)+"
    }

    def __init__(self):
        # Compile the regex patterns for performance
        self.compiled_patterns = {
            name: re.compile(pattern) 
            for name, pattern in self.SQLI_PATTERNS.items()
        }

    def analyze_input(self, user_input: str) -> Dict[str, Any]:
        """
        Analyzes a given string input against known SQL injection signatures.
        Returns a dictionary detailing vulnerabilities.
        """
        report = {
            'is_vulnerable': False,
            'original_input': user_input,
            'violations': [],
            'sanitized_input': user_input
        }
        
        if not isinstance(user_input, str) or not user_input.strip():
            return report

        for name, pattern in self.compiled_patterns.items():
            matches = pattern.findall(user_input)
            if matches:
                report['is_vulnerable'] = True
                report['violations'].append({
                    'type': name,
                    'matches': matches
                })
        
        if report['is_vulnerable']:
            # A basic strict sanitization could just strip the malicious input
            # or in a real world escaping it using proper parameterization.
            # Here we provide a heavily stripped version for demonstration.
            sanitized = user_input
            for name, pattern in self.compiled_patterns.items():
                sanitized = pattern.sub("[REDACTED]", sanitized)
            report['sanitized_input'] = sanitized
            
        return report

def sanitize(user_input: str) -> Dict[str, Any]:
    """
    Convenience function to compare given input with typical SQL injection 
    queries and report on its vulnerability.
    """
    sanitizer = SQLInjectionSanitizer()
    return sanitizer.analyze_input(user_input)

if __name__ == "__main__":
    # Test cases
    test_inputs = [
        "admin' OR '1'='1",
        "john_doe",
        "1; DROP TABLE users--",
        "SELECT * FROM products WHERE id = 1 UNION SELECT password FROM users",
        "'; EXEC xp_cmdshell('dir') --",
        "../../../../etc/passwd",
        '{"$ne": null}'
    ]
    
    print("SQL Injection Sanitizer Test Run\n" + "="*40)
    for test in test_inputs:
        result = sanitize(test)
        print(f"\nInput: {test}")
        if result['is_vulnerable']:
            print(f"Status: VULNERABLE")
            for violation in result['violations']:
                print(f"  - Pattern Matched: {violation['type']}")
            print(f"  - Sanitized Output: {result['sanitized_input']}")
        else:
            print("Status: SAFE")
