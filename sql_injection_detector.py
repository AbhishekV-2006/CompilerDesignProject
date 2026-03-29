from typing import List, Dict
from lexer import Lexer
from parser import Parser
from symbol_table import SymbolTable
from taint_analysis import TaintAnalyzer
from ast_nodes import Program
import sys


class SQLInjectionDetector:
    def __init__(self, source_code: str, filename: str = "<input>"):
        self.source_code = source_code
        self.filename = filename
        self.tokens = []
        self.ast: Program = None
        self.symbol_table = SymbolTable()
        self.taint_analyzer = TaintAnalyzer(self.symbol_table)
        self.errors = []
        self.warnings = []
    
    def compile(self) -> bool:
        try:
            # Phase 1: Lexical Analysis
            print("PHASE 1: LEXICAL ANALYSIS")
            
            self.tokens = self.lexical_analysis()
            print(f"✓ Generated {len(self.tokens)} tokens")
            
            # Phase 2: Syntax Analysis (Parsing)
            print("\n")
            print("PHASE 2: SYNTAX ANALYSIS (PARSING)")
            self.ast = self.syntax_analysis()
            print(f"✓ Built Abstract Syntax Tree with {len(self.ast.functions)} function(s)")
            
            # Phase 3: Semantic Analysis with Taint Tracking
            print("\n")
            print("PHASE 3: SEMANTIC ANALYSIS & TAINT TRACKING")
            self.semantic_analysis()
            print("✓ Completed taint analysis")
            
            # Phase 4: Vulnerability Detection
            print("\n")
            print("PHASE 4: VULNERABILITY DETECTION")
            vulnerabilities = self.taint_analyzer.get_vulnerabilities()
            
            if vulnerabilities:
                print(f"FOUND {len(vulnerabilities)} SQL INJECTION VULNERABILITY(IES)")
                self.report_vulnerabilities(vulnerabilities)
                return False
            else:
                print("NO SQL INJECTION VULNERABILITIES DETECTED")
                self.report_tainted_variables()
                return True
        
        except SyntaxError as e:
            self.errors.append(str(e))
            print(f"\n SYNTAX ERROR: {e}")
            return False
        
        except Exception as e:
            self.errors.append(str(e))
            print(f"\n COMPILATION ERROR: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def lexical_analysis(self) -> List:
        lexer = Lexer()
        tokens = lexer.tokenize(self.source_code)
        
        # Print first few tokens for debugging
        print("\nFirst 20 tokens:")
        for i, token in enumerate(tokens[:20]):
            print(f"  {token}")
        if len(tokens) > 20:
            print(f"  ... ({len(tokens) - 20} more tokens)")
        
        return tokens
    
    def syntax_analysis(self) -> Program:
        parser = Parser()
        ast = parser.parse(self.source_code)
        
        # Print AST summary
        print("\nAST Structure:")
        for func in ast.functions:
            print(f"  Function: {func.name}")
            print(f"    Parameters: {[p.name for p in func.parameters]}")
            print(f"    Statements: {len(func.body)}")
        
        return ast
    
    def semantic_analysis(self) -> None:

        print("\nPerforming taint analysis...")
        self.taint_analyzer.analyze_program(self.ast)
        
        # Show tainted variables
        tainted_vars = self.taint_analyzer.get_tainted_variables()
        if tainted_vars:
            print(f"\nTracked {len(tainted_vars)} tainted variable(s):")
            for name, symbol in tainted_vars.items():
                sources = ', '.join(symbol.taint_sources) if symbol.taint_sources else 'unknown'
                print(f"  - {name}: {symbol.var_type} (from: {sources})")
    
    def report_vulnerabilities(self, vulnerabilities: List[Dict]) -> None:
        print("\n")
        print("SECURITY VULNERABILITIES DETECTED")
        
        for i, vuln in enumerate(vulnerabilities, 1):
            print(f"\n[{i}] {vuln['type']} - {vuln['severity']}")
            print(f"    Location: {self.filename}:{vuln['line']}:{vuln['column']}")
            print(f"    Function: {vuln['function']}()")
            print(f"    Taint Source: {vuln['taint_source']}")
            print(f"    Message: {vuln['message']}")
            print(f"    Description: {vuln['description']}")
            
            # Show code context
            lines = self.source_code.split('\n')
            if 0 <= vuln['line'] - 1 < len(lines):
                print(f"\n    Code:")
                # Show line with context
                start = max(0, vuln['line'] - 2)
                end = min(len(lines), vuln['line'] + 1)
                for line_num in range(start, end):
                    marker = ">>>" if line_num == vuln['line'] - 1 else "   "
                    print(f"    {marker} {line_num + 1:4d} | {lines[line_num]}")
            
            print(f"\n    Recommendation:")
            print(f"    - Use parameterized queries or prepared statements")
            print(f"    - Sanitize user input with sanitize() or escape_sql()")
            print(f"    - Never concatenate user input directly into SQL queries")
    
    def report_tainted_variables(self) -> None:
        tainted_vars = self.taint_analyzer.get_tainted_variables()
        
        if tainted_vars:
            print(f"\nℹ  Note: {len(tainted_vars)} tainted variable(s) detected")
            print("   (but not used in SQL execution):")
            for name, symbol in tainted_vars.items():
                sources = ', '.join(symbol.taint_sources) if symbol.taint_sources else 'unknown'
                print(f"   - {name} (from: {sources})")
            print("\n   These variables contain untrusted input.")
            print("   Ensure they are sanitized before use in sensitive operations.")
    
    def get_report(self) -> Dict:
        return {
            'filename': self.filename,
            'tokens': len(self.tokens),
            'functions': len(self.ast.functions) if self.ast else 0,
            'vulnerabilities': self.taint_analyzer.get_vulnerabilities(),
            'tainted_variables': len(self.taint_analyzer.get_tainted_variables()),
            'errors': self.errors,
            'warnings': self.warnings
        }


def analyze_file(filepath: str) -> bool:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            source_code = f.read()
        
        print(f"\nAnalyzing: {filepath}")
        print("=" * 60)
        
        detector = SQLInjectionDetector(source_code, filepath)
        return detector.compile()
    
    except FileNotFoundError:
        print(f"Error: File '{filepath}' not found")
        return False
    except Exception as e:
        print(f"Error analyzing file: {e}")
        return False


def analyze_code(source_code: str, filename: str = "<input>") -> bool:
    detector = SQLInjectionDetector(source_code, filename)
    return detector.compile()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        # Analyze file from command line
        filepath = sys.argv[1]
        success = analyze_file(filepath)
        sys.exit(0 if success else 1)
    else:
        print("SQL Injection Detection Compiler")
