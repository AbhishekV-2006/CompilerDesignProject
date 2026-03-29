import sys
import os
from typing import List, Dict
from sql_injection_detector import SQLInjectionDetector

def print_detailed_report(detector: SQLInjectionDetector, filepath: str) -> None:
    """Print detailed analysis report."""
    print("\n\n")
    print("║" + " " * 15 + "SQL INJECTION DETECTION REPORT" + " " * 23 + "║")
    
    print(f"\nFile: {filepath}")
    
    # Get analysis results
    report = detector.get_report()
    vulnerabilities = report['vulnerabilities']
    tainted_vars_count = report['tainted_variables']
    
    # Summary
    print("\n")
    print("SUMMARY")
    print("─" * 70)
    
    print(f"Total Functions:       {report['functions']}")
    print(f"Total Tokens:          {report['tokens']}")
    print(f"Tainted Variables:     {tainted_vars_count}")
    print(f"Vulnerabilities Found: {len(vulnerabilities)}")
    
    safety_status = "✓ SAFE" if len(vulnerabilities) == 0 else "✗ VULNERABLE"
    print(f"\nSecurity Status: {safety_status}")
    
    # Detailed vulnerability report
    if vulnerabilities:
        print("\n")
        print("VULNERABILITY DETAILS")
        print("─" * 70)
        
        for i, vuln in enumerate(vulnerabilities, 1):
            print(f"\n[Vulnerability #{i}]")
            print(f"  Type:        {vuln['type']}")
            print(f"  Severity:    {vuln['severity']}")
            print(f"  Location:    Line {vuln['line']}, Column {vuln['column']}")
            print(f"  Function:    {vuln['function']}")
            print(f"  Taint Source: {vuln['taint_source']}")
            print(f"  Message:     {vuln['message']}")
            print(f"  Description: {vuln['description']}")
    
    # Tainted variables report
    if detector.taint_analyzer:
        tainted_vars = detector.taint_analyzer.get_tainted_variables()
        if tainted_vars:
            print("\n")
            print("TAINTED VARIABLES")
            print("─" * 70)
            
            for name, symbol in tainted_vars.items():
                sources = ", ".join(symbol.taint_sources) if symbol.taint_sources else "unknown"
                print(f"  • {name} ({symbol.var_type}) - tainted from: {sources}")
    
    # Symbol table
    if detector.symbol_table:
        print("SYMBOL TABLE")
        
        try:
            detector.symbol_table.print_table()
        except Exception:
            print("  (Symbol table not available)")
    
    print("\n")
    print("END OF REPORT")
    print( "\n")


def analyze_single_file(filepath: str, verbose: bool = True) -> Dict:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            source_code = f.read()
        
        detector = SQLInjectionDetector(source_code, filepath)
        
        try:
            success = detector.compile()
        except Exception as compile_error:
            # If compile crashes, try to get partial report
            success = False
            print(f"\n✗ Compilation error: {compile_error}")
        
        report = detector.get_report()
        result = {
            'success': True,  # We successfully analyzed the file (even if vulnerabilities found)
            'filename': os.path.basename(filepath),
            'filepath': filepath,
            'report': report,
            'vulnerabilities': report['vulnerabilities'],
            'is_safe': len(report['vulnerabilities']) == 0
        }
        
        if verbose:
            try:
                print_detailed_report(detector, filepath)
            except Exception as report_error:
                print(f"\n✗ Error generating report: {report_error}")
        
        return result
    
    except FileNotFoundError:
        return {
            'success': False,
            'filename': os.path.basename(filepath),
            'filepath': filepath,
            'error': f"File '{filepath}' not found",
            'is_safe': False,
            'vulnerabilities': []
        }
    except Exception as e:
        import traceback
        traceback.print_exc()
        return {
            'success': False,
            'filename': os.path.basename(filepath),
            'filepath': filepath,
            'error': f"Error analyzing file: {e}",
            'is_safe': False,
            'vulnerabilities': []
        }


def analyze_directory(directory: str) -> List[Dict]:
    results = []
    
    if not os.path.isdir(directory):
        print(f"Error: '{directory}' is not a directory")
        return results
    
    # Find all .txt files
    test_files = [f for f in os.listdir(directory) if f.endswith('.txt')]
    
    if not test_files:
        print(f"No .txt files found in '{directory}'")
        return results
    
    print("\n")
    print("║" + " " * 15 + "BATCH ANALYSIS - MULTIPLE FILES" + " " * 22 + "║")
    print(f"\nAnalyzing {len(test_files)} file(s) in: {directory}\n")
    
    for filename in sorted(test_files):
        filepath = os.path.join(directory, filename)
       
        print(f"Analyzing: {filename}")
        
        result = analyze_single_file(filepath, verbose=False)
        results.append(result)
        
        # Print brief summary
        if result.get('success'):
            status = "✓ SAFE" if result['is_safe'] else f"✗ VULNERABLE ({len(result['vulnerabilities'])} issue(s))"
            print(f"\nResult: {status}")
        else:
            print(f"\n✗ Error: {result.get('error', 'Unknown error')}")
    
    # Print overall summary
    print("\n\n")
    print("║" + " " * 20 + "BATCH SUMMARY" + " " * 35 + "║")

    total_files = len(results)
    safe_files = sum(1 for r in results if r.get('success') and r.get('is_safe', False))
    vulnerable_files = sum(1 for r in results if r.get('success') and not r.get('is_safe', True))
    error_files = sum(1 for r in results if not r.get('success'))
    
    print(f"Total Files Analyzed:  {total_files}")
    print(f"  ✓ Safe:              {safe_files}")
    print(f"  ✗ Vulnerable:        {vulnerable_files}")
    print(f"  ! Errors:            {error_files}")
    
    if vulnerable_files > 0:
        print("\n" + "─" * 70)
        print("Vulnerable Files:")
        for r in results:
            if r.get('success') and not r.get('is_safe', True):
                vuln_count = len(r.get('vulnerabilities', []))
                print(f"  • {r['filename']} - {vuln_count} vulnerability(ies)")
    
    print("\n" + "═" * 70 + "\n")
    
    return results


def main():
    """Main entry point for command-line usage."""
    print("\n" + "╔" + "═" * 68 + "╗")
    print("║" + " " * 10 + "SQL INJECTION DETECTION COMPILER" + " " * 26 + "║")
    
    if len(sys.argv) < 2:
        print("Usage:")
        print("  Single file:  python main.py <source_file>")
        print("  Directory:    python main.py <directory>")
        print("\nExamples:")
        print("  python main.py test_cases/vulnerable1.txt")
        print("  python main.py test_cases/")
        sys.exit(1)
    
    path = sys.argv[1]
    
    # Check if path is directory or file
    if os.path.isdir(path):
        analyze_directory(path)
    elif os.path.isfile(path):
        analyze_single_file(path, verbose=True)
    else:
        print(f"Error: '{path}' not found")
        sys.exit(1)


if __name__ == "__main__":
    main()
