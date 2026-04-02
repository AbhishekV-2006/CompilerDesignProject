# C++ SQL Injection Detection Compiler & Simulator

Detects SQL injection vulnerabilities in C++-style code using static taint analysis and runtime simulation.

## Setup

Requirements:
- Python 3.8+
- pip

Install dependency:

```bash
pip install ply
```

Optional virtual environment:

```bash
python -m venv .venv
```

## Run

GUI:

```bash
python gui.py
```

CLI (single file):

```bash
python main.py test_cases/vulnerable1.txt
```

CLI (all test files):

```bash
python main.py test_cases/
```

Consolidated showcase:

```bash
python main.py test_cases/vulnerable_showcase.txt
```

## Quick Check

```bash
python main.py test_cases/safe1.txt
python main.py test_cases/vulnerable1.txt
```

Expected: safe sample reports SAFE, vulnerable sample reports VULNERABLE.

For broader payload classification, run:

```bash
python sanitizer.py
```

## File Overview

- `README.md`: Project documentation, setup steps, and usage examples.
- `ast_nodes.py`: Defines AST node classes used by the parser and interpreter.
- `gui.py`: Tkinter-based desktop interface for editing, analysis, and simulation.
- `interpreter.py`: Executes parsed AST instructions for dynamic runtime simulation.
- `lexer.py`: Tokenizes C++-style source input into parser-ready tokens.
- `main.py`: Command-line entry point for single-file and batch analysis.
- `parser.py`: Converts token stream into an abstract syntax tree.
- `sanitizer.py`: Contains checks and helper logic for suspicious SQL input patterns.
- `sql_injection_detector.py`: Coordinates static analysis and vulnerability reporting.
- `symbol_table.py`: Stores variable/function symbol metadata across analysis phases.
- `taint_analysis.py`: Tracks tainted data flow from untrusted sources to SQL sinks.
- `taint_flow_logger.py`: Logs taint propagation events for debugging and traceability.
- `test_runtime.py`: Standalone runtime test script for parser/interpreter behavior.

### Test Cases

- `test_cases/demo_mixed.txt`: Mixed sample containing both safe and risky constructs.
- `test_cases/safe1.txt`: Safe input example used to validate non-vulnerable flow.
- `test_cases/safe2.txt`: Additional safe case for baseline analysis checks.
- `test_cases/safe3.txt`: Safe scenario with alternate code structure.
- `test_cases/safe4.txt`: Safe scenario to verify consistent clean detection.
- `test_cases/vulnerable1.txt`: Vulnerable example expected to trigger SQLi warnings.
- `test_cases/vulnerable2.txt`: Additional vulnerable case with different taint path.
- `test_cases/vulnerable3.txt`: Vulnerable sample for broader pattern coverage.
- `test_cases/vulnerable4.txt`: Vulnerable sample for repeated regression validation.
- `test_cases/vulnerable_showcase.txt`: Consolidated multi-case sample covering most vulnerable flows in one file.
