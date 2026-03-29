from typing import Set, Dict, List, Optional
from ast_nodes import *
from symbol_table import SymbolTable, TaintStatus, Symbol
from taint_flow_logger import TaintFlowLogger


class TaintAnalyzer:
    
    def __init__(self, symbol_table: SymbolTable):
        self.symbol_table = symbol_table
        self.tainted_expressions: Set[Expression] = set()
        self.vulnerabilities: List[Dict] = []
        self.flow_logger = TaintFlowLogger()
        self.tainted_variables: Dict[str, Symbol] = {}  # Track all tainted vars across scopes
    
    def analyze_program(self, program: Program) -> None:
        """Analyze entire program for taint flow."""
        self.flow_logger.set_scope("global")
        for function in program.functions:
            self.analyze_function(function)
    
    def analyze_function(self, function: FunctionDef) -> None:
        """Analyze a function definition."""
        # Enter function scope
        self.symbol_table.enter_scope(function.name)
        self.flow_logger.set_scope(function.name)
        
        # Add parameters to symbol table
        for param in function.parameters:
            self.symbol_table.define_symbol(
                name=param.name,
                var_type=param.param_type,
                taint_status=TaintStatus.CLEAN,
                defined_at=(param.line, param.column)
            )
        
        # Analyze function body
        for statement in function.body:
            self.analyze_statement(statement)
        
        # Exit function scope
        self.symbol_table.exit_scope()
        self.flow_logger.set_scope("global")
    
    def analyze_statement(self, stmt: Statement) -> None:
        """Analyze a statement for taint propagation."""
        if isinstance(stmt, VariableDecl):
            self.analyze_variable_declaration(stmt)
        
        elif isinstance(stmt, Assignment):
            self.analyze_assignment(stmt)
        
        elif isinstance(stmt, IfStatement):
            self.analyze_if_statement(stmt)
        
        elif isinstance(stmt, WhileStatement):
            self.analyze_while_statement(stmt)
        
        elif isinstance(stmt, ExpressionStatement):
            self.analyze_expression(stmt.expression)
            
        elif isinstance(stmt, CinStatement):
            self.analyze_cin_statement(stmt)
        
        elif isinstance(stmt, ReturnStatement):
            if stmt.value:
                self.analyze_expression(stmt.value)
                
    def analyze_cin_statement(self, cin: CinStatement) -> None:
        symbol = self.symbol_table.lookup_symbol(cin.variable_name)
        if symbol:
            self.symbol_table.update_symbol_taint(cin.variable_name, TaintStatus.TAINTED, 'std::cin')
            self.tainted_variables[cin.variable_name] = symbol
            self.flow_logger.log_taint_introduction(cin.variable_name, 'std::cin', cin.line)
        else:
            symbol = self.symbol_table.define_symbol(
                name=cin.variable_name,
                var_type='unknown',
                taint_status=TaintStatus.TAINTED,
                defined_at=(cin.line, cin.column),
                taint_source='std::cin'
            )
            self.tainted_variables[cin.variable_name] = symbol
            self.flow_logger.log_taint_introduction(cin.variable_name, 'std::cin', cin.line)
    
    def analyze_variable_declaration(self, decl: VariableDecl) -> None:
        taint_status = TaintStatus.CLEAN
        taint_source = None
        
        if decl.initializer:
            taint_info = self.analyze_expression(decl.initializer)
            taint_status = taint_info['status']
            taint_source = taint_info.get('source')
        
        symbol = self.symbol_table.define_symbol(
            name=decl.name,
            var_type=decl.var_type,
            taint_status=taint_status,
            defined_at=(decl.line, decl.column),
            taint_source=taint_source
        )
        
        if taint_status == TaintStatus.TAINTED:
            self.tainted_variables[decl.name] = symbol
            if isinstance(decl.initializer, Identifier):
                self.flow_logger.log_taint_propagation(
                    decl.initializer.name, decl.name, "variable declaration", decl.line)
            elif isinstance(decl.initializer, FunctionCall):
                self.flow_logger.log_taint_introduction(
                    decl.name, taint_source or decl.initializer.function_name, decl.line)
            else:
                self.flow_logger.log_taint_propagation(
                    "expression", decl.name, "binary operation", decl.line)
        elif taint_status == TaintStatus.SANITIZED and isinstance(decl.initializer, FunctionCall):
            self.flow_logger.log_taint_sanitization(
                decl.name, decl.initializer.function_name, decl.line)
    
    def analyze_assignment(self, assign: Assignment) -> None:
        taint_info = self.analyze_expression(assign.value)
        
        # Update or create symbol
        symbol = self.symbol_table.lookup_symbol(assign.target)
        if symbol:
            self.symbol_table.update_symbol_taint(
                assign.target,
                taint_info['status'],
                taint_info.get('source')
            )
            # Update our tracked tainted variables and log
            if taint_info['status'] == TaintStatus.TAINTED:
                self.tainted_variables[assign.target] = symbol
                if isinstance(assign.value, Identifier):
                    self.flow_logger.log_taint_propagation(
                        assign.value.name, assign.target, "assignment", assign.line)
                elif isinstance(assign.value, FunctionCall):
                    if assign.value.is_taint_source():
                        self.flow_logger.log_taint_introduction(
                            assign.target, assign.value.function_name, assign.line)
                else:
                    self.flow_logger.log_taint_propagation(
                        "expression", assign.target, "binary operation", assign.line)
            elif taint_info['status'] == TaintStatus.SANITIZED:
                if isinstance(assign.value, FunctionCall) and assign.value.is_sanitizer():
                    self.flow_logger.log_taint_sanitization(
                        assign.target, assign.value.function_name, assign.line)
                if assign.target in self.tainted_variables:
                    del self.tainted_variables[assign.target]
            elif assign.target in self.tainted_variables:
                # Variable was cleaned
                del self.tainted_variables[assign.target]
        else:
            # Implicit declaration (shouldn't happen with proper code)
            symbol = self.symbol_table.define_symbol(
                name=assign.target,
                var_type='unknown',
                taint_status=taint_info['status'],
                defined_at=(assign.line, assign.column),
                taint_source=taint_info.get('source')
            )
            if taint_info['status'] == TaintStatus.TAINTED:
                self.tainted_variables[assign.target] = symbol
    
    def analyze_if_statement(self, if_stmt: IfStatement) -> None:
        """Analyze if-else statement."""
        # Analyze condition
        self.analyze_expression(if_stmt.condition)
        
        # Analyze then block
        self.symbol_table.enter_scope("if_then")
        for stmt in if_stmt.then_block:
            self.analyze_statement(stmt)
        self.symbol_table.exit_scope()
        
        # Analyze else block
        if if_stmt.else_block:
            self.symbol_table.enter_scope("if_else")
            for stmt in if_stmt.else_block:
                self.analyze_statement(stmt)
            self.symbol_table.exit_scope()
    
    def analyze_while_statement(self, while_stmt: WhileStatement) -> None:
        # Analyze condition
        self.analyze_expression(while_stmt.condition)
        
        # Analyze body
        self.symbol_table.enter_scope("while")
        for stmt in while_stmt.body:
            self.analyze_statement(stmt)
        self.symbol_table.exit_scope()
    
    def analyze_expression(self, expr: Expression) -> Dict:
        if isinstance(expr, Literal):
            # Literals are always clean
            return {'status': TaintStatus.CLEAN, 'source': None}
        
        elif isinstance(expr, Identifier):
            # Look up variable's taint status
            symbol = self.symbol_table.lookup_symbol(expr.name)
            if symbol:
                source = list(symbol.taint_sources)[0] if symbol.taint_sources else None
                return {'status': symbol.taint_status, 'source': source}
            else:
                # Unknown variable - assume clean
                return {'status': TaintStatus.CLEAN, 'source': None}
        
        elif isinstance(expr, BinaryOp):
            return self.analyze_binary_op(expr)
        
        elif isinstance(expr, FunctionCall):
            return self.analyze_function_call(expr)
        
        return {'status': TaintStatus.CLEAN, 'source': None}
    
    def analyze_binary_op(self, binop: BinaryOp) -> Dict:
        left_taint = self.analyze_expression(binop.left)
        right_taint = self.analyze_expression(binop.right)
        
        # String concatenation with tainted data is especially dangerous
        if binop.operator in ['++', '+']:
            if left_taint['status'] == TaintStatus.TAINTED or \
               right_taint['status'] == TaintStatus.TAINTED:
                source = left_taint.get('source') or right_taint.get('source')
                return {'status': TaintStatus.TAINTED, 'source': source}
        
        # For other operations, taint propagates
        if left_taint['status'] == TaintStatus.TAINTED:
            return left_taint
        elif right_taint['status'] == TaintStatus.TAINTED:
            return right_taint
        
        return {'status': TaintStatus.CLEAN, 'source': None}
    
    def analyze_function_call(self, call: FunctionCall) -> Dict:
        # Check if this is a taint source
        if call.is_taint_source():
            return {
                'status': TaintStatus.TAINTED,
                'source': call.function_name
            }
        
        # Check if this is a sanitizer
        if call.is_sanitizer():
            # Analyze arguments
            import sanitizer
            for arg in call.arguments:
                self.analyze_expression(arg)
                if isinstance(arg, Literal) and arg.literal_type == 'string':
                    result = sanitizer.sanitize(arg.value)
                    if result['is_vulnerable']:
                        patterns = [v['type'] for v in result['violations']]
                        self.vulnerabilities.append({
                            'type': 'STATIC_PAYLOAD_DETECTED',
                            'severity': 'HIGH',
                            'line': call.line,
                            'column': call.column,
                            'function': call.function_name,
                            'taint_source': 'Literal String',
                            'message': f"Literal string passed to sanitizer contains SQLi patterns: {', '.join(patterns)}",
                            'description': f"A strong SQL injection signature was detected in the literal string '{arg.value}'"
                        })
            return {'status': TaintStatus.SANITIZED, 'source': None}
        
        # Check if this is SQL execution (potential vulnerability)
        if call.is_sql_execution():
            self.check_sql_injection_vulnerability(call)
            return {'status': TaintStatus.CLEAN, 'source': None}
        
        # Regular function call - check if any arguments are tainted
        for arg in call.arguments:
            arg_taint = self.analyze_expression(arg)
            if arg_taint['status'] == TaintStatus.TAINTED:
                return arg_taint
        
        return {'status': TaintStatus.CLEAN, 'source': None}
    
    def check_sql_injection_vulnerability(self, call: FunctionCall) -> None:
        # Analyze all arguments to SQL function
        for i, arg in enumerate(call.arguments):
            taint_info = self.analyze_expression(arg)
            
            if taint_info['status'] == TaintStatus.TAINTED:
                # VULNERABILITY DETECTED!
                vulnerability = {
                    'type': 'SQL_INJECTION',
                    'severity': 'CRITICAL',
                    'line': call.line,
                    'column': call.column,
                    'function': call.function_name,
                    'taint_source': taint_info.get('source', 'unknown'),
                    'message': f"SQL injection vulnerability: Tainted data from '{taint_info.get('source')}' "
                              f"used in SQL execution at line {call.line}",
                    'description': self.get_vulnerability_description(arg, taint_info)
                }
                self.vulnerabilities.append(vulnerability)
    
    def get_vulnerability_description(self, expr: Expression, taint_info: Dict) -> str:
        """Generate detailed description of vulnerability."""
        if isinstance(expr, Identifier):
            return (f"Variable '{expr.name}' contains untrusted user input from "
                   f"'{taint_info.get('source')}' and is used directly in SQL query.")
        
        elif isinstance(expr, BinaryOp):
            return (f"SQL query constructed using string concatenation with tainted data. "
                   f"This allows attackers to inject malicious SQL code.")
        
        else:
            return "Tainted data used in SQL execution without sanitization."
    
    def get_vulnerabilities(self) -> List[Dict]:
        """Return all detected vulnerabilities."""
        return self.vulnerabilities
    
    def get_tainted_variables(self) -> Dict[str, Symbol]:
        """Get all currently tainted variables (tracked across all scopes during analysis)."""
        return self.tainted_variables
    
    def get_taint_flow_logs(self):
        """Get all taint flow logs."""
        return self.flow_logger.get_logs()
    
    def print_taint_flow_logs(self):
        """Print taint flow logs."""
        self.flow_logger.print_logs()


# Standalone execution mode
if __name__ == "__main__":
    import sys
    from parser import Parser
    
    def run_taint_analysis_standalone(filepath: str):
        
        print("\n" )
        print("TAINT ANALYSIS")
        print("\n" )
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                source_code = f.read()
            
            print(f"Analyzing: {filepath}\n")
            
            # Step 1: Parse
            print("\n" )
            print("Step 1: Parsing source code...")
            print("\n" )
            parser = Parser()
            ast = parser.parse(source_code)
            print(f"[OK] Successfully parsed {len(ast.functions)} function(s)\n")
            
            # Step 2: Initialize symbol table
            print("\n" )
            print("Step 2: Initializing symbol table...")
            print("\n" )
            symbol_table = SymbolTable()
            print("[OK] Symbol table initialized\n")
            
            # Step 3: Run taint analysis
            print("\n" )
            print("Step 3: Performing taint analysis...")
            print("\n" )
            analyzer = TaintAnalyzer(symbol_table)
            analyzer.analyze_program(ast)
            print("[OK] Taint analysis completed\n")
            
            # Display intermediate taint flow logs
            analyzer.print_taint_flow_logs()
            
            # Report results
            print("\n" )
            print("TAINT ANALYSIS RESULTS")
            print("\n" )
            vulnerabilities = analyzer.get_vulnerabilities()
            tainted_vars = analyzer.get_tainted_variables()
            
            # Vulnerability report
            if vulnerabilities:
                print(f"[!] VULNERABILITIES DETECTED: {len(vulnerabilities)}\n" )
                for i, vuln in enumerate(vulnerabilities, 1):
                    print(f"\n[Vulnerability #{i}]")
                    print(f"  Type:         {vuln['type']}")
                    print(f"  Severity:     {vuln['severity']}")
                    print(f"  Location:     Line {vuln['line']}, Column {vuln['column']}")
                    print(f"  Function:     {vuln['function']}")
                    print(f"  Taint Source: {vuln['taint_source']}")
                    print(f"  Message:      {vuln['message']}")
                    print(f"  Description:  {vuln['description']}")
                print("\n" )
            else:
                print("[OK] NO VULNERABILITIES DETECTED\n" )
            
            # Tainted variables report
            if tainted_vars:
                print(f"\nTainted Variables: {len(tainted_vars)}\n" + "-" * 70)
                for name, symbol in tainted_vars.items():
                    sources = ", ".join(symbol.taint_sources) if symbol.taint_sources else "unknown"
                    print(f"  • {name} ({symbol.var_type})")
                    print(f"    Status: {symbol.taint_status.value}")
                    print(f"    Source: {sources}")
                    print(f"    Defined at: Line {symbol.defined_at[0]}")
            else:
                print("\nNo tainted variables found")
            
            # Symbol table report
            print("\n" )
            print("SYMBOL TABLE")
          
            symbol_table.print_table()
            
            # Final summary
            print("\n" )
            print("SUMMARY")
            print("\n" )
            print(f"File:                  {filepath}")
            print(f"Functions analyzed:    {len(ast.functions)}")
            print(f"Tainted variables:     {len(tainted_vars)}")
            print(f"Vulnerabilities found: {len(vulnerabilities)}")
            
            security_status = "[SAFE]" if len(vulnerabilities) == 0 else "[VULNERABLE]"
            print(f"\nSecurity Status:       {security_status}\n" + "=" * 70 + "\n")
            
            return 0 if len(vulnerabilities) == 0 else 1
            
        except FileNotFoundError:
            print(f"Error: File '{filepath}' not found")
            return 2
        except SyntaxError as e:
            print(f"Syntax Error: {e}")
            return 2
        except Exception as e:
            print(f"Error during taint analysis: {e}")
            import traceback
            traceback.print_exc()
            return 2
    
    if len(sys.argv) > 1:
        sys.exit(run_taint_analysis_standalone(sys.argv[1]))
    else:
        print("Taint Analysis Engine for SQL Injection Detection")
        sys.exit(1)
