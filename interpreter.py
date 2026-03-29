from ast_nodes import *
import sanitizer

class Interpreter:
    def __init__(self, ast: Program, input_func=None):
        self.ast = ast
        self.env = {}
        self.input_func = input_func if input_func else input

    def run(self):
        print("====== C++ RUNTIME SIMULATOR START ======\\n")
        main_func = None
        if not self.ast or not hasattr(self.ast, 'functions'):
            print("Error: Invalid AST or no functions found.")
            return

        # Attempt to find main, or solve if main just calls solve (simplified)
        for func in self.ast.functions:
            if func.name == 'main':
                main_func = func
                break
        
        # If no main, find first function
        if not main_func and len(self.ast.functions) > 0:
            main_func = self.ast.functions[0]
            
        print(f"Executing {main_func.return_type} {main_func.name}()...\\n")
        for stmt in main_func.body:
            self.visit(stmt)
            
        print("\\n====== C++ RUNTIME SIMULATOR END ======")

    def visit(self, node):
        if isinstance(node, VariableDecl):
            val = self.visit_expr(node.initializer) if node.initializer else ""
            if node.var_type == 'int' and not node.initializer: val = 0
            if node.var_type == 'string' and not node.initializer: val = ""
            self.env[node.name] = val
        
        elif isinstance(node, Assignment):
            self.env[node.target] = self.visit_expr(node.value)
            
        elif isinstance(node, CinStatement):
            val = self.input_func(f"Input {node.variable_name}: ")
            
            # Simple automatic type casting simulation based on env var declaration type if possible
            existing = self.env.get(node.variable_name)
            if isinstance(existing, int):
                try: val = int(val)
                except: val = 0
                
            self.env[node.variable_name] = val
            
        elif isinstance(node, CoutStatement):
            outputs = []
            for expr in node.expressions:
                outputs.append(str(self.visit_expr(expr)))
            print("".join(outputs), end="")
            
        elif isinstance(node, IfStatement):
            cond = self.visit_expr(node.condition)
            if cond:
                for stmt in node.then_block:
                    self.visit(stmt)
            elif node.else_block:
                for stmt in node.else_block:
                    self.visit(stmt)
                    
        elif isinstance(node, WhileStatement):
            while self.visit_expr(node.condition):
                for stmt in node.body:
                    self.visit(stmt)
                    
        elif isinstance(node, ForStatement):
            if node.init:
                if isinstance(node.init, list):
                    for i_stmt in node.init:
                        self.visit(i_stmt)
                else:
                    self.visit(node.init)
                    
            while True:
                cond = self.visit_expr(node.condition) if node.condition else True
                if not cond: break
                for stmt in node.body:
                    if isinstance(stmt, list):
                        for sub_s in stmt: self.visit(sub_s)
                    else:
                        self.visit(stmt)
                if node.increment:
                    self.visit_expr(node.increment)
                    
        elif isinstance(node, ExpressionStatement):
            self.visit_expr(node.expression)
            
        elif isinstance(node, FunctionCall):
            # If a statement is just a function call like solve();
            self.visit_expr(node)

    def visit_expr(self, node):
        if isinstance(node, Literal):
            return node.value
            
        elif isinstance(node, Identifier):
            return self.env.get(node.name, "")
            
        elif isinstance(node, BinaryOp):
            l = self.visit_expr(node.left)
            r = self.visit_expr(node.right)
            if node.operator == '+':
                return str(l) + str(r) if isinstance(l, str) or isinstance(r, str) else l + r
            elif node.operator == '-': return l - r
            elif node.operator == '*': return l * r
            elif node.operator == '/': return l / r if r != 0 else 0
            elif node.operator == '==': return l == r
            elif node.operator == '!=': return l != r
            elif node.operator == '<': return l < r
            elif node.operator == '>': return l > r
            return ""
            
        elif isinstance(node, UnaryOp):
            if isinstance(node.target, Identifier):
                var_name = node.target.name
                val = self.env.get(var_name, 0)
                if isinstance(val, int) or str(val).isdigit():
                    val = int(val)
                    new_val = val + 1 if node.operator == '++' else val - 1
                    self.env[var_name] = new_val
                    return val if node.postfix else new_val
            return 0
            
        elif isinstance(node, ArrayAccess):
            target_val = self.visit_expr(node.target)
            idx_val = self.visit_expr(node.index)
            if isinstance(target_val, str) and isinstance(idx_val, int):
                if 0 <= idx_val < len(target_val):
                    return target_val[idx_val]
            return ""
            
        elif isinstance(node, MethodCall):
            target_val = self.visit_expr(node.target)
            if node.method_name == 'length' and isinstance(target_val, str):
                return len(target_val)
            return 0
            
        elif isinstance(node, FunctionCall):
            if node.function_name == 'execute_sql':
                query = self.visit_expr(node.arguments[0])
                print(f"\\n[DB ENGINE] Executing Query: {query}")
                
                result = sanitizer.sanitize(query)
                if result['is_vulnerable']:
                    print("[🔥 ALERT] SQL Injection Successful!")
                    for v in result['violations']:
                        print(f"    - Exploited: {v['type']}")
                else:
                    print("[✓ OK] Query safely executed.")
                return None
            
            # Map solve() function to find solve and execute it 
            elif node.function_name == 'solve':
                solve_func = None
                for func in self.ast.functions:
                    if func.name == 'solve':
                        solve_func = func
                        break
                if solve_func:
                    for stmt in solve_func.body:
                        self.visit(stmt)
                return None
                
            elif node.function_name in ['sanitize', 'escape_sql']:
                val = self.visit_expr(node.arguments[0])
                res = sanitizer.sanitize(val)
                return res.get('sanitized_input', val)
                
        return None
