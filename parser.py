import ply.yacc as yacc
from typing import List, Optional
from lexer import Lexer
from ast_nodes import *

class Parser:
    def __init__(self):
        self.lexer = Lexer()
        self.lexer.build()
        self.tokens = self.lexer.tokens
        self.parser = None
    
    precedence = (
        ('left', 'EQUALS', 'NOT_EQUALS', 'LESS_THAN', 'GREATER_THAN'),
        ('left', 'PLUS', 'MINUS'),
        ('left', 'MULTIPLY', 'DIVIDE'),
        ('right', 'INCREMENT', 'DECREMENT'),
        ('left', 'DOT', 'LBRACKET'),
    )
    
    def p_program(self, p):
        '''program : function_list'''
        p[0] = Program(functions=p[1], line=1, column=1)
    
    def p_function_list(self, p):
        '''function_list : function_list function
                        | function'''
        if len(p) == 3:
            p[0] = p[1] + [p[2]]
        else:
            p[0] = [p[1]]
    
    def p_function(self, p):
        '''function : type identifier_or_keyword LPAREN parameters RPAREN LBRACE statements RBRACE'''
        p[0] = FunctionDef(
            name=p[2],
            return_type=p[1],
            parameters=p[4],
            body=p[7],
            line=p.lineno(1),
            column=1
        )
    
    def p_parameters(self, p):
        '''parameters : parameter_list
                     | empty'''
        p[0] = p[1] if p[1] else []
    
    def p_parameter_list(self, p):
        '''parameter_list : parameter_list COMMA parameter
                         | parameter'''
        if len(p) == 4:
            p[0] = p[1] + [p[3]]
        else:
            p[0] = [p[1]]
    
    def p_parameter(self, p):
        '''parameter : type identifier_or_keyword'''
        p[0] = Parameter(
            name=p[2],
            param_type=p[1],
            line=p.lineno(1),
            column=1
        )
    
    def p_type(self, p):
        '''type : INT
               | VOID
               | STRING
               | BOOL'''
        p[0] = p[1]
    
    def p_statements(self, p):
        '''statements : statements statement
                     | empty'''
        if len(p) == 3 and p[1] is not None:
            if isinstance(p[2], list):
                p[0] = p[1] + p[2]
            elif p[2] is not None:
                p[0] = p[1] + [p[2]]
            else:
                p[0] = p[1]
        elif len(p) == 3:
            if isinstance(p[2], list):
                p[0] = p[2]
            elif p[2] is not None:
                p[0] = [p[2]]
            else:
                p[0] = []
        else:
            p[0] = []
    
    def p_statement(self, p):
        '''statement : variable_decl
                    | assignment
                    | if_statement
                    | while_statement
                    | for_statement
                    | return_statement
                    | cin_statement
                    | cout_statement
                    | expression_statement'''
        p[0] = p[1]
    
    def p_variable_decl(self, p):
        '''variable_decl : type decl_list SEMICOLON'''
        decls = []
        for name, init in p[2]:
            decls.append(VariableDecl(var_type=p[1], name=name, initializer=init, line=p.lineno(1), column=1))
        p[0] = decls

    def p_decl_list(self, p):
        '''decl_list : decl_list COMMA decl_item
                     | decl_item'''
        if len(p) == 4:
            p[0] = p[1] + [p[3]]
        else:
            p[0] = [p[1]]

    def p_decl_item(self, p):
        '''decl_item : identifier_or_keyword ASSIGN expression
                     | identifier_or_keyword'''
        if len(p) == 4:
            p[0] = (p[1], p[3])
        else:
            p[0] = (p[1], None)
    
    def p_assignment(self, p):
        '''assignment : identifier_or_keyword ASSIGN expression SEMICOLON'''
        p[0] = Assignment(
            target=p[1],
            value=p[3],
            line=p.lineno(1),
            column=1
        )
    
    def p_cin_statement(self, p):
        '''cin_statement : CIN cin_chain SEMICOLON'''
        stmts = []
        for var in p[2]:
            stmts.append(CinStatement(variable_name=var, line=p.lineno(1), column=1))
        p[0] = stmts

    def p_cin_chain(self, p):
        '''cin_chain : cin_chain RSHIFT identifier_or_keyword
                     | RSHIFT identifier_or_keyword'''
        if len(p) == 4:
            p[0] = p[1] + [p[3]]
        else:
            p[0] = [p[2]]

    def p_cout_statement(self, p):
        '''cout_statement : COUT cout_chain SEMICOLON'''
        p[0] = CoutStatement(
            expressions=p[2],
            line=p.lineno(1),
            column=1
        )

    def p_cout_chain(self, p):
        '''cout_chain : cout_chain LSHIFT expression
                      | cout_chain LSHIFT ENDL
                      | LSHIFT expression
                      | LSHIFT ENDL'''
        if len(p) == 4:
            if p[3] == 'endl':
                p[0] = p[1] + [Literal(value='\\n', literal_type='string', line=p.lineno(1), column=1)]
            else:
                p[0] = p[1] + [p[3]]
        else:
            if p[2] == 'endl':
                p[0] = [Literal(value='\\n', literal_type='string', line=p.lineno(1), column=1)]
            else:
                p[0] = [p[2]]

    def p_if_statement(self, p):
        '''if_statement : IF LPAREN expression RPAREN LBRACE statements RBRACE
                       | IF LPAREN expression RPAREN LBRACE statements RBRACE ELSE LBRACE statements RBRACE'''
        if len(p) == 8:
            p[0] = IfStatement(
                condition=p[3],
                then_block=p[6],
                else_block=None,
                line=p.lineno(1),
                column=1
            )
        else:
            p[0] = IfStatement(
                condition=p[3],
                then_block=p[6],
                else_block=p[10],
                line=p.lineno(1),
                column=1
            )
    
    def p_while_statement(self, p):
        '''while_statement : WHILE LPAREN expression RPAREN LBRACE statements RBRACE'''
        p[0] = WhileStatement(
            condition=p[3],
            body=p[6],
            line=p.lineno(1),
            column=1
        )

    def p_for_statement(self, p):
        '''for_statement : FOR LPAREN for_init for_cond SEMICOLON for_inc RPAREN LBRACE statements RBRACE'''
        p[0] = ForStatement(
            init=p[3], 
            condition=p[4], 
            increment=p[6], 
            body=p[9],
            line=p.lineno(1), column=1
        )
        
    def p_for_init(self, p):
        '''for_init : variable_decl
                    | assignment
                    | expression_statement
                    | SEMICOLON'''
        if p[1] == ';':
            p[0] = None
        else:
            p[0] = p[1]

    def p_for_cond(self, p):
        '''for_cond : expression
                    | empty'''
        p[0] = p[1]

    def p_for_inc(self, p):
        '''for_inc : expression
                   | empty'''
        p[0] = p[1]
    
    def p_return_statement(self, p):
        '''return_statement : RETURN expression SEMICOLON
                           | RETURN SEMICOLON'''
        if len(p) == 4:
            p[0] = ReturnStatement(value=p[2], line=p.lineno(1), column=1)
        else:
            p[0] = ReturnStatement(value=None, line=p.lineno(1), column=1)
    
    def p_expression_statement(self, p):
        '''expression_statement : expression SEMICOLON'''
        p[0] = ExpressionStatement(
            expression=p[1],
            line=getattr(p[1], 'line', 1),
            column=getattr(p[1], 'column', 1)
        )
    
    def p_expression_binary(self, p):
        '''expression : expression PLUS expression
                     | expression MINUS expression
                     | expression MULTIPLY expression
                     | expression DIVIDE expression
                     | expression EQUALS expression
                     | expression NOT_EQUALS expression
                     | expression LESS_THAN expression
                     | expression GREATER_THAN expression'''
        p[0] = BinaryOp(
            operator=p[2],
            left=p[1],
            right=p[3],
            line=getattr(p[1], 'line', 1),
            column=getattr(p[1], 'column', 1)
        )

    def p_expression_array_access(self, p):
        '''expression : expression LBRACKET expression RBRACKET'''
        p[0] = ArrayAccess(target=p[1], index=p[3], line=getattr(p[1], 'line', 1), column=getattr(p[1], 'column', 1))
        
    def p_expression_method_call(self, p):
        '''expression : expression DOT identifier_or_keyword LPAREN arguments RPAREN'''
        p[0] = MethodCall(target=p[1], method_name=p[3], arguments=p[5], line=getattr(p[1], 'line', 1), column=getattr(p[1], 'column', 1))

    def p_expression_unary(self, p):
        '''expression : expression INCREMENT
                      | expression DECREMENT
                      | INCREMENT expression
                      | DECREMENT expression'''
        if p[2] == '++' or p[2] == '--':
            p[0] = UnaryOp(operator=p[2], target=p[1], postfix=True, line=getattr(p[1], 'line', 1), column=getattr(p[1], 'column', 1))
        else:
            p[0] = UnaryOp(operator=p[1], target=p[2], postfix=False, line=getattr(p[2], 'line', 1), column=getattr(p[2], 'column', 1))
    
    def p_expression_group(self, p):
        '''expression : LPAREN expression RPAREN'''
        p[0] = p[2]
    
    def p_expression_function_call(self, p):
        '''expression : identifier_or_keyword LPAREN arguments RPAREN'''
        p[0] = FunctionCall(
            function_name=p[1],
            arguments=p[3],
            line=p.lineno(1),
            column=1
        )
    
    def p_expression_identifier(self, p):
        '''expression : identifier_or_keyword'''
        p[0] = Identifier(name=p[1], line=p.lineno(1), column=1)
    
    def p_expression_literal(self, p):
        '''expression : STRING_LITERAL
                     | INTEGER_LITERAL
                     | BOOLEAN_LITERAL'''
        if hasattr(p.slice[1], 'type'):
            if p.slice[1].type == 'STRING_LITERAL':
                p[0] = Literal(value=p[1], literal_type='string', line=p.lineno(1), column=1)
            elif p.slice[1].type == 'INTEGER_LITERAL':
                p[0] = Literal(value=int(p[1]), literal_type='int', line=p.lineno(1), column=1)
            else:
                p[0] = Literal(value=(p[1] == 'true' or p[1] == True), literal_type='bool', line=p.lineno(1), column=1)
        else:
            p[0] = Literal(value=p[1], literal_type='unknown', line=p.lineno(1), column=1)

    def p_identifier_or_keyword(self, p):
        '''identifier_or_keyword : IDENTIFIER
                                | QUERY
                                | EXECUTE_SQL
                                | GET_INPUT
                                | SANITIZE
                                | ESCAPE_SQL
                                | PARAMETERIZE
                                | TRUE
                                | FALSE'''
        p[0] = p[1]
    
    def p_arguments(self, p):
        '''arguments : argument_list
                    | empty'''
        p[0] = p[1] if p[1] else []
    
    def p_argument_list(self, p):
        '''argument_list : argument_list COMMA expression
                        | expression'''
        if len(p) == 4:
            p[0] = p[1] + [p[3]]
        else:
            p[0] = [p[1]]
    
    def p_empty(self, p):
        '''empty :'''
        pass
    
    def p_error(self, p):
        if p:
            raise SyntaxError(f"Syntax error at '{p.value}' (line {p.lineno})")
        else:
            raise SyntaxError("Syntax error at EOF")
    
    def build(self):
        self.parser = yacc.yacc(module=self, debug=False, write_tables=False)
        return self.parser
    
    def parse(self, source_code: str) -> Program:
        if not self.parser:
            self.build()
        result = self.parser.parse(source_code, lexer=self.lexer.lexer)
        return result
