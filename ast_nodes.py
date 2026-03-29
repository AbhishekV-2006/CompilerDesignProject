from dataclasses import dataclass
from typing import List, Optional, Any

@dataclass
class ASTNode:
    """Base class for all AST nodes."""
    line: int
    column: int

@dataclass
class Program(ASTNode):
    """Root node representing entire program."""
    functions: List['FunctionDef']

@dataclass
class FunctionDef(ASTNode):
    """Function definition node."""
    name: str
    return_type: str
    parameters: List['Parameter']
    body: List['Statement']

@dataclass
class Parameter(ASTNode):
    """Function parameter."""
    name: str
    param_type: str

@dataclass
class Statement(ASTNode):
    """Base class for statements."""
    pass

@dataclass
class VariableDecl(Statement):
    """Variable declaration: int x = expr;"""
    var_type: str
    name: str
    initializer: Optional['Expression']

@dataclass
class Assignment(Statement):
    """Assignment statement: x = expr;"""
    target: str
    value: 'Expression'

@dataclass
class IfStatement(Statement):
    """If-else statement."""
    condition: 'Expression'
    then_block: List[Statement]
    else_block: Optional[List[Statement]]

@dataclass
class WhileStatement(Statement):
    """While loop."""
    condition: 'Expression'
    body: List[Statement]

@dataclass
class ForStatement(Statement):
    """For loop."""
    init: Optional[Statement]
    condition: Optional['Expression']
    increment: Optional['Expression']
    body: List[Statement]

@dataclass
class ReturnStatement(Statement):
    """Return statement."""
    value: Optional['Expression']

@dataclass
class ExpressionStatement(Statement):
    """Expression used as a statement."""
    expression: 'Expression'

@dataclass
class CinStatement(Statement):
    """std::cin >> var;"""
    variable_name: str

@dataclass
class CoutStatement(Statement):
    """std::cout << expr;"""
    expressions: List['Expression']

@dataclass
class Expression(ASTNode):
    """Base class for expressions."""
    pass

@dataclass
class Identifier(Expression):
    """Variable reference."""
    name: str

@dataclass
class Literal(Expression):
    """Literal value (string, int, bool)."""
    value: Any
    literal_type: str

@dataclass
class BinaryOp(Expression):
    """Binary operation."""
    operator: str
    left: Expression
    right: Expression

@dataclass
class UnaryOp(Expression):
    """Unary operation (e.g. ++i, i--)."""
    operator: str
    target: Expression
    postfix: bool

@dataclass
class ArrayAccess(Expression):
    """Array access (e.g. arr[i])."""
    target: Expression
    index: Expression

@dataclass
class MethodCall(Expression):
    """Method invocation (e.g. str.length())."""
    target: Expression
    method_name: str
    arguments: List[Expression]

@dataclass
class FunctionCall(Expression):
    """Function call expression."""
    function_name: str
    arguments: List[Expression]
    
    def is_taint_source(self) -> bool:
        taint_sources = {
            'get_input', 'get_user_input', 'read_param', 'get_request'
        }
        return self.function_name in taint_sources
    
    def is_sanitizer(self) -> bool:
        sanitizers = {
            'sanitize', 'escape_sql', 'parameterize'
        }
        return self.function_name in sanitizers
    
    def is_sql_execution(self) -> bool:
        sql_executors = {
            'execute_sql', 'query'
        }
        return self.function_name in sql_executors
