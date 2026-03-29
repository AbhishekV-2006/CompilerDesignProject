import ply.lex as lex
from dataclasses import dataclass
from typing import List

@dataclass
class Token:
    type: str
    value: str
    line: int
    column: int
    
    def __repr__(self):
        return f"Token({self.type}, '{self.value}', L{self.line}:{self.column})"

class Lexer:
    # Reserved keywords
    reserved = {
        'return': 'RETURN',
        'if': 'IF',
        'else': 'ELSE',
        'while': 'WHILE',
        'for': 'FOR',
        'int': 'INT',
        'void': 'VOID',
        'string': 'STRING',
        'bool': 'BOOL',
        'true': 'TRUE',
        'false': 'FALSE',
        'cin': 'CIN',
        'cout': 'COUT',
        'endl': 'ENDL',
        # SQL-related functions
        'execute_sql': 'EXECUTE_SQL',
        'query': 'QUERY',
        # Sanitization functions
        'sanitize': 'SANITIZE',
        'escape_sql': 'ESCAPE_SQL',
        'parameterize': 'PARAMETERIZE',
        'get_input': 'GET_INPUT',
    }
    
    # Token list
    tokens = [
        'IDENTIFIER',
        'INTEGER_LITERAL',
        'STRING_LITERAL',
        'BOOLEAN_LITERAL',
        # Operators
        'ASSIGN', 'PLUS', 'MINUS', 'MULTIPLY', 'DIVIDE',
        'LSHIFT', 'RSHIFT',
        'EQUALS', 'NOT_EQUALS', 'LESS_THAN', 'GREATER_THAN',
        'INCREMENT', 'DECREMENT',
        # Delimiters
        'LPAREN', 'RPAREN', 'LBRACE', 'RBRACE', 'LBRACKET', 'RBRACKET', 
        'SEMICOLON', 'COMMA', 'DOT'
    ] + list(reserved.values())
    
    t_INCREMENT = r'\+\+'
    t_DECREMENT = r'--'
    t_ASSIGN = r'='
    t_LSHIFT = r'<<'
    t_RSHIFT = r'>>'
    t_PLUS = r'\+'
    t_MINUS = r'-'
    t_MULTIPLY = r'\*'
    t_DIVIDE = r'/'
    t_EQUALS = r'=='
    t_NOT_EQUALS = r'!='
    t_LESS_THAN = r'<'
    t_GREATER_THAN = r'>'
    t_LPAREN = r'\('
    t_RPAREN = r'\)'
    t_LBRACE = r'\{'
    t_RBRACE = r'\}'
    t_LBRACKET = r'\['
    t_RBRACKET = r'\]'
    t_SEMICOLON = r';'
    t_COMMA = r','
    t_DOT = r'\.'
    
    t_ignore = ' \t\r'
    
    def __init__(self):
        self.lexer = None
        self.tokens_list: List[Token] = []
        self.last_newline_pos = 0
    
    def t_USING_NAMESPACE(self, t):
        r'using\s+namespace\s+[a-zA-Z_0-9]+;'
        pass  # Ignore using namespace declarations

    def t_INCLUDE(self, t):
        r'\#include\s*<[^>]+>|\#include\s*"[^"]+"'
        pass  # Ignore includes entirely
    
    def t_COMMENT(self, t):
        r'//[^\n]*'
        pass
    
    def t_MCOMMENT(self, t):
        r'/\*[^*]*\*+(?:[^/*][^*]*\*+)*/'
        t.lexer.lineno += t.value.count('\\n')
        pass

    def t_newline(self, t):
        r'\n+'
        t.lexer.lineno += len(t.value)
        self.last_newline_pos = t.lexer.lexpos
    
    def t_STRING_LITERAL(self, t):
        r'"([^"\\]|\\.)*"|\'([^\'\\]|\\.)*\''
        # Remove quotes and handle escape sequences
        quote_char = t.value[0]
        raw_value = t.value[1:-1]
        
        value = raw_value.replace('\\n', '\n')
        value = value.replace('\\t', '\t')
        value = value.replace('\\\\', '\\')
        value = value.replace(f'\\{quote_char}', quote_char)
        
        t.value = value
        return t
    
    def t_INTEGER_LITERAL(self, t):
        r'\d+'
        t.value = int(t.value)
        return t

    def t_NSP_IDENTIFIER(self, t):
        r'std::[a-zA-Z_][a-zA-Z_0-9]*'
        # Treat std::x as just x
        t.value = t.value[5:]
        t.type = self.reserved.get(t.value, 'IDENTIFIER')
        return t

    def t_IDENTIFIER(self, t):
        r'[a-zA-Z_][a-zA-Z_0-9]*'
        t.type = self.reserved.get(t.value, 'IDENTIFIER')
        if t.type in ('TRUE', 'FALSE'):
            t.type = 'BOOLEAN_LITERAL'
        return t
    
    def t_error(self, t):
        column = t.lexpos - self.last_newline_pos + 1
        raise SyntaxError(f"Illegal character '{t.value[0]}' at line {t.lineno}, column {column}")
    
    def build(self):
        self.lexer = lex.lex(module=self)
        return self.lexer
    
    def tokenize(self, source_code: str) -> List[Token]:
        if not self.lexer:
            self.build()
        self.lexer.input(source_code)
        self.tokens_list = []
        self.last_newline_pos = 0
        
        for tok in self.lexer:
            column = tok.lexpos - self.last_newline_pos + 1
            self.tokens_list.append(Token(
                type=tok.type,
                value=tok.value,
                line=tok.lineno,
                column=column
            ))
        
        last_line = self.lexer.lineno if self.tokens_list else 1
        last_col = 1
        if self.tokens_list:
            last_col = self.tokens_list[-1].column + len(str(self.tokens_list[-1].value))
        
        self.tokens_list.append(Token(
            type='EOF',
            value='',
            line=last_line,
            column=last_col
        ))
        
        return self.tokens_list

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
        with open(filepath, 'r', encoding='utf-8') as f:
            lexer = Lexer()
            for token in lexer.tokenize(f.read()):
                print(token)
