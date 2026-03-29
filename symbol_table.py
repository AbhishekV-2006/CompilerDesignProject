
from typing import Dict, Optional, Set
from dataclasses import dataclass, field
from enum import Enum


class TaintStatus(Enum):
    CLEAN = "clean"          # Safe, not from untrusted source
    TAINTED = "tainted"      # From untrusted source, not sanitized
    SANITIZED = "sanitized"  # Was tainted but has been sanitized
    

@dataclass
class Symbol:
    name: str
    var_type: str
    taint_status: TaintStatus = TaintStatus.CLEAN
    defined_at: tuple = field(default=(0, 0))  # (line, column)
    taint_sources: Set[str] = field(default_factory=set)  # Functions that tainted this
    
    def __repr__(self):
        return f"Symbol({self.name}, {self.var_type}, {self.taint_status.value})"


class Scope:
    
    def __init__(self, name: str, parent: Optional['Scope'] = None):
        self.name = name
        self.parent = parent
        self.symbols: Dict[str, Symbol] = {}
    
    def define(self, symbol: Symbol) -> None:
        if symbol.name in self.symbols:
            raise NameError(
                f"Variable '{symbol.name}' already defined in scope '{self.name}' "
                f"at line {self.symbols[symbol.name].defined_at[0]}"
            )
        self.symbols[symbol.name] = symbol
    
    def lookup(self, name: str) -> Optional[Symbol]:
        """Look up a symbol in this scope or parent scopes."""
        if name in self.symbols:
            return self.symbols[name]
        elif self.parent:
            return self.parent.lookup(name)
        return None
    
    def update_taint(self, name: str, taint_status: TaintStatus, 
                     taint_source: Optional[str] = None) -> bool:
        symbol = self.lookup(name)
        if symbol:
            symbol.taint_status = taint_status
            if taint_source and taint_status == TaintStatus.TAINTED:
                symbol.taint_sources.add(taint_source)
            elif taint_status == TaintStatus.SANITIZED:
                # Keep track of sources even after sanitization for reporting
                pass
            return True
        return False
    
    def get_all_symbols(self) -> Dict[str, Symbol]:
        """Get all symbols accessible from this scope."""
        all_symbols = {}
        if self.parent:
            all_symbols.update(self.parent.get_all_symbols())
        all_symbols.update(self.symbols)
        return all_symbols
    
    def __repr__(self):
        return f"Scope({self.name}, {len(self.symbols)} symbols)"


class SymbolTable:
    
    def __init__(self):
        self.global_scope = Scope("global")
        self.current_scope = self.global_scope
        self.scope_stack = [self.global_scope]
    
    def enter_scope(self, name: str) -> None:
        """Enter a new scope (function, block)."""
        new_scope = Scope(name, parent=self.current_scope)
        self.scope_stack.append(new_scope)
        self.current_scope = new_scope
    
    def exit_scope(self) -> None:
        """Exit current scope and return to parent."""
        if len(self.scope_stack) <= 1:
            raise RuntimeError("Cannot exit global scope")
        self.scope_stack.pop()
        self.current_scope = self.scope_stack[-1]
    
    def define_symbol(self, name: str, var_type: str, 
                     taint_status: TaintStatus = TaintStatus.CLEAN,
                     defined_at: tuple = (0, 0),
                     taint_source: Optional[str] = None) -> Symbol:
        """Define a new symbol in current scope."""
        symbol = Symbol(
            name=name,
            var_type=var_type,
            taint_status=taint_status,
            defined_at=defined_at
        )
        if taint_source and taint_status == TaintStatus.TAINTED:
            symbol.taint_sources.add(taint_source)
        
        self.current_scope.define(symbol)
        return symbol
    
    def lookup_symbol(self, name: str) -> Optional[Symbol]:
        """Look up a symbol starting from current scope."""
        return self.current_scope.lookup(name)
    
    def update_symbol_taint(self, name: str, taint_status: TaintStatus,
                           taint_source: Optional[str] = None) -> bool:
        """Update taint status of an existing symbol."""
        return self.current_scope.update_taint(name, taint_status, taint_source)
    
    def is_tainted(self, name: str) -> bool:
        """Check if a variable is tainted."""
        symbol = self.lookup_symbol(name)
        return symbol is not None and symbol.taint_status == TaintStatus.TAINTED
    
    def get_taint_status(self, name: str) -> Optional[TaintStatus]:
        """Get taint status of a variable."""
        symbol = self.lookup_symbol(name)
        return symbol.taint_status if symbol else None
    
    def get_all_tainted_variables(self) -> Dict[str, Symbol]:
        """Get all tainted variables in current scope hierarchy."""
        all_symbols = self.current_scope.get_all_symbols()
        return {
            name: symbol 
            for name, symbol in all_symbols.items()
            if symbol.taint_status == TaintStatus.TAINTED
        }
    
    def get_current_scope_name(self) -> str:
        """Get name of current scope."""
        return self.current_scope.name
    
    def __repr__(self):
        return f"SymbolTable(current_scope={self.current_scope.name}, depth={len(self.scope_stack)})"
    
    def print_table(self) -> None:
        """Pretty print the entire symbol table."""
        print("\n" + "═" * 70)
        print("SYMBOL TABLE")
        print("═" * 70)
        
        # Collect all scopes to display
        all_scopes = []
        
        def collect_scopes(scope: Scope):
            all_scopes.append(scope)
            # Note: We don't traverse children here as we build scopes linearly
        
        # Start from global scope and traverse
        collect_scopes(self.global_scope)
        
        # Display each scope
        for scope in all_scopes:
            print(f"\n{'Scope: ' + scope.name}")
            print("-" * 70)
            
            if scope.symbols:
                print(f"{'Variable':<20} {'Type':<10} {'Taint Status':<30} {'Location'}")
                print("-" * 70)
                for name, symbol in scope.symbols.items():
                    location = f"L{symbol.defined_at[0]}"
                    taint_info = symbol.taint_status.value
                    if symbol.taint_sources:
                        sources = ", ".join(symbol.taint_sources)
                        taint_info += f" (from: {sources})"
                    print(f"{name:<20} {symbol.var_type:<10} {taint_info:<30} {location}")
            else:
                print("(no symbols)")
        
        print("\n" + "═" * 70)


if __name__ == "__main__":
    print("Symbol Table module for SQL Injection Detection Compiler")
    print("Use main.py or sql_injection_detector.py to run full analysis")