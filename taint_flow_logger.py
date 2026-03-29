
from typing import List, Dict
from dataclasses import dataclass
from enum import Enum


class TaintFlowEvent(Enum):
    """Types of taint flow events."""
    TAINT_INTRODUCTION = "TAINT_INTRODUCED"
    TAINT_PROPAGATION = "TAINT_PROPAGATED"
    TAINT_SANITIZATION = "TAINT_SANITIZED"
    TAINT_CHECK = "TAINT_CHECKED"
    VULNERABILITY_DETECTED = "VULNERABILITY"
    CONTROL_FLOW_ENTRY = "CONTROL_FLOW_ENTRY"
    CONTROL_FLOW_EXIT = "CONTROL_FLOW_EXIT"


@dataclass
class TaintFlowLog:
    """Represents a single taint flow event."""
    event_type: TaintFlowEvent
    line: int
    scope: str
    message: str
    details: Dict
    
    def __repr__(self):
        return f"[{self.event_type.value}] Line {self.line}: {self.message}"


class TaintFlowLogger:
    """Logs intermediate taint flow events for analysis and debugging."""
    
    def __init__(self):
        self.logs: List[TaintFlowLog] = []
        self.current_scope = "global"
    
    def log(self, event_type: TaintFlowEvent, message: str, line: int, **details):
        """Generic log method."""
        self.logs.append(TaintFlowLog(event_type, line, self.current_scope, message, details))
    
    def log_taint_introduction(self, var_name: str, source: str, line: int):
        """Log when a variable becomes tainted."""
        self.log(TaintFlowEvent.TAINT_INTRODUCTION, 
                f"Variable '{var_name}' tainted by source '{source}'", line,
                variable=var_name, taint_source=source, status='TAINTED')
    
    def log_taint_propagation(self, from_var: str, to_var: str, via: str, line: int):
        """Log taint propagation from one variable to another."""
        self.log(TaintFlowEvent.TAINT_PROPAGATION,
                f"Taint propagated from '{from_var}' to '{to_var}' via {via}", line,
                from_var=from_var, to_var=to_var, mechanism=via)
    
    def log_taint_sanitization(self, var_name: str, sanitizer: str, line: int):
        """Log when tainted data is sanitized."""
        self.log(TaintFlowEvent.TAINT_SANITIZATION,
                f"Variable '{var_name}' sanitized by '{sanitizer}'", line,
                variable=var_name, sanitizer=sanitizer, status='SANITIZED')
    
    def log_taint_check(self, expr: str, is_tainted: bool, line: int):
        """Log a taint status check."""
        status = "TAINTED" if is_tainted else "CLEAN"
        self.log(TaintFlowEvent.TAINT_CHECK,
                f"Checked expression '{expr}': {status}", line,
                expression=expr, is_tainted=is_tainted, status=status)
    
    def log_vulnerability(self, vuln_type: str, location: str, taint_source: str, line: int):
        """Log vulnerability detection."""
        self.log(TaintFlowEvent.VULNERABILITY_DETECTED,
                f"VULNERABILITY: {vuln_type} at {location} (tainted by '{taint_source}')", line,
                type=vuln_type, location=location, taint_source=taint_source, severity='CRITICAL')
    
    def log_control_flow(self, flow_type: str, entering: bool, line: int):
        """Log control flow entry/exit."""
        event = TaintFlowEvent.CONTROL_FLOW_ENTRY if entering else TaintFlowEvent.CONTROL_FLOW_EXIT
        action = "Entering" if entering else "Exiting"
        self.log(event, f"{action} {flow_type} block", line, flow_type=flow_type)
    
    def set_scope(self, scope: str):
        """Set current scope for logging."""
        self.current_scope = scope
    
    def get_logs(self) -> List[TaintFlowLog]:
        """Get all logged events."""
        return self.logs
    
    def print_logs(self):
        """Print all taint flow logs in a formatted manner."""
        if not self.logs:
            print("No taint flow events recorded.")
            return
        
        print("\n" + "═" * 70)
        print("INTERMEDIATE TAINT FLOW LOGS")
        print("═" * 70 + "\n")
        
        icons = {
            TaintFlowEvent.TAINT_INTRODUCTION: "🔴",
            TaintFlowEvent.TAINT_PROPAGATION: "➡️ ",
            TaintFlowEvent.TAINT_SANITIZATION: "🟢",
            TaintFlowEvent.TAINT_CHECK: "🔍",
            TaintFlowEvent.VULNERABILITY_DETECTED: "⚠️ ",
            TaintFlowEvent.CONTROL_FLOW_ENTRY: "↓",
            TaintFlowEvent.CONTROL_FLOW_EXIT: "↑"
        }
        
        for i, log in enumerate(self.logs, 1):
            icon = icons.get(log.event_type, "•")
            print(f"{i:3d}. {icon} [{log.scope}] Line {log.line}")
            print(f"     {log.message}")
            if log.details:
                for key, value in log.details.items():
                    print(f"       └─ {key}: {value}")
            print()
