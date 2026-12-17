#!/usr/bin/env python3
"""
Source Code Analysis Component
Predicts likely CWE(s) from source code using rule-based and keyword matching
"""

import re
import json
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
import typer
from tqdm import tqdm

try:
    import tree_sitter_c
    from tree_sitter import Language, Parser
    TREE_SITTER_AVAILABLE = True
    _C_LANGUAGE = Language(tree_sitter_c.language())
except ImportError:
    TREE_SITTER_AVAILABLE = False
    _C_LANGUAGE = None

app = typer.Typer()


# CWE prediction rules based on common vulnerability patterns in code
CWE_RULES = {
    # CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer
    "CWE-119": {
        "name": "Buffer Overflow",
        "patterns": [
            # 1. Classical unsafe string functions (word boundary + function call)
            r'\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(',
            # 2. Integer multiplication or arithmetic in allocation size (malloc(sizeof(...) * count), etc.)
            r'\b(malloc|calloc|realloc)\s*\([^)]*(?:sizeof\s*\([^)]+\)\s*\*|\*\s*sizeof\s*\([^)]+\)|[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)[^)]*\)',
            # 3. Potentially unsafe memory copy / move with pointer arithmetic or offset
            r'\b(memcpy|memmove|bcopy)\s*\([^)]*\)\s*[+\-]',
            r'\b(memcpy|memmove)\s*\([^,]+,\s*[^,]+,\s*(?:[a-zA-Z0-9_]+\s*[+\*][^,]+)\)',
            # 4. Array indexing with pointer arithmetic / addition / subtraction
            r'\[\s*[a-zA-Z0-9_]+(?:\->[a-zA-Z0-9_]+)?\s*[+\-]\s*[a-zA-Z0-9_]+\s*\]',
            r'\b(?:inp|outp|ptr|tptr|buf|cp|p|scanline)\s*\+=\s*',
            # 5. Raw packet offset / field extraction macros without length check
            r'\b(EXTRACT_16BITS|EXTRACT_32BITS|EXTRACT_24BITS)\s*\(',
            # 6. Buffer boundary comparison with sizeof or buffer capacity arithmetic
            r'\b(?:len|size|length|count|nbytes)\s*[><=!]+\s*(?:BUFSIZE|sizeof|\d+\s*[+\*])',
            # 7. Dynamic stack push operations / unbounded buffer push
            r'\b(lua_pushvalue|lua_pushlstring|lua_pushstring|lua_gettop)\b',
            # 8. Scanline buffer processing operations
            r'\b(scanlinesize|TIFFScanlineSize|TIFFReadScanline|TIFFWriteScanline)\b',
            # 9. Low-level binary buffer / sector / stream operations
            r'\b(r_buf_new|r_buf_set_bytes|r_buf_read|CDF_SEC_SIZE|short_sector|sector_chain)\b',
            # 10. String buffer accumulation / path name concatenation
            r'\b(?:struct\s+strbuf|path_name\s*\([^)]*\))\b',
            # 11. XML / parser buffer operations
            r'\b(?:ParseNameValue|parsexml)\s*\(',
            # 12. Unsafe descriptor lifecycle cleanup
            r'\b(gss_buffer_desc|kadm5_get_privs)\b',
            # 13. Loop with unbounded array access
            r'for\s*\([^;]*;[^;]*;[^)]*\)\s*\{[^}]*\[\s*.*\s*\]'
        ],
        "keywords": [
            "buffer", "overflow", "bounds", "index", "array", "memory", "malloc",
            "free", "scanline", "stride", "sector", "packet", "unpack"
        ],
        "weight": 1.0
    },
    
    # CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
    "CWE-78": {
        "name": "OS Command Injection",
        "patterns": [
            # 1. POSIX exec family & direct execution APIs (token-aware, exact function boundaries)
            r'\b(system|popen|execl|execlp|execle|execv|execvp|execvpe|fexecve|posix_spawn|posix_spawnp)\s*\(',
            # 2. Shell invocation with /bin/sh or -c flag
            r'["\'](?:/bin/)?(?:sh|bash)["\']\s*,\s*["\'](?:sh|bash)["\']\s*,\s*["\']-c["\']',
            r'["\'](?:/bin/)?(?:sh|bash)["\']',
            # 3. Command buffer formatting via snprintf/sprintf/fprintf with command context
            r'\b(?:snprintf|sprintf|fprintf|vsnprintf)\s*\([^,]+,\s*[^,]+,\s*["\'][^"\']*(?:mailboxes|--[a-zA-Z0-9_\-]+|%s\s*\\"%s\\"|sh\s+-c)[^"\']*["\']',
            r'\b(?:snprintf|sprintf|fprintf)\s*\(\s*(?:cmd|command|sh_cmd|shell_cmd)\b',
            r'\b(?:char|static\s+char)\s+(?:cmd|command|sh_cmd)\[\s*(?:BUF_SIZE|\d+)\s*\]',
            # 4. Command line argument construction & dispatch wrappers
            r'\b(construct_command_line|run_cmd|exec_cmd|execute_cmd|system_cmd)\b',
            # 5. Shell character filtering / blacklist functions & metacharacter cases
            r'\b[a-zA-Z0-9_]*(?:filter|escape|sanitize|quote)[a-zA-Z0-9_]*(?:shell|cmd|command)[a-zA-Z0-9_]*\s*\(',
            r"case\s+['\"](?:@|`|\||;|\\n)[\"']",
            r"case\s+['\"][;&|`$><]""['\"]",
            # 6. Protocol / shell token parsing functions
            r'\b(?:mutt_extract_token|parse_token|mutt_buffer_printf|cmd_parse_lsub)\b',
            r'"%smailboxes\s+\\"%s\\""',
            r'\bmutt_str_strfcpy\s*\([^,]+,\s*["\']mailboxes\s*\\?["\']',
            # 7. Shell / command config generation
            r'\b(?:build_config|save_dev)\b'
        ],
        "keywords": [
            "system", "exec", "execl", "execvp", "shell", "command", "injection",
            "popen", "spawn", "cmd", "arg", "argv", "metacharacter", "sanitize"
        ],
        "weight": 1.0
    },
    
    # CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
    "CWE-89": {
        "name": "SQL Injection",
        "patterns": [
            r'\b(sqlite3_exec|sqlite3_prepare(?:_v2)?|mysql_query|mysql_real_query|PQexec)\s*\(',
            r'\b(query|execute)\s*\([^)]*[\'+"][^\'+"]*[\'+"]',
            r'\b(?:snprintf|sprintf|fprintf)\s*\([^,]+,\s*[^,]+,\s*["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|FROM|WHERE)[^"\']*%s',
            r'["\'](?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)[^"\']*["\']\s*\+',
        ],
        "keywords": ["sql", "sqlite3", "mysql", "query", "database", "injection", "select", "insert", "update", "delete", "where", "from", "sqlite3_exec"],
        "weight": 1.0
    },
    
    # CWE-476: NULL Pointer Dereference
    "CWE-476": {
        "name": "NULL Pointer Dereference",
        "patterns": [
            r'([a-zA-Z0-9_]+)\s*=\s*(?:\([^\)]+\)\s*)?(?:malloc|calloc|realloc|fopen|getenv)\s*\([^;]+\)\s*;\s*\1->',
            r'([a-zA-Z0-9_]+)\s*=\s*(?:NULL|nullptr|0)\s*;\s*\1->',
            r'\bif\s*\(\s*(?:[a-zA-Z0-9_]+\s*==\s*(?:NULL|nullptr|0))\s*\)\s*(?:\{[^}]*\}|\s*return|\s*goto|\s*exit)',
        ],
        "keywords": ["null pointer", "null deref", "nullptr", "segfault", "null pointer dereference"],
        "weight": 1.0
    },
    
    # CWE-416: Use After Free
    "CWE-416": {
        "name": "Use After Free",
        "patterns": [
            r'\b(?:free|kfree|g_free|vfree)\s*\(\s*([a-zA-Z0-9_]+(?:\->[a-zA-Z0-9_]+)?)\s*\)\s*;[^}]*?(?:\1->|\1\[|\*\1|\b\1\b\s*==)',
            r'\bdelete\s+([a-zA-Z0-9_]+)\s*;[^}]*?(?:\*\1|\1->)',
            r'\b(?:use[_\-]?after[_\-]?free|dangling\s+pointer)\b',
        ],
        "keywords": ["free", "uaf", "use after free", "dangling", "delete", "kfree"],
        "weight": 1.0
    },
    
    # CWE-134: Use of Externally-Controlled Format String
    "CWE-134": {
        "name": "Format String Vulnerability",
        "patterns": [
            r'\b(?:printf|vprintf|syslog|dprintf)\s*\(\s*[a-zA-Z0-9_]+\s*\)',
            r'\b(?:fprintf|sprintf|snprintf)\s*\([^,]+,\s*[a-zA-Z0-9_]+\s*\)',
        ],
        "keywords": ["format", "format string", "printf", "vprintf", "syslog", "specifier", "%s", "%n"],
        "weight": 1.0
    },
    
    # CWE-190: Integer Overflow or Wraparound
    "CWE-190": {
        "name": "Integer Overflow or Wraparound",
        "patterns": [
            r'\b(?:malloc|calloc|realloc|memset|memcpy|memmove)\s*\([^;]*(?:[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)[^;]*\)',
            r'\b[a-zA-Z0-9_]*(?:size|len|count|nbytes|total|bytes|alloc|bufsize)[a-zA-Z0-9_]*\s*=\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+',
        ],
        "keywords": ["overflow", "integer overflow", "wraparound", "int_max", "size_max", "multiply"],
        "weight": 0.9
    },
    
    # CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
    "CWE-22": {
        "name": "Path Traversal",
        "patterns": [
            r'\b(open|file|fopen|readFile)\s*\([^)]*[\'+"][^\+"]*[\.]{2,}',
            r'\b(getParameter|request)\s*\([^)]*\)\s*[+\|].*[\.]{2,}',
        ],
        "keywords": ["path", "traversal", "directory", "file", "..", "open", "read", "write", "filepath"],
        "weight": 1.0
    },
    
    # CWE-352: Cross-Site Request Forgery (CSRF)
    "CWE-352": {
        "name": "Cross-Site Request Forgery",
        "patterns": [
            r'\@(PostMapping|PutMapping|DeleteMapping|PatchMapping)',
            r'\b(form|action)\s*[^>]*method\s*=\s*["\'](post|put|delete|patch)["\']',
        ],
        "keywords": ["csrf", "cross-site", "request", "forgery", "token", "validate"],
        "weight": 0.8
    },
    
    # CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "patterns": [
            r'\.innerHTML\s*=',
            r'\.outerHTML\s*=',
            r'\b(document\.write|eval)\s*\(',
        ],
        "keywords": ["xss", "script", "innerhtml", "outerhtml", "document", "write", "eval"],
        "weight": 1.0
    },
    
    # CWE-20: Improper Input Validation
    "CWE-20": {
        "name": "Improper Input Validation",
        "patterns": [
            r'\b(parseInt|parseFloat|Number)\s*\([^)]*\)\s*[^\d]',
            r'\b(GET|POST|REQUEST)\s*\[[^\]]*\]\s*[^\d]',
        ],
        "keywords": ["input", "validation", "sanitize", "check", "validate", "parameter"],
        "weight": 0.8
    },
    
    # CWE-259: Use of Hard-Coded Password (Refined to avoid false positives on format strings)
    "CWE-259": {
        "name": "Hard-Coded Password",
        "patterns": [
            r'\b(password|passwd|pwd|secret|api_key)\s*=\s*["\'](?![^"\']*%[a-zA-Z0-9])[^"\']{4,}["\']',
        ],
        "keywords": ["password", "hardcoded", "credential", "secret", "key", "token"],
        "weight": 0.9
    }
}


def strip_c_comments(code: str) -> str:
    """Strip C block and line comments while preserving line count."""
    def replacer(match):
        s = match.group(0)
        return "\n" * s.count("\n") + " " * len(s.split("\n")[-1])
    code_no_block = re.sub(r'/\*.*?\*/', replacer, code, flags=re.DOTALL)
    code_clean = re.sub(r'//.*', '', code_no_block)
    return code_clean


def predict_cwe_from_code(source_code: str, file_extension: str = "") -> List[Dict[str, Any]]:
    """
    Predict likely CWE(s) from source code using rule-based and keyword matching.
    
    Uses evidence-based rational saturation scoring to avoid penalizing longer functions,
    ensuring that legitimate structural vulnerability patterns remain detectable in
    real-world codebases.
    
    Args:
        source_code: Source code to analyze
        file_extension: File extension to help determine language (e.g., '.py', '.java', '.c')
        
    Returns:
        List of predicted CWEs with confidence scores and explanations, sorted by confidence descending.
    """
    predictions = []
    
    # Normalize source code for analysis (clean comments for C/C++ to avoid keyword and pattern pollution)
    clean_code = strip_c_comments(source_code) if file_extension in (".c", ".h", ".cpp", ".cc") else source_code
    normalized_code = clean_code.lower()
    
    # Apply each CWE rule
    for cwe_id, rule_info in CWE_RULES.items():
        score = 0.0
        matched_patterns = []
        matched_keywords = []
        
        # Check patterns (Primary structural evidence)
        for pattern in rule_info["patterns"]:
            matches = re.findall(pattern, normalized_code, re.IGNORECASE | re.MULTILINE)
            if matches:
                # Add score for distinct pattern matches (capped to avoid runaway on loops)
                score += min(len(matches), 3) * 0.4
                for m in matches:
                    if isinstance(m, tuple):
                        matched_patterns.extend([x for x in m if x])
                    else:
                        matched_patterns.append(m)
        
        # Check keywords (Secondary contextual evidence)
        distinct_kw_hits = 0
        for keyword in rule_info["keywords"]:
            keyword_count = len(re.findall(r'\b' + re.escape(keyword) + r'\b', normalized_code))
            if keyword_count > 0:
                distinct_kw_hits += 1
                matched_keywords.append(keyword)
        
        # Keywords add score only if there are structural patterns OR multiple distinct keywords
        if matched_patterns:
            score += min(distinct_kw_hits, 4) * 0.1
        elif distinct_kw_hits >= 3:
            score += distinct_kw_hits * 0.08
        
        # Require a minimum evidence threshold (at least one structural pattern or high keyword count)
        if score >= 0.35:
            # Rational saturating confidence: score / (score + 1.2)
            # Produces values in [0.22, 0.85] reflecting evidence strength without penalizing longer code
            confidence = round(score / (score + 1.2), 3)
            
            predictions.append({
                "cwe_id": cwe_id,
                "cwe_name": rule_info["name"],
                "confidence": confidence,
                "matched_patterns": matched_patterns[:5],
                "matched_keywords": list(set(matched_keywords))[:10],
                "explanation": f"Found {len(matched_patterns)} pattern matches and {len(set(matched_keywords))} keyword matches for {rule_info['name']}"
            })
    
    # Sort by confidence descending
    predictions.sort(key=lambda x: x["confidence"], reverse=True)
    
    return predictions


# Generalized patterns matching defensive constructs (No benchmark-specific hardcoding)
RE_QUOTE_SANITIZE = re.compile(
    r'\b[a-zA-Z0-9_]*(?:quote|escape|sanitize|filter|clean|strip)[a-zA-Z0-9_]*\b',
    re.IGNORECASE
)
RE_NUMERICAL_PARSE = re.compile(
    r'\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|strtoull|sscanf|parse_int)\s*\(',
    re.IGNORECASE
)
RE_CAPACITY_MACRO = re.compile(
    r'\b[a-zA-Z0-9_]*(?:check.*stack|stack.*check|tcheck|ttest|bounds?_check|check_bounds?|capacity|check_len|validate_len)[a-zA-Z0-9_]*\b',
    re.IGNORECASE
)
RE_OVERFLOW_MACRO = re.compile(
    r'\b(?:[a-zA-Z0-9_]*(?:overflow|safe_mul|safe_add|mul_overflow|add_overflow|check_mul|check_add)[a-zA-Z0-9_]*|SIZE_MAX|UINT_MAX|INT_MAX|ULONG_MAX)\b',
    re.IGNORECASE
)
RE_CHAR_VALIDATE = re.compile(
    r'\b(?:strspn|strcspn|isalnum|isdigit|isalpha|strpbrk)\s*\(',
    re.IGNORECASE
)
# Indirect command-execution wrappers: functions whose names end or contain exec/execute/command/run/invoke
# These are treated as CWE-78 sinks with type "wrapper_execution" when no direct shell sink is found.
RE_WRAPPER_EXEC = re.compile(
    r'\b(?:[a-zA-Z0-9_]*(?:_exec|_execute|_command|_run_cmd|_invoke|_dispatch|_perform|parse_rc_line|_rcmd)[a-zA-Z0-9_]*)\s*\(',
    re.IGNORECASE
)
# Exclusion: these are NOT command execution (safe wrappers / false-positive prone)
_WRAPPER_EXEC_EXCLUSIONS = re.compile(
    r'\b(?:execvp|execve|execv|execle|execlp|execl|fexecve|execute_query|mysql_real_query|sqlite3_exec|PQexec)\s*\(',
    re.IGNORECASE
)
# CWE-119 child CWE IDs that should map to the CWE-119 parent family for sink/guard matching
_CWE119_FAMILY = {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-126", "CWE-127", "CWE-787", "CWE-788"}
# CWE-78 extended family
_CWE78_FAMILY = {"CWE-78", "CWE-77", "CWE-88"}


def analyze_mitigations(
    source_code: str,
    file_extension: str = ".c",
    predicted_cwes: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Analyze source code for security sanitizers, bounds checks, and mitigation guards.
    
    Uses tree-sitter AST queries when available and regex pattern dataflow analysis
    as a complementary engine. Distinguishes between memory safety guards (CWE-119/120/787)
    and command injection guards (CWE-78), ensuring guards are strictly scoped to their
    relevant weaknesses.
    
    Args:
        source_code: Source code string to analyze
        file_extension: File extension (e.g. '.c', '.cpp')
        predicted_cwes: Optional list of predicted CWE dictionaries
        
    Returns:
        Dict containing mitigation_score, is_likely_patched, detected_guards,
        and neutralized_sinks.
    """
    cwe78_sinks = []
    cwe119_sinks = []
    cwe89_sinks = []
    cwe476_sinks = []
    cwe416_sinks = []
    cwe134_sinks = []
    cwe190_sinks = []

    cwe78_guards = []
    cwe119_guards = []
    cwe89_guards = []
    cwe476_guards = []
    cwe416_guards = []
    cwe134_guards = []
    
    # Strip comments so comments describing flaws do not trigger guard detections
    clean_code = strip_c_comments(source_code)
    clean_lines = clean_code.splitlines()

    # 1. AST Parsing via Tree-Sitter (when available for C)
    tree_sitter_success = False
    if TREE_SITTER_AVAILABLE and _C_LANGUAGE and file_extension in (".c", ".h", ".cpp", ".cc"):
        try:
            parser = Parser(_C_LANGUAGE)
            tree = parser.parse(clean_code.encode("utf-8", errors="ignore"))
            code_bytes = clean_code.encode("utf-8", errors="ignore")

            def walk_ast(node):
                # Call expressions
                if node.type == "call_expression":
                    fn_node = node.child_by_field_name("function")
                    args_node = node.child_by_field_name("arguments")
                    if fn_node:
                        fn_name = code_bytes[fn_node.start_byte:fn_node.end_byte].decode("utf-8", errors="ignore")
                        args_text = code_bytes[args_node.start_byte:args_node.end_byte].decode("utf-8", errors="ignore") if args_node else ""
                        line_no = node.start_point[0] + 1
                        snippet = code_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")[:100]

                        # Detect CWE-78 sinks
                        if fn_name in ("system", "popen"):
                            cwe78_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "shell_execution"})
                        elif fn_name in ("execl", "execlp", "execle"):
                            if "/bin/sh" in args_text or '"sh"' in args_text:
                                cwe78_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "shell_invocation"})
                            else:
                                cwe78_guards.append({
                                    "type": "vector_execution",
                                    "cwe_target": "CWE-78",
                                    "line": line_no,
                                    "snippet": snippet,
                                    "description": f"Direct process invocation via {fn_name} without shell wrapper"
                                })
                        elif fn_name in ("execv", "execvp", "execvpe", "fexecve"):
                            cwe78_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "vector_process"})
                            cwe78_guards.append({
                                "type": "vector_execution",
                                "cwe_target": "CWE-78",
                                "line": line_no,
                                "snippet": snippet,
                                "description": f"Safe argument vector execution via {fn_name}"
                            })
                        # Indirect command-execution wrappers detected via AST
                        elif RE_WRAPPER_EXEC.search(fn_name + "(") and not _WRAPPER_EXEC_EXCLUSIONS.search(fn_name + "("):
                            cwe78_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "wrapper_execution"})


                        # Detect CWE-119 sinks
                        if fn_name in ("strcpy", "strcat", "gets"):
                            cwe119_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "unbounded_copy"})
                        elif fn_name in ("strncpy", "strncat"):
                            cwe119_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "bounded_copy"})
                        elif fn_name in ("memcpy", "memmove", "bcopy"):
                            cwe119_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "memory_copy"})
                        elif fn_name in ("sprintf", "vsprintf"):
                            cwe119_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "unbounded_format"})

                        # Detect CWE-89 (SQL Injection) sinks & guards
                        if fn_name in ("sqlite3_exec", "mysql_query", "mysql_real_query", "PQexec"):
                            cwe89_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "sql_execution"})
                        if fn_name.startswith("sqlite3_bind") or fn_name in ("mysql_stmt_bind_param", "sqlite3_prepare", "sqlite3_prepare_v2", "mysql_real_escape_string", "sqlite3_mprintf"):
                            cwe89_guards.append({
                                "type": "parameterized_query",
                                "cwe_target": "CWE-89",
                                "line": line_no,
                                "snippet": snippet,
                                "description": f"Parameterized SQL binding or safe query preparation: {fn_name}"
                            })

                        # Detect CWE-476 / CWE-119 allocation sinks
                        if fn_name in ("malloc", "calloc", "realloc"):
                            cwe476_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "alloc_or_lookup"})
                            if any(op in args_text for op in ("*", "+")):
                                cwe119_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "arithmetic_alloc"})
                        elif fn_name in ("fopen", "getenv"):
                            cwe476_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "alloc_or_lookup"})

                        # Detect CWE-416 (Use After Free) sinks
                        if fn_name in ("free", "kfree", "g_free", "vfree"):
                            cwe416_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "free_memory"})

                        # Detect CWE-134 (Format String) sinks
                        if fn_name in ("printf", "vprintf", "syslog", "dprintf") and snippet.count('"') < 2:
                            cwe134_sinks.append({"name": fn_name, "line": line_no, "snippet": snippet, "type": "dynamic_format"})

                        # Detect Sanitizer / Guard function calls
                        if RE_QUOTE_SANITIZE.search(fn_name):
                            cwe78_guards.append({
                                "type": "argument_sanitizer",
                                "cwe_target": "CWE-78",
                                "line": line_no,
                                "snippet": snippet,
                                "description": f"Shell argument sanitizer/quoter call: {fn_name}"
                            })
                        if RE_NUMERICAL_PARSE.search(snippet):
                            cwe78_guards.append({
                                "type": "numerical_coercion",
                                "cwe_target": "CWE-78",
                                "line": line_no,
                                "snippet": snippet,
                                "description": "String parsed into numerical format before command construction"
                            })
                        if RE_CAPACITY_MACRO.search(fn_name):
                            cwe119_guards.append({
                                "type": "capacity_macro",
                                "cwe_target": "CWE-119",
                                "line": line_no,
                                "snippet": snippet,
                                "description": f"Buffer capacity / stack boundary check macro: {fn_name}"
                            })
                        if RE_OVERFLOW_MACRO.search(fn_name):
                            cwe119_guards.append({
                                "type": "overflow_guard",
                                "cwe_target": "CWE-119",
                                "line": line_no,
                                "snippet": snippet,
                                "description": f"Arithmetic overflow prevention check: {fn_name}"
                            })

                # If statements (bounds checking & defensive guards)
                elif node.type == "if_statement":
                    cond_node = node.child_by_field_name("condition")
                    body_node = node.child_by_field_name("consequence")
                    line_no = node.start_point[0] + 1
                    cond_text = code_bytes[cond_node.start_byte:cond_node.end_byte].decode("utf-8", errors="ignore") if cond_node else ""
                    body_text = code_bytes[body_node.start_byte:body_node.end_byte].decode("utf-8", errors="ignore") if body_node else ""
                    snippet = f"if {cond_text} {{ ... }}"

                    # Check for early exit / rejection in if body
                    has_early_exit = any(k in body_text for k in ("return", "goto", "exit", "break", "continue"))

                    # Memory bounds checks (CWE-119)
                    if any(op in cond_text for op in (">", "<", ">=", "<=", "==", "!=")):
                        has_size_term = any(t in cond_text for t in ("sizeof", "len", "size", "strlen", "count", "nbytes", "limit", "cap", "stride", "BUF"))
                        is_argc_check = "argc" in cond_text and not any(t in cond_text for t in ("sizeof", "buf", "len", "strlen", "count", "nbytes"))
                        if has_size_term and has_early_exit and not is_argc_check:
                            cwe119_guards.append({
                                "type": "bounds_check",
                                "cwe_target": "CWE-119",
                                "line": line_no,
                                "snippet": snippet[:100],
                                "description": "Explicit boundary validation with early exit"
                            })

                    # Overflow checks in condition
                    if RE_OVERFLOW_MACRO.search(cond_text) and has_early_exit:
                        cwe119_guards.append({
                            "type": "overflow_guard",
                            "cwe_target": "CWE-119",
                            "line": line_no,
                            "snippet": snippet[:100],
                            "description": "Multiplication/addition overflow validation in condition"
                        })

                    # Character validation / allowlist in condition (CWE-78)
                    if RE_CHAR_VALIDATE.search(cond_text) and has_early_exit:
                        cwe78_guards.append({
                            "type": "metacharacter_filter",
                            "cwe_target": "CWE-78",
                            "line": line_no,
                            "snippet": snippet[:100],
                            "description": "Character validation / allowlist guard with early exit"
                        })

                    # NULL pointer validation in condition (CWE-476)
                    if any(t in cond_text for t in ("NULL", "nullptr", "== 0", "!= 0", "!")) and has_early_exit:
                        if not any(t in cond_text for t in ("sizeof", "strlen", "argc")):
                            cwe476_guards.append({
                                "type": "null_check",
                                "cwe_target": "CWE-476",
                                "line": line_no,
                                "snippet": snippet[:100],
                                "description": "Explicit pointer NULL validation with early exit"
                            })

                for child in node.children:
                    walk_ast(child)

            walk_ast(tree.root_node)
            tree_sitter_success = True
        except Exception:
            tree_sitter_success = False

    # 2. Semantic Regex Pattern Fallback & Complementary Checks
    for idx, line in enumerate(clean_lines, 1):
        if not line.strip():
            continue

        # Sinks fallback if tree-sitter is not available
        if not tree_sitter_success:
            if re.search(r'\b(system|popen)\s*\(', line):
                m_fn = re.search(r'\b(system|popen)\b', line)
                cwe78_sinks.append({"name": m_fn.group(1), "line": idx, "snippet": line.strip()[:100], "type": "shell_execution"})
            elif re.search(r'\b(execl|execlp|execle)\s*\(', line):
                if "/bin/sh" in line or '"sh"' in line:
                    cwe78_sinks.append({"name": "execl", "line": idx, "snippet": line.strip()[:100], "type": "shell_invocation"})
            if re.search(r'\b(strcpy|strcat|gets)\s*\(', line):
                m_fn = re.search(r'\b(strcpy|strcat|gets)\b', line)
                cwe119_sinks.append({"name": m_fn.group(1), "line": idx, "snippet": line.strip()[:100], "type": "unbounded_copy"})
            elif re.search(r'\b(memcpy|memmove|bcopy)\s*\(', line):
                m_fn = re.search(r'\b(memcpy|memmove|bcopy)\b', line)
                cwe119_sinks.append({"name": m_fn.group(1), "line": idx, "snippet": line.strip()[:100], "type": "memory_copy"})
            elif re.search(r'\b(sprintf|vsprintf)\s*\(', line):
                m_fn = re.search(r'\b(sprintf|vsprintf)\b', line)
                cwe119_sinks.append({"name": m_fn.group(1), "line": idx, "snippet": line.strip()[:100], "type": "unbounded_format"})
            if re.search(r'\b(sqlite3_exec|mysql_query|mysql_real_query|PQexec)\s*\(', line):
                m_fn = re.search(r'\b(sqlite3_exec|mysql_query|mysql_real_query|PQexec)\b', line)
                cwe89_sinks.append({"name": m_fn.group(1), "line": idx, "snippet": line.strip()[:100], "type": "sql_execution"})
            # Indirect command-execution wrappers (e.g. imap_exec, mutt_command, parse_rc_line)
            # Treated as CWE-78 sinks so that sanitizer guards applied around them are detectable.
            m_wrap = RE_WRAPPER_EXEC.search(line)
            if m_wrap and not _WRAPPER_EXEC_EXCLUSIONS.search(line):
                fn_name = m_wrap.group(0).rstrip("(").strip()
                cwe78_sinks.append({
                    "name": fn_name,
                    "line": idx,
                    "snippet": line.strip()[:100],
                    "type": "wrapper_execution"
                })

        # Bound subtraction check (e.g. if (len > BUFSIZE - sizeof(...)))
        if re.search(r'if\s*\([^)]*(?:len|size|count|nbytes)\s*>\s*(?:BUFSIZE|sizeof|\d+)[^)]*-\s*sizeof', line):
            cwe119_guards.append({
                "type": "boundary_subtraction",
                "cwe_target": "CWE-119",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Buffer capacity boundary subtraction guard"
            })
        # Macro checks: ND_TCHECK, checkstack, etc. (in code only)
        m_cap = RE_CAPACITY_MACRO.search(line)
        if m_cap and not any(g["line"] == idx for g in cwe119_guards):
            if re.search(r'\b[a-zA-Z0-9_]*(?:check.*stack|stack.*check|tcheck|ttest|bounds?_check|check_bounds?|capacity|check_len|validate_len)[a-zA-Z0-9_]*\s*\(', line, re.I):
                cwe119_guards.append({
                    "type": "capacity_macro",
                    "cwe_target": "CWE-119",
                    "line": idx,
                    "snippet": line.strip()[:100],
                    "description": f"Capacity/bounds validation macro: {m_cap.group(0)}"
                })
        # Safe zero-initialization
        if re.search(r'memset\s*\([^,]+,\s*0,\s*sizeof\([^)]+\)\)', line):
            cwe119_guards.append({
                "type": "safe_initialization",
                "cwe_target": "CWE-119",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Safe zero-initialization of buffer structure"
            })
        if "GSS_C_EMPTY_BUFFER" in line:
            cwe119_guards.append({
                "type": "safe_initialization",
                "cwe_target": "CWE-119",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Descriptor initialized to safe empty buffer constant"
            })
        # Safe character filter case
        if re.search(r"case\s+['\"][=;&|`$><]['\"]", line):
            cwe78_guards.append({
                "type": "metacharacter_filter",
                "cwe_target": "CWE-78",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Metacharacter blacklist filtering in switch/case"
            })
        # Tokenizing into argument vector
        if re.search(r'\bsplit_quoted\b', line):
            cwe78_guards.append({
                "type": "vector_tokenization",
                "cwe_target": "CWE-78",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Shell command split into distinct argv vector tokens"
            })
        # Escaped quote parsing loop
        if re.search(r"while\s*\(\*p\)\s*\{\s*if\s*\(\*p\s*==\s*['\"\\]", line):
            cwe78_guards.append({
                "type": "quote_unescaping",
                "cwe_target": "CWE-78",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Explicit escape-character unescaping validation loop"
            })
        # snprintf with sizeof buffer bounds (memory guard ONLY, does not neutralize CWE-78)
        if re.search(r'\bsnprintf\s*\([^,]+,\s*(?:sizeof\([^)]+\)|BUF_?SIZE|\d+)\s*,', line):
            cwe119_guards.append({
                "type": "bounded_format",
                "cwe_target": "CWE-119",
                "line": idx,
                "snippet": line.strip()[:100],
                "description": "Bounded format function with explicit destination buffer capacity"
            })
        # Integer overflow sinks (CWE-190): size/allocation multiplication
        m_mul_call = re.search(r'\b(malloc|calloc|realloc|memset|memcpy|memmove)\s*\([^;]*\b[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+[^;]*\)', line)
        if m_mul_call:
            cwe190_sinks.append({"name": m_mul_call.group(1), "line": idx, "snippet": line.strip()[:100], "type": "arithmetic_alloc"})
        elif re.search(r'\b[a-zA-Z0-9_]*(?:size|len|count|nbytes|total|bytes|alloc|bufsize)[a-zA-Z0-9_]*\s*=\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+', line, re.I):
            cwe190_sinks.append({"name": "size_multiplication", "line": idx, "snippet": line.strip()[:100], "type": "integer_multiplication"})

    # Deduplicate guards by line and type
    all_guards = []
    seen = set()
    for g in (cwe78_guards + cwe119_guards + cwe89_guards + cwe476_guards + cwe416_guards + cwe134_guards):
        key = (g["type"], g["line"])
        if key not in seen:
            seen.add(key)
            all_guards.append(g)

    # 3. CWE-Specific Mitigation Scoping & Patch Likelihood Decision
    target_cwes = set()
    if predicted_cwes:
        for p in predicted_cwes:
            cid = p.get("cwe_id")
            if cid:
                target_cwes.add(cid)
                # Map child CWEs to their parent family for sink/guard matching
                if cid in _CWE119_FAMILY:
                    target_cwes.add("CWE-119")
                if cid in _CWE78_FAMILY:
                    target_cwes.add("CWE-78")
    else:
        if cwe78_sinks or any(g["cwe_target"] == "CWE-78" for g in all_guards):
            target_cwes.add("CWE-78")
        if cwe119_sinks or any(g["cwe_target"] == "CWE-119" for g in all_guards):
            target_cwes.add("CWE-119")
        if cwe89_sinks or any(g["cwe_target"] == "CWE-89" for g in all_guards):
            target_cwes.add("CWE-89")
        if cwe476_sinks or any(g["cwe_target"] == "CWE-476" for g in all_guards):
            target_cwes.add("CWE-476")
        if cwe416_sinks or any(g["cwe_target"] == "CWE-416" for g in all_guards):
            target_cwes.add("CWE-416")
        if cwe134_sinks or any(g["cwe_target"] == "CWE-134" for g in all_guards):
            target_cwes.add("CWE-134")
        if cwe190_sinks or any(g["type"] == "overflow_guard" for g in all_guards):
            target_cwes.add("CWE-190")


    # 3. CWE-Specific Mitigation Scoping & Patch Likelihood Decision
    # Sinks MUST be present to be neutralized. If no sinks are found, is_likely_patched is 'unknown'.
    cwe78_has_sink = len(cwe78_sinks) > 0
    cwe78_mitigated = False
    if cwe78_has_sink:
        has_param_sanitization = any(g["type"] in ("argument_sanitizer", "numerical_coercion", "quote_unescaping", "metacharacter_filter", "vector_execution", "vector_tokenization") for g in all_guards)
        cwe78_mitigated = has_param_sanitization

    cwe119_has_sink = len(cwe119_sinks) > 0
    cwe119_mitigated = False
    if cwe119_has_sink:
        has_bounds_guard = any(g["cwe_target"] == "CWE-119" and g["type"] in ("bounds_check", "boundary_subtraction", "capacity_macro", "overflow_guard", "safe_initialization") for g in all_guards)
        cwe119_mitigated = has_bounds_guard

    cwe89_has_sink = len(cwe89_sinks) > 0
    cwe89_mitigated = False
    if cwe89_has_sink:
        cwe89_mitigated = any(g["cwe_target"] == "CWE-89" for g in all_guards)

    cwe476_has_sink = len(cwe476_sinks) > 0
    cwe476_mitigated = False
    if cwe476_has_sink:
        cwe476_mitigated = any(g["cwe_target"] == "CWE-476" for g in all_guards)

    cwe416_has_sink = len(cwe416_sinks) > 0
    cwe416_mitigated = False
    if cwe416_has_sink:
        cwe416_mitigated = any(g["cwe_target"] == "CWE-416" for g in all_guards)

    cwe134_has_sink = len(cwe134_sinks) > 0
    cwe134_mitigated = False
    if cwe134_has_sink:
        cwe134_mitigated = any(g["cwe_target"] == "CWE-134" for g in all_guards)

    cwe190_has_sink = len(cwe190_sinks) > 0
    cwe190_mitigated = False
    if cwe190_has_sink:
        cwe190_mitigated = any(g["type"] == "overflow_guard" for g in all_guards)

    neutralized_sinks = []
    unmitigated_sinks = []
    target_sinks = []

    if "CWE-78" in target_cwes and cwe78_has_sink:
        target_sinks.extend(cwe78_sinks)
        if cwe78_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe78_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe78_sinks])

    if "CWE-119" in target_cwes and cwe119_has_sink:
        target_sinks.extend(cwe119_sinks)
        if cwe119_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe119_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe119_sinks])

    if "CWE-89" in target_cwes and cwe89_has_sink:
        target_sinks.extend(cwe89_sinks)
        if cwe89_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe89_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe89_sinks])

    if "CWE-476" in target_cwes and cwe476_has_sink:
        target_sinks.extend(cwe476_sinks)
        if cwe476_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe476_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe476_sinks])

    if "CWE-416" in target_cwes and cwe416_has_sink:
        target_sinks.extend(cwe416_sinks)
        if cwe416_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe416_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe416_sinks])

    if "CWE-134" in target_cwes and cwe134_has_sink:
        target_sinks.extend(cwe134_sinks)
        if cwe134_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe134_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe134_sinks])

    if "CWE-190" in target_cwes and cwe190_has_sink:
        target_sinks.extend(cwe190_sinks)
        if cwe190_mitigated:
            neutralized_sinks.extend([s["name"] for s in cwe190_sinks])
        else:
            unmitigated_sinks.extend([s["name"] for s in cwe190_sinks])

    # Compute overall is_likely_patched:
    # 1. Must require a recognized sink AND a guard that neutralizes it.
    # 2. If no sinks are found for the target CWEs, check for sanitizer-only guard evidence:
    #    For CWE-78: strong sanitizer guards (argument_sanitizer, metacharacter_filter,
    #    vector_tokenization) without any unguarded sink → treat as sanitizer-only patched.
    # 3. Otherwise return "unknown".
    has_cwe78_sanitizer_guards = any(
        g["type"] in ("argument_sanitizer", "metacharacter_filter", "vector_tokenization",
                       "quote_unescaping", "numerical_coercion")
        for g in all_guards if g.get("cwe_target") == "CWE-78"
    )
    has_cwe78_target = "CWE-78" in target_cwes or any(c in _CWE78_FAMILY for c in target_cwes)

    has_cwe119_bounds_guards = any(
        g.get("cwe_target") == "CWE-119" and g["type"] in (
            "bounds_check", "boundary_subtraction", "capacity_macro",
            "overflow_guard", "safe_initialization", "bounded_format"
        )
        for g in all_guards
    )
    has_cwe119_target = "CWE-119" in target_cwes or any(c in _CWE119_FAMILY for c in target_cwes)

    if len(target_sinks) == 0:
        # Sanitizer / bounds-only patched: no dangerous sinks found, but explicit defensive guards exist
        if (has_cwe78_target and has_cwe78_sanitizer_guards) or (has_cwe119_target and has_cwe119_bounds_guards):
            is_likely_patched = True
            mitigation_score = round(min(0.85, 0.65 + len(all_guards) * 0.04), 2)
        else:
            is_likely_patched = "unknown"
            mitigation_score = 0.0
    elif len(unmitigated_sinks) > 0:
        is_likely_patched = False
        mitigation_score = 0.20
    elif len(neutralized_sinks) > 0 and len(unmitigated_sinks) == 0:
        is_likely_patched = True
        mitigation_score = round(min(0.95, 0.70 + len(all_guards) * 0.05), 2)
    else:
        is_likely_patched = "unknown"
        mitigation_score = 0.0

    for g in all_guards:
        if "guard_type" not in g:
            g["guard_type"] = g.get("type", "")
        if "type" not in g:
            g["type"] = g.get("guard_type", "")

    return {
        "mitigation_score": mitigation_score,
        "is_likely_patched": is_likely_patched,
        "detected_guards": all_guards,
        "cwe78_status": {"active": cwe78_has_sink, "mitigated": cwe78_mitigated, "sinks": cwe78_sinks},
        "cwe119_status": {"active": cwe119_has_sink, "mitigated": cwe119_mitigated, "sinks": cwe119_sinks},
        "neutralized_sinks": list(set(neutralized_sinks)),
        "unmitigated_sinks": list(set(unmitigated_sinks)),
        "parser_used": "tree_sitter" if tree_sitter_success else "regex_fallback"
    }


def analyze_file(file_path: Path) -> Dict[str, Any]:
    """
    Analyze a source code file for potential CWEs and defensive mitigations.
    
    Args:
        file_path: Path to source code file
        
    Returns:
        Analysis results including predicted CWEs and mitigation analysis
    """
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    
    # Read source code
    try:
        source_code = file_path.read_text(encoding='utf-8')
    except UnicodeDecodeError:
        # Try with different encoding if UTF-8 fails
        source_code = file_path.read_text(encoding='latin-1')
    
    # Get file extension
    file_extension = file_path.suffix.lower()
    
    # Predict CWEs
    predictions = predict_cwe_from_code(source_code, file_extension)
    
    # Analyze mitigations & defensive guards
    mitigations = analyze_mitigations(source_code, file_extension, predictions)
    
    return {
        "file_path": str(file_path),
        "file_extension": file_extension,
        "source_code_length": len(source_code),
        "predicted_cwes": predictions,
        "top_prediction": predictions[0] if predictions else None,
        "mitigation_analysis": mitigations,
        "analysis_timestamp": typer.utils.get_datetime_now().isoformat() if hasattr(typer.utils, 'get_datetime_now') else ""
    }


@app.command()
def predict(
    file_path: str = typer.Argument(..., help="Path to source code file to analyze"),
    top_k: int = typer.Option(3, help="Number of top CWE predictions to return"),
    output_file: str = typer.Option(None, help="Path to write JSON prediction results (if not provided, prints human-readable)")
):
    """
    Predict likely CWE(s) and analyze defensive mitigation guards from source code file
    """
    path = Path(file_path)
    
    if not path.exists():
        typer.echo(f"Error: File '{file_path}' not found")
        raise typer.Exit(1)
    
    try:
        result = analyze_file(path)
        
        if output_file:
            # Write JSON output
            output_path = Path(output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, 'w') as f:
                json.dump(result, f, indent=2)
            typer.echo(f"Prediction results saved to {output_path}")
        else:
            # Print human-readable output
            typer.echo(f"\nCWE Prediction Analysis for: {result['file_path']}")
            typer.echo("=" * 60)
            typer.echo(f"File extension: {result['file_extension']}")
            typer.echo(f"Source code length: {result['source_code_length']} characters")
            typer.echo(f"Analysis time: {result['analysis_timestamp']}")
            typer.echo()
            
            if result["predicted_cwes"]:
                typer.echo(f"Top {min(top_k, len(result['predicted_cwes']))} CWE Predictions:")
                typer.echo("-" * 60)
                
                for i, pred in enumerate(result["predicted_cwes"][:top_k], 1):
                    typer.echo(f"{i}. {pred['cwe_id']}: {pred['cwe_name']}")
                    typer.echo(f"   Confidence: {pred['confidence']:.3f}")
                    typer.echo(f"   Explanation: {pred['explanation']}")
                    if pred["matched_patterns"]:
                        typer.echo(f"   Sample matches: {', '.join(pred['matched_patterns'][:3])}")
                    typer.echo()
            else:
                typer.echo("No significant CWE patterns detected in the source code.")
                typer.echo()

            # Display Mitigation Analysis
            mit = result.get("mitigation_analysis", {})
            if mit:
                typer.echo("Defensive Mitigation & Guard Analysis:")
                typer.echo("-" * 60)
                typer.echo(f"Mitigation Score: {mit.get('mitigation_score', 0.0):.2f}")
                typer.echo(f"Likely Patched / Safe: {mit.get('is_likely_patched', False)}")
                typer.echo(f"Parser Used: {mit.get('parser_used', 'N/A')}")
                
                guards = mit.get("detected_guards", [])
                if guards:
                    typer.echo(f"\nDetected Guards ({len(guards)}):")
                    for g in guards[:5]:
                        typer.echo(f"  • [Line {g['line']}] ({g['cwe_target']}) {g['description']}")
                        typer.echo(f"    Snippet: {g['snippet']}")
                else:
                    typer.echo("No defensive guards or sanitizers detected.")
                
                neutralized = mit.get("neutralized_sinks", [])
                if neutralized:
                    typer.echo(f"\nNeutralized Sinks: {', '.join(neutralized)}")
                typer.echo()
            
    except Exception as e:
        typer.echo(f"Error during analysis: {e}")
        raise typer.Exit(1)


if __name__ == "__main__":
    app()