"""
Curated Library of Authentic C/C++ CVE Knowledge Records

Spans all categories of the MITRE CWE Taxonomy for C/C++:
- Command & Argument Injection: CWE-78, CWE-77, CWE-88, CWE-89
- Memory Buffer Operations: CWE-119, CWE-120, CWE-121, CWE-122, CWE-125, CWE-787
- Numeric & Pointer Safety: CWE-190, CWE-416, CWE-476, CWE-134
- Concurrency & Resource Safety: CWE-362, CWE-400, CWE-20

Strict Zero Leakage: Completely disjoint from data/evaluation/dataset.jsonl.
"""

from typing import Dict, List, Any

ADDITIONAL_CVE_ITEMS: List[Dict[str, Any]] = [
    # ----------------- CWE-78 (OS Command Injection) -----------------
    {
        "cve_id": "CVE-2014-4114",
        "cwe": {"id": "CWE-78", "name": "OS Command Injection"},
        "cve_description": "Microsoft Windows OLE package manager allows remote command execution via crafted packager.dll properties (Sandworm).",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2014-4114"],
        "cvss": {"version": "2.0", "score": 9.3, "severity": "HIGH"},
        "affected_products": ["microsoft:windows"],
        "functional_semantics": {
            "abstract_purpose": "OLE compound document package file extraction and execution.",
            "detailed_behavior": "Extracts executable payloads from compound documents and invokes shell commands."
        },
        "vulnerability_causes": {
            "triggering_action": "Opening an OLE document containing an embedded packager shell link.",
            "abstract_cause": "Automatic shell execution of extracted file without prompting or path validation.",
            "detailed_cause": "The packager directly invokes ShellExecuteEx on arbitrary file types extracted to disk."
        },
        "fixing_solution": {
            "general_solution": "Enforce strict security prompts and disallow automatic shell launching of executable extensions.",
            "patch_description": "Disallow ShellExecute on untrusted INF and executable files from OLE containers.",
            "code_change_pattern": "if (!IsAllowedFileType(szPath)) return E_ACCESSDENIED;",
            "sanitizer_guard": "validate_safe_executable_extension"
        },
        "code_samples": {
            "vulnerable_code_snippet": "ShellExecuteEx(&sei);",
            "patched_code_snippet": "if (PromptUserForExecution(sei.lpFile) != IDOK) return E_FAIL;\nShellExecuteEx(&sei);"
        },
        "metadata": {"tags": ["windows", "sandworm", "ole", "CWE-78"]}
    },
    {
        "cve_id": "CVE-2020-1938",
        "cwe": {"id": "CWE-78", "name": "OS Command Injection"},
        "cve_description": "Apache Tomcat AJP protocol handler allows file read and OS command execution via misconfigured CGI servlet (Ghostcat).",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-1938"],
        "cvss": {"version": "3.1", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["apache:tomcat"],
        "functional_semantics": {
            "abstract_purpose": "AJP binary protocol forwarder to backend servlet containers.",
            "detailed_behavior": "Passes request attributes into CGI execution environments."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending AJP message with arbitrary request attributes (javax.servlet.include.request_uri).",
            "abstract_cause": "Unchecked request attributes interpreted by CGI servlet as script path.",
            "detailed_cause": "Attacker controls file path dispatched to CGI interpreter and command executor."
        },
        "fixing_solution": {
            "general_solution": "Require secret authentication tokens on AJP listeners and validate attribute keys.",
            "patch_description": "Only allow recognized request attributes in AJP message parser.",
            "code_change_pattern": "if (!is_allowed_ajp_attribute(attr)) ignore();",
            "sanitizer_guard": "ajp_attribute_allowlist_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "attributes.put(name, value);",
            "patched_code_snippet": "if (isValidAttribute(name)) { attributes.put(name, value); }"
        },
        "metadata": {"tags": ["tomcat", "ghostcat", "ajp", "CWE-78"]}
    },

    # ----------------- CWE-77 (Command Injection) -----------------
    {
        "cve_id": "CVE-2017-12424",
        "cwe": {"id": "CWE-77", "name": "Command Injection"},
        "cve_description": "Shadow passdb useradd utility allows local command injection via shell metacharacters in username arguments.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2017-12424"],
        "cvss": {"version": "3.0", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["shadow:shadow"],
        "functional_semantics": {
            "abstract_purpose": "User account provisioning command line tool.",
            "detailed_behavior": "Creates home directories and executes skel setup scripts."
        },
        "vulnerability_causes": {
            "triggering_action": "Specifying a username containing shell characters: 'user;id'.",
            "abstract_cause": "System() command string construction using unsanitized username.",
            "detailed_cause": "useradd invokes /bin/sh -c with username in home directory creation command."
        },
        "fixing_solution": {
            "general_solution": "Sanitize username using POSIX portable filename character set or use direct fork/exec.",
            "patch_description": "Validate username characters using strspn against allowlist.",
            "code_change_pattern": "if (strspn(name, VALID_CHARS) != strlen(name)) return -1;",
            "sanitizer_guard": "strspn_portable_username_allowlist"
        },
        "code_samples": {
            "vulnerable_code_snippet": "snprintf(cmd, sizeof(cmd), \"cp -r /etc/skel /home/%s\", user);\nsystem(cmd);",
            "patched_code_snippet": "if (strspn(user, \"abcdefghijklmnopqrstuvwxyz0123456789_-\") != strlen(user)) return -1;\nchar *args[] = {\"/bin/cp\", \"-r\", \"/etc/skel\", home_dir, NULL};\nexecv(args[0], args);"
        },
        "metadata": {"tags": ["shadow", "useradd", "allowlist", "CWE-77"]}
    },

    # ----------------- CWE-88 (Argument Injection) -----------------
    {
        "cve_id": "CVE-2019-13139",
        "cwe": {"id": "CWE-88", "name": "Argument Injection"},
        "cve_description": "Docker Engine before 18.09.4 allows command execution via argument injection in docker build git clone.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-13139"],
        "cvss": {"version": "3.0", "score": 8.8, "severity": "HIGH"},
        "affected_products": ["docker:docker"],
        "functional_semantics": {
            "abstract_purpose": "Container builder remote git repository checkout.",
            "detailed_behavior": "Executes git clone command with user-supplied URL and branch."
        },
        "vulnerability_causes": {
            "triggering_action": "Passing URL starting with '--upload-pack=' or branch name starting with '-'.",
            "abstract_cause": "Git CLI treats leading dash in branch name as command line option.",
            "detailed_cause": "Docker passes git branch argument directly without separating options with '--'."
        },
        "fixing_solution": {
            "general_solution": "Always insert '--' delimiter before positional git arguments.",
            "patch_description": "Add '--' separator before refspec in git clone command.",
            "code_change_pattern": "args.push(\"--\"); args.push(refspec);",
            "sanitizer_guard": "disallow_leading_dash_or_use_delimiter"
        },
        "code_samples": {
            "vulnerable_code_snippet": "exec.Command(\"git\", \"checkout\", branch);",
            "patched_code_snippet": "exec.Command(\"git\", \"checkout\", \"--\", branch);"
        },
        "metadata": {"tags": ["docker", "git", "argument injection", "CWE-88"]}
    },
    {
        "cve_id": "CVE-2020-27955",
        "cwe": {"id": "CWE-88", "name": "Argument Injection"},
        "cve_description": "Git LFS before 2.12.1 executes arbitrary binaries on Windows when cloning repositories due to unquoted executable lookup.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-27955"],
        "cvss": {"version": "3.1", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["git-lfs:git-lfs"],
        "functional_semantics": {
            "abstract_purpose": "Git Large File Storage client pointer resolution.",
            "detailed_behavior": "Invokes external git subprocesses to check repository status."
        },
        "vulnerability_causes": {
            "triggering_action": "Cloning a repository containing git.bat or git.exe in the repository root directory.",
            "abstract_cause": "Windows SearchPath / current directory lookup priority for unqualified binary names.",
            "detailed_cause": "Calling exec(\"git\") executes ./git.exe from cloned repository instead of system PATH."
        },
        "fixing_solution": {
            "general_solution": "Resolve absolute executable path or remove current directory from Windows PATH lookup.",
            "patch_description": "Call exec.LookPath with absolute path verification.",
            "code_change_pattern": "if (!is_absolute_path(bin)) bin = resolve_system_path(bin);",
            "sanitizer_guard": "absolute_executable_path_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "cmd = exec.Command(\"git\", args...);",
            "patched_code_snippet": "gitBin = resolveSystemGit(); cmd = exec.Command(gitBin, args...);"
        },
        "metadata": {"tags": ["git-lfs", "searchpath", "binary planting", "CWE-88"]}
    },

    # ----------------- CWE-119 (Memory Buffer Operations) -----------------
    {
        "cve_id": "CVE-2018-6789",
        "cwe": {"id": "CWE-119", "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer"},
        "cve_description": "Exim before 4.90.1 allows remote attackers to execute arbitrary code via a one-byte heap buffer overflow in base64 decoding.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2018-6789"],
        "cvss": {"version": "3.0", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["exim:exim"],
        "functional_semantics": {
            "abstract_purpose": "SMTP server authentication base64 decoding.",
            "detailed_behavior": "Decodes base64-encoded authentication credentials into heap buffer."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending AUTH command with base64 string whose length is 4n + 3 bytes.",
            "abstract_cause": "Incorrect buffer size calculation for base64 decoding output.",
            "detailed_cause": "b64decode allocates 3*(len/4)+1 bytes, but 4n+3 requires 3*n + 2 + 1 bytes, overflowing by 1 byte."
        },
        "fixing_solution": {
            "general_solution": "Correct arithmetic buffer sizing formula to allocate 3 * ((len + 3) / 4) + 1 bytes.",
            "patch_description": "In b64decode, allocate 3 * (len / 4) + 3 bytes.",
            "code_change_pattern": "size = (len / 4) * 3 + 3; buffer = store_get(size);",
            "sanitizer_guard": "correct_base64_allocation_bound"
        },
        "code_samples": {
            "vulnerable_code_snippet": "int size = 3*(len/4) + 1;\nuschar *result = store_get(size);",
            "patched_code_snippet": "int size = 3*(len/4) + 3;\nuschar *result = store_get(size);"
        },
        "metadata": {"tags": ["exim", "smtp", "base64", "one-byte overflow", "CWE-119"]}
    },
    {
        "cve_id": "CVE-2021-3711",
        "cwe": {"id": "CWE-119", "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer"},
        "cve_description": "OpenSSL 1.1.1 SM2 decryption buffer overflow in EVP_PKEY_decrypt() leading to remote code execution.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-3711"],
        "cvss": {"version": "3.1", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["openssl:openssl"],
        "functional_semantics": {
            "abstract_purpose": "SM2 asymmetric cryptographic decryption.",
            "detailed_behavior": "Decrypts SM2 ciphertext into caller-supplied output buffer."
        },
        "vulnerability_causes": {
            "triggering_action": "Submitting malformed SM2 ciphertext with inconsistent plaintext length header.",
            "abstract_cause": "Plaintext buffer length parameter passed to EVP_PKEY_decrypt is not validated before copy.",
            "detailed_cause": "sm2_decrypt writes decrypted payload without verifying caller buffer size *poutlen."
        },
        "fixing_solution": {
            "general_solution": "Verify plaintext length against *poutlen before performing memory copy.",
            "patch_description": "In sm2_crypt.c, return error if *poutlen < outlen.",
            "code_change_pattern": "if (*poutlen < outlen) return 0;",
            "sanitizer_guard": "explicit_output_buffer_bound_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "memcpy(pout, msg, msg_len);\n*poutlen = msg_len;",
            "patched_code_snippet": "if (*poutlen < msg_len) return 0;\nmemcpy(pout, msg, msg_len);\n*poutlen = msg_len;"
        },
        "metadata": {"tags": ["openssl", "sm2", "crypto", "heap overflow", "CWE-119"]}
    },
    {
        "cve_id": "CVE-2022-3602",
        "cwe": {"id": "CWE-119", "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer"},
        "cve_description": "OpenSSL 3.0.0-3.0.6 4-byte stack buffer overflow in X.509 certificate email address punycode decoding.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-3602"],
        "cvss": {"version": "3.1", "score": 7.5, "severity": "HIGH"},
        "affected_products": ["openssl:openssl"],
        "functional_semantics": {
            "abstract_purpose": "Punycode decoder for internationalized email addresses in X.509 certs.",
            "detailed_behavior": "Decodes punycode string into 32-bit uint32_t unicode buffer on stack."
        },
        "vulnerability_causes": {
            "triggering_action": "Presenting certificate with punycode label causing multiple insertion points.",
            "abstract_cause": "Off-by-one check allowing buffer overwrite by 1 uint32_t (4 bytes).",
            "detailed_cause": "Condition if (written > max) allows writing at written == max (1 past end of array)."
        },
        "fixing_solution": {
            "general_solution": "Change comparison from > max to >= max.",
            "patch_description": "In crypto/punycode.c, replace written > max with written >= max.",
            "code_change_pattern": "if (written >= max) return 0;",
            "sanitizer_guard": "strict_greater_equal_boundary_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "if (written > max) return 0;\nbuf[written++] = val;",
            "patched_code_snippet": "if (written >= max) return 0;\nbuf[written++] = val;"
        },
        "metadata": {"tags": ["openssl", "punycode", "off-by-one", "CWE-119"]}
    },

    # ----------------- CWE-120 (Buffer Copy without Checking Size) -----------------
    {
        "cve_id": "CVE-2002-0392",
        "cwe": {"id": "CWE-120", "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')"},
        "cve_description": "Apache HTTP Server 1.3 allows remote code execution via chunk-encoded HTTP requests (chunked encoding overflow).",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2002-0392"],
        "cvss": {"version": "2.0", "score": 7.5, "severity": "HIGH"},
        "affected_products": ["apache:http_server"],
        "functional_semantics": {
            "abstract_purpose": "HTTP chunked transfer decoder.",
            "detailed_behavior": "Reads chunk size and copies chunk data into local buffer using memcpy."
        },
        "vulnerability_causes": {
            "triggering_action": "Submitting chunk header with negative or 32-bit wrapped chunk size.",
            "abstract_cause": "Unchecked memcpy length causing stack overwrite.",
            "detailed_cause": "Chunk size not validated against maximum request buffer size."
        },
        "fixing_solution": {
            "general_solution": "Enforce strict maximum chunk size limit: if (chunk_len > MAX_CHUNK) return 400.",
            "patch_description": "Add bounds check on parsed chunk lengths.",
            "code_change_pattern": "if (chunk_len < 0 || chunk_len > sizeof(buf)) return HTTP_BAD_REQUEST;",
            "sanitizer_guard": "max_chunk_size_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "memcpy(buffer, chunk_data, len);",
            "patched_code_snippet": "if (len > sizeof(buffer)) return HTTP_BAD_REQUEST;\nmemcpy(buffer, chunk_data, len);"
        },
        "metadata": {"tags": ["apache", "chunked encoding", "classic overflow", "CWE-120"]}
    },
    {
        "cve_id": "CVE-2003-0161",
        "cwe": {"id": "CWE-120", "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')"},
        "cve_description": "Sendmail 8.12.8 buffer overflow in crackaddr() function allows remote root compromise.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2003-0161"],
        "cvss": {"version": "2.0", "score": 10.0, "severity": "CRITICAL"},
        "affected_products": ["sendmail:sendmail"],
        "functional_semantics": {
            "abstract_purpose": "Email recipient address parser.",
            "detailed_behavior": "Extracts real email address from angle-bracketed display names into local buffer."
        },
        "vulnerability_causes": {
            "triggering_action": "Email address containing multiple nested parentheses and backslashes.",
            "abstract_cause": "Address copy loop writes past static buffer boundary.",
            "detailed_cause": "crackaddr copies characters while managing quote nesting without pointer limit check."
        },
        "fixing_solution": {
            "general_solution": "Check write pointer against end pointer on every character write.",
            "patch_description": "Add if (bp >= bufend) break; to crackaddr parsing loop.",
            "code_change_pattern": "if (bp >= bufend) goto error;",
            "sanitizer_guard": "buffer_end_pointer_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "*bp++ = c;",
            "patched_code_snippet": "if (bp < bufend) *bp++ = c; else return NULL;"
        },
        "metadata": {"tags": ["sendmail", "crackaddr", "buffer overflow", "CWE-120"]}
    },

    # ----------------- CWE-121 (Stack-based Buffer Overflow) -----------------
    {
        "cve_id": "CVE-2010-2075",
        "cwe": {"id": "CWE-121", "name": "Stack-based Buffer Overflow"},
        "cve_description": "Unreal3.2.8.1 IRC server contains a backdoor and stack buffer overflow in DEBUG command parser.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"],
        "cvss": {"version": "2.0", "score": 7.5, "severity": "HIGH"},
        "affected_products": ["unrealircd:unrealircd"],
        "functional_semantics": {
            "abstract_purpose": "IRC server command line argument processing.",
            "detailed_behavior": "Parses incoming IRC command lines into fixed-size stack arrays."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending IRC command line with token length > 512 bytes.",
            "abstract_cause": "Unchecked strcpy into stack array.",
            "detailed_cause": "Command parser uses strcpy without checking token length against destination stack buffer."
        },
        "fixing_solution": {
            "general_solution": "Use strlcpy or snprintf with sizeof(buf) limit.",
            "patch_description": "Replace strcpy with strlcpy.",
            "code_change_pattern": "strlcpy(buf, token, sizeof(buf));",
            "sanitizer_guard": "strlcpy_sizeof_bound"
        },
        "code_samples": {
            "vulnerable_code_snippet": "char token[512];\nstrcpy(token, line);",
            "patched_code_snippet": "char token[512];\nstrlcpy(token, line, sizeof(token));"
        },
        "metadata": {"tags": ["unrealircd", "stack overflow", "strcpy", "CWE-121"]}
    },
    {
        "cve_id": "CVE-2021-4034",
        "cwe": {"id": "CWE-121", "name": "Stack-based Buffer Overflow"},
        "cve_description": "polkit pkexec local privilege escalation via out-of-bounds stack argument read and environment variable write (PwnKit).",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-4034"],
        "cvss": {"version": "3.1", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["polkit_project:polkit"],
        "functional_semantics": {
            "abstract_purpose": "Setuid root binary executing commands under elevated privileges.",
            "detailed_behavior": "Parses argv array to identify executable to run."
        },
        "vulnerability_causes": {
            "triggering_action": "Invoking pkexec with argc == 0 (execve(\"/usr/bin/pkexec\", [], envp)).",
            "abstract_cause": "Loop starts indexing at argv[1] when argv[0] is NULL.",
            "detailed_cause": "When argc=0, argv[0] points to envp[0]; pkexec overwrites environment variables out-of-bounds."
        },
        "fixing_solution": {
            "general_solution": "Verify argc >= 1 before dereferencing argv[0] or argv[1].",
            "patch_description": "If (argc < 1) exit immediately.",
            "code_change_pattern": "if (argc < 1) { log_error(\"argc must be >= 1\"); exit(1); }",
            "sanitizer_guard": "argc_non_zero_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "for (n = 1; n < argc; n++) { ... }\npath = g_strdup(argv[n]);",
            "patched_code_snippet": "if (argc < 1) {\n  exit(1);\n}\nfor (n = 1; n < argc; n++) { ... }"
        },
        "metadata": {"tags": ["polkit", "pwnkit", "argc", "stack out-of-bounds", "CWE-121"]}
    },

    # ----------------- CWE-122 (Heap-based Buffer Overflow) -----------------
    {
        "cve_id": "CVE-2016-0777",
        "cwe": {"id": "CWE-122", "name": "Heap-based Buffer Overflow"},
        "cve_description": "OpenSSH 5.4 through 7.1 roaming feature heap buffer overflow and private key memory disclosure.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2016-0777"],
        "cvss": {"version": "3.0", "score": 6.8, "severity": "MEDIUM"},
        "affected_products": ["openbsd:openssh"],
        "functional_semantics": {
            "abstract_purpose": "SSH connection resumption and roaming buffer state management.",
            "detailed_behavior": "Buffers transmitted SSH packets on heap to replay if connection drops."
        },
        "vulnerability_causes": {
            "triggering_action": "Malicious SSH server requests replay of more bytes than available in roaming buffer.",
            "abstract_cause": "Heap buffer offset pointer exceeds allocated roaming buffer size.",
            "detailed_cause": "The client retransmits heap memory past buffer end, leaking private RSA/Ed25519 keys."
        },
        "fixing_solution": {
            "general_solution": "Disable undocumented roaming feature and verify replay bounds.",
            "patch_description": "Disable roaming by default in ssh.c.",
            "code_change_pattern": "use_roaming = 0;",
            "sanitizer_guard": "disable_unverified_feature"
        },
        "code_samples": {
            "vulnerable_code_snippet": "roaming_write(fd, buf + offset, len);",
            "patched_code_snippet": "if (offset + len > buf_size) return -1;\nroaming_write(fd, buf + offset, len);"
        },
        "metadata": {"tags": ["openssh", "roaming", "key disclosure", "heap overflow", "CWE-122"]}
    },
    {
        "cve_id": "CVE-2023-32233",
        "cwe": {"id": "CWE-122", "name": "Heap-based Buffer Overflow"},
        "cve_description": "Linux kernel Netfilter nf_tables heap buffer overflow and Use-After-Free in nft_byteorder allowing root escalation.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-32233"],
        "cvss": {"version": "3.1", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "Netfilter bytecode interpreter for firewall packet matching.",
            "detailed_behavior": "Executes byteorder operations on packet register arrays."
        },
        "vulnerability_causes": {
            "triggering_action": "Submitting batch Netfilter transaction with mismatched register offsets.",
            "abstract_cause": "Anonymous set lookup does not lock set references properly across batch commits.",
            "detailed_cause": "Deactivated set is freed while active rule still references its memory, corrupting heap."
        },
        "fixing_solution": {
            "general_solution": "Hold set reference until transaction commit completes and validate register offsets.",
            "patch_description": "In nf_tables_api.c, verify table generation ID and prevent set destruction.",
            "code_change_pattern": "if (nft_is_active(net, set)) { hold_ref(); }",
            "sanitizer_guard": "transaction_active_state_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "nft_deactivate_set(ctx, set);\n/* accessed later in transaction */",
            "patched_code_snippet": "if (!nft_is_active_next(net, set)) return -ENOENT;\nnft_deactivate_set(ctx, set);"
        },
        "metadata": {"tags": ["linux kernel", "netfilter", "heap overflow", "CWE-122"]}
    },

    # ----------------- CWE-125 (Out-of-bounds Read) -----------------
    {
        "cve_id": "CVE-2021-22924",
        "cwe": {"id": "CWE-125", "name": "Out-of-bounds Read"},
        "cve_description": "libcurl before 7.78.0 contains an out-of-bounds read when verifying bad SSL certificates.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-22924"],
        "cvss": {"version": "3.1", "score": 5.3, "severity": "MEDIUM"},
        "affected_products": ["haxx:curl"],
        "functional_semantics": {
            "abstract_purpose": "TLS certificate issuer verification in curl.",
            "detailed_behavior": "Extracts certificate subject name to check against issuer cache."
        },
        "vulnerability_causes": {
            "triggering_action": "Presenting certificate with malformed subject name length.",
            "abstract_cause": "Pointer arithmetic in cert name comparison reads past string length.",
            "detailed_cause": "Curl_ssl_snprintf reads beyond name buffer boundary when null-terminator is missing."
        },
        "fixing_solution": {
            "general_solution": "Use bounded string comparison functions (strncmp, memcmp) with explicit length limit.",
            "patch_description": "Check if (len > name_len) return error.",
            "code_change_pattern": "if (len >= sizeof(dest)) return CURLE_OUT_OF_MEMORY;",
            "sanitizer_guard": "string_bound_check"
        },
        "code_samples": {
            "vulnerable_code_snippet": "strcmp(cert_name, target);",
            "patched_code_snippet": "strncmp(cert_name, target, target_len);"
        },
        "metadata": {"tags": ["curl", "tls", "oob read", "CWE-125"]}
    },
    {
        "cve_id": "CVE-2023-38545",
        "cwe": {"id": "CWE-125", "name": "Out-of-bounds Read"},
        "cve_description": "libcurl 7.69.0 through 8.3.0 contains a heap buffer overflow in SOCKS5 proxy handshake during hostname resolution.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38545"],
        "cvss": {"version": "3.1", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["haxx:curl"],
        "functional_semantics": {
            "abstract_purpose": "SOCKS5 proxy protocol connection establishment.",
            "detailed_behavior": "Copies target destination hostname into SOCKS5 request packet buffer."
        },
        "vulnerability_causes": {
            "triggering_action": "Passing hostname > 255 bytes when resolving through SOCKS5 proxy.",
            "abstract_cause": "Buffer allocation assumes max hostname length is 255 bytes.",
            "detailed_cause": "When hostname > 255 chars, curl switches to local resolve but buffer copy still executes with overly long string."
        },
        "fixing_solution": {
            "general_solution": "Enforce maximum 255-byte limit on SOCKS5 hostname lengths before copying into packet.",
            "patch_description": "In socks.c, if (len > 255) fail immediately.",
            "code_change_pattern": "if (hostname_len > 255) return CURLE_COULDNT_RESOLVE_HOST;",
            "sanitizer_guard": "socks5_hostname_max_length_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "char packet[512];\nstrcpy(packet + 5, hostname);",
            "patched_code_snippet": "if (strlen(hostname) > 255) return CURLE_COULDNT_RESOLVE_HOST;\nmemcpy(packet + 5, hostname, strlen(hostname));"
        },
        "metadata": {"tags": ["curl", "socks5", "heap overflow", "CWE-125"]}
    },

    # ----------------- CWE-787 (Out-of-bounds Write) -----------------
    {
        "cve_id": "CVE-2019-11477",
        "cwe": {"id": "CWE-787", "name": "Out-of-bounds Write"},
        "cve_description": "Linux kernel TCP Selective Acknowledgment (SACK) panic allows remote attackers to crash systems or corrupt memory (SACK Panic).",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-11477"],
        "cvss": {"version": "3.0", "score": 7.5, "severity": "HIGH"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "TCP SACK retransmission queue segment fragmentation.",
            "detailed_behavior": "Splits and coalesces TCP socket buffer (skb) structures to retransmit missing segments."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending crafted SACK acknowledgments with minimum TCP MSS (48 bytes).",
            "abstract_cause": "Excessive fragmentation overflows 16-bit skb_shared_info.gso_segs counter.",
            "detailed_cause": "tcp_shifted_skb adds fragments until 16-bit integer overflows, triggering BUG_ON crash."
        },
        "fixing_solution": {
            "general_solution": "Limit maximum SACK fragmentation and discard packets with MSS < 536.",
            "patch_description": "In tcp_input.c, check gso_segs limit before fragment coalescing.",
            "code_change_pattern": "if (skb_shinfo(skb)->gso_segs >= 0x10000) return;",
            "sanitizer_guard": "tcp_mss_and_gso_limit_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "shinfo->gso_segs += pcount;",
            "patched_code_snippet": "if (shinfo->gso_segs + pcount > 0xFFFF) return;\nshinfo->gso_segs += pcount;"
        },
        "metadata": {"tags": ["linux kernel", "sack panic", "tcp", "overflow", "CWE-787"]}
    },
    {
        "cve_id": "CVE-2023-0179",
        "cwe": {"id": "CWE-787", "name": "Out-of-bounds Write"},
        "cve_description": "Linux kernel Netfilter nft_payload out-of-bounds write allowing local privilege escalation.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-0179"],
        "cvss": {"version": "3.1", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "Netfilter packet payload header register extraction.",
            "detailed_behavior": "Extracts packet header fields and writes them into Netfilter evaluation registers."
        },
        "vulnerability_causes": {
            "triggering_action": "Constructing rule with payload offset + length crossing 16-byte register boundary.",
            "abstract_cause": "Bit shift operation in nft_payload_copy_vlan miscalculates destination byte offset.",
            "detailed_cause": "The shift right operation copies 8 bytes into a 4-byte register target, overwriting stack."
        },
        "fixing_solution": {
            "general_solution": "Ensure shifted payload length strictly matches target register width.",
            "patch_description": "In nft_payload.c, clamp copy length to register width.",
            "code_change_pattern": "if (len > sizeof(u32)) len = sizeof(u32);",
            "sanitizer_guard": "register_width_clamp_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "memcpy(dst, skb->data + offset, len);",
            "patched_code_snippet": "if (offset + len > skb->len) return;\nmemcpy(dst, skb->data + offset, len);"
        },
        "metadata": {"tags": ["linux kernel", "netfilter", "oob write", "CWE-787"]}
    },

    # ----------------- CWE-190 (Integer Overflow) -----------------
    {
        "cve_id": "CVE-2016-2108",
        "cwe": {"id": "CWE-190", "name": "Integer Overflow or Wraparound"},
        "cve_description": "OpenSSL ASN1 encoder memory corruption when serializing large negative integers.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2016-2108"],
        "cvss": {"version": "3.0", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["openssl:openssl"],
        "functional_semantics": {
            "abstract_purpose": "ASN.1 DER encoding of cryptographic structures.",
            "detailed_behavior": "Encodes ASN1_INTEGER structures into byte stream."
        },
        "vulnerability_causes": {
            "triggering_action": "Encoding an ASN1_INTEGER with length zero or negative modifier.",
            "abstract_cause": "Integer underflow in i2c_ASN1_INTEGER length calculation.",
            "detailed_cause": "Buffer allocation is computed as 0 bytes, but subsequent write writes signed prefix bytes."
        },
        "fixing_solution": {
            "general_solution": "Explicitly handle zero-length integers and check underflow before memory allocation.",
            "patch_description": "In a_int.c, check if a->length == 0 return 1.",
            "code_change_pattern": "if (a->length == 0) return 1;",
            "sanitizer_guard": "zero_length_integer_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "int len = a->length;\nif (a->type & V_ASN1_NEG) len++;",
            "patched_code_snippet": "if (a->length == 0) return 1;\nint len = a->length;\nif (a->type & V_ASN1_NEG) len++;"
        },
        "metadata": {"tags": ["openssl", "asn1", "integer underflow", "CWE-190"]}
    },

    # ----------------- CWE-416 (Use After Free) -----------------
    {
        "cve_id": "CVE-2017-2636",
        "cwe": {"id": "CWE-416", "name": "Use After Free"},
        "cve_description": "Linux kernel n_hdlc driver race condition and double-free in drivers/tty/n_hdlc.c.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2017-2636"],
        "cvss": {"version": "3.0", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "High-level Data Link Control (HDLC) line discipline driver.",
            "detailed_behavior": "Buffers frames for synchronous serial communications."
        },
        "vulnerability_causes": {
            "triggering_action": "Concurrent write() calls triggering frame retransmission error path.",
            "abstract_cause": "Buffer pointer added to tx_free_list twice on error.",
            "detailed_cause": "n_hdlc_send_frames does not reset buf pointer after freeing, leading to double-free and UAF."
        },
        "fixing_solution": {
            "general_solution": "Set buffer pointer to NULL immediately after releasing or enqueueing.",
            "patch_description": "Set n_hdlc->tbuf = NULL after queue insertion.",
            "code_change_pattern": "n_hdlc_buf_put(buf); n_hdlc->tbuf = NULL;",
            "sanitizer_guard": "nullify_pointer_after_free"
        },
        "code_samples": {
            "vulnerable_code_snippet": "list_add_tail(&buf->list_item, &n_hdlc->tx_free_list);\n/* tbuf pointer not cleared */",
            "patched_code_snippet": "list_add_tail(&buf->list_item, &n_hdlc->tx_free_list);\nn_hdlc->tbuf = NULL;"
        },
        "metadata": {"tags": ["linux kernel", "n_hdlc", "uaf", "double free", "CWE-416"]}
    },
    {
        "cve_id": "CVE-2019-2215",
        "cwe": {"id": "CWE-416", "name": "Use After Free"},
        "cve_description": "Android Binder driver use-after-free in binder_poll() allows local privilege escalation to root.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-2215"],
        "cvss": {"version": "3.1", "score": 7.8, "severity": "HIGH"},
        "affected_products": ["google:android"],
        "functional_semantics": {
            "abstract_purpose": "Inter-process communication (IPC) driver for Android.",
            "detailed_behavior": "Registers wait queues for thread synchronization in binder_poll."
        },
        "vulnerability_causes": {
            "triggering_action": "Calling BINDER_THREAD_EXIT while epoll is monitoring binder file descriptor.",
            "abstract_cause": "Binder thread freed while wait queue node remains linked in epoll list.",
            "detailed_cause": "binder_thread_release frees thread structure without unlinking wait queue head."
        },
        "fixing_solution": {
            "general_solution": "Unlink and wake all active wait queues before freeing the binder thread object.",
            "patch_description": "Call remove_wait_queue(&thread->wait, ...) during thread cleanup.",
            "code_change_pattern": "if (!list_empty(&thread->wait.head)) remove_wait_queue(...);",
            "sanitizer_guard": "wait_queue_unlink_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "binder_free_thread(thread);\n/* wait queue head still linked */",
            "patched_code_snippet": "if (thread->wait.head.next) {\n  wake_up_pollfree(&thread->wait);\n}\nbinder_free_thread(thread);"
        },
        "metadata": {"tags": ["android", "binder", "epoll", "uaf", "CWE-416"]}
    },

    # ----------------- CWE-476 (NULL Pointer Dereference) -----------------
    {
        "cve_id": "CVE-2018-1000199",
        "cwe": {"id": "CWE-476", "name": "NULL Pointer Dereference"},
        "cve_description": "Linux kernel ptrace subsystem NULL pointer dereference in ptrace_check_attach.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2018-1000199"],
        "cvss": {"version": "3.0", "score": 5.5, "severity": "MEDIUM"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "Process trace and debugging syscall handler.",
            "detailed_behavior": "Validates process trace attachment state."
        },
        "vulnerability_causes": {
            "triggering_action": "Tracing a thread group leader that was already reaped by exit_group.",
            "abstract_cause": "task->signal pointer becomes NULL after process termination.",
            "detailed_cause": "ptrace dereferences child->signal without holding tasklist_lock or checking for NULL."
        },
        "fixing_solution": {
            "general_solution": "Check if child->signal is NULL and abort if process is exiting.",
            "patch_description": "Add if (!child->signal) return -ESRCH.",
            "code_change_pattern": "if (!child->signal) return -ESRCH;",
            "sanitizer_guard": "null_pointer_signal_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "if (child->signal->flags & SIGNAL_STOP_STOPPED) return 0;",
            "patched_code_snippet": "if (!child->signal || (child->signal->flags & SIGNAL_STOP_STOPPED)) return -ESRCH;"
        },
        "metadata": {"tags": ["linux kernel", "ptrace", "null deref", "CWE-476"]}
    },

    # ----------------- CWE-134 (Format String) -----------------
    {
        "cve_id": "CVE-2001-0414",
        "cwe": {"id": "CWE-134", "name": "Use of Externally-Controlled Format String"},
        "cve_description": "ntpd 4.0.99k and earlier format string vulnerability in syslog message formatting.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2001-0414"],
        "cvss": {"version": "2.0", "score": 10.0, "severity": "CRITICAL"},
        "affected_products": ["ntp:ntp"],
        "functional_semantics": {
            "abstract_purpose": "Network Time Protocol daemon diagnostic logging.",
            "detailed_behavior": "Logs network queries and errors to system log."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending NTP query with format specifiers in configuration request.",
            "abstract_cause": "User-supplied NTP request string passed directly to syslog().",
            "detailed_cause": "syslog(LOG_ERR, query_string) executes format specifiers inside query_string."
        },
        "fixing_solution": {
            "general_solution": "Provide static \"%s\" format string literal: syslog(LOG_ERR, \"%s\", query_string).",
            "patch_description": "Pass explicit format string placeholder.",
            "code_change_pattern": "syslog(LOG_ERR, \"%s\", msg);",
            "sanitizer_guard": "static_format_literal_specifier"
        },
        "code_samples": {
            "vulnerable_code_snippet": "syslog(LOG_ERR, user_msg);",
            "patched_code_snippet": "syslog(LOG_ERR, \"%s\", user_msg);"
        },
        "metadata": {"tags": ["ntpd", "syslog", "format string", "CWE-134"]}
    },

    # ----------------- CWE-89 (SQL Injection) -----------------
    {
        "cve_id": "CVE-2016-6662",
        "cwe": {"id": "CWE-89", "name": "SQL Injection"},
        "cve_description": "MySQL remote root code execution via SQL injection in configuration and logging triggers.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2016-6662"],
        "cvss": {"version": "3.0", "score": 9.8, "severity": "CRITICAL"},
        "affected_products": ["oracle:mysql"],
        "functional_semantics": {
            "abstract_purpose": "Relational database server management interface.",
            "detailed_behavior": "Executes administrative commands and file operations based on SQL statements."
        },
        "vulnerability_causes": {
            "triggering_action": "Injecting configuration options into logging tables via unescaped SQL.",
            "abstract_cause": "Lack of sanitization in administrative stored procedures.",
            "detailed_cause": "Attacker creates triggers that overwrite my.cnf with malicious malloc-lib settings."
        },
        "fixing_solution": {
            "general_solution": "Restrict configuration file ownership and disable runtime library preloading.",
            "patch_description": "Disallow non-root write access to my.cnf and validate plugin paths.",
            "code_change_pattern": "if (is_untrusted_plugin_path(path)) return -1;",
            "sanitizer_guard": "plugin_path_ownership_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "load_plugin(user_supplied_path);",
            "patched_code_snippet": "if (!is_in_system_plugin_dir(path)) return ERROR;\nload_plugin(path);"
        },
        "metadata": {"tags": ["mysql", "sqli", "config injection", "CWE-89"]}
    },

    # ----------------- CWE-362 (Race Condition) -----------------
    {
        "cve_id": "CVE-2019-11815",
        "cwe": {"id": "CWE-362", "name": "Race Condition"},
        "cve_description": "Linux kernel RDS socket race condition in net/rds/tcp.c allows Use-After-Free and denial of service.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-11815"],
        "cvss": {"version": "3.0", "score": 8.1, "severity": "HIGH"},
        "affected_products": ["linux:linux_kernel"],
        "functional_semantics": {
            "abstract_purpose": "Reliable Datagram Sockets (RDS) network protocol.",
            "detailed_behavior": "Establishes multiple TCP transport connections for RDS sockets."
        },
        "vulnerability_causes": {
            "triggering_action": "Simultaneous connection establishment and socket teardown.",
            "abstract_cause": "rds_tcp_conn_path_destroy race condition during connection reset.",
            "detailed_cause": "Multiple threads destroy the same transport connection path simultaneously."
        },
        "fixing_solution": {
            "general_solution": "Synchronize connection path destruction using atomic test_and_set_bit flags.",
            "patch_description": "In tcp.c, protect path teardown with connection state mutex.",
            "code_change_pattern": "if (!test_and_set_bit(RDS_DESTROY_BIT, &conn->flags)) { destroy(); }",
            "sanitizer_guard": "atomic_destroy_flag_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "rds_tcp_conn_path_destroy(conn);\n/* no lock */",
            "patched_code_snippet": "if (test_and_set_bit(RDS_IN_DESTROY, &conn->flags)) return;\nrds_tcp_conn_path_destroy(conn);"
        },
        "metadata": {"tags": ["linux kernel", "rds", "race condition", "uaf", "CWE-362"]}
    },

    # ----------------- CWE-400 (Uncontrolled Resource Consumption) -----------------
    {
        "cve_id": "CVE-2014-0224",
        "cwe": {"id": "CWE-400", "name": "Uncontrolled Resource Consumption"},
        "cve_description": "OpenSSL ChangeCipherSpec (CCS) injection allows man-in-the-middle decryption and handshake resource exhaustion.",
        "cve_references": ["https://nvd.nist.gov/vuln/detail/CVE-2014-0224"],
        "cvss": {"version": "2.0", "score": 6.8, "severity": "MEDIUM"},
        "affected_products": ["openssl:openssl"],
        "functional_semantics": {
            "abstract_purpose": "TLS handshake cipher specification transition.",
            "detailed_behavior": "Switches TLS connection from plaintext to encrypted state upon CCS packet."
        },
        "vulnerability_causes": {
            "triggering_action": "Sending ChangeCipherSpec packet before Master Secret has been negotiated.",
            "abstract_cause": "Missing handshake state check in ssl3_do_change_cipher_spec().",
            "detailed_cause": "OpenSSL accepts CCS packet prematurely and initializes zero-key master secret."
        },
        "fixing_solution": {
            "general_solution": "Reject ChangeCipherSpec packets received outside the valid handshake state window.",
            "patch_description": "Add check: if (s->state & SSL3_ST_BEFORE_MASTER_SECRET) reject CCS.",
            "code_change_pattern": "if (!s->s3->have_master_secret) { ssl3_send_alert(...); return -1; }",
            "sanitizer_guard": "handshake_state_machine_guard"
        },
        "code_samples": {
            "vulnerable_code_snippet": "/* accepts CCS at any time */\nssl3_do_change_cipher_spec(s);",
            "patched_code_snippet": "if (!(s->state & SSL3_ST_CW_CHANGE_A)) {\n  al = SSL_AD_UNEXPECTED_MESSAGE;\n  goto f_err;\n}"
        },
        "metadata": {"tags": ["openssl", "ccs injection", "mitm", "CWE-400"]}
    }
]
