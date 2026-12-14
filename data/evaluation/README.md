# Evaluation Dataset (Phase 1 Benchmark)

This directory contains the ground-truth benchmark dataset curated to evaluate the **CWE-aware Knowledge-level RAG** vulnerability detection and explanation pipeline against direct LLM inference and unboosted BM25 retrieval.

---

## 1. Overview & Purpose

To rigorously test our pipeline without confounding variables, this Phase-1 benchmark is designed to answer four empirical Research Questions (RQs):
- **RQ1 (CWE Prediction Accuracy)**: How accurately does the heuristic CWE predictor identify weakness classes from raw C source code?
- **RQ2 (BM25 vs CWE-Aware Retrieval)**: Does dynamic CWE-aware confidence boosting retrieve more relevant historical vulnerability knowledge than plain BM25?
- **RQ3 (Detection & Explanation Quality)**: How does Direct LLM inference compare against Plain BM25 RAG and CWE-Aware RAG in vulnerability classification and grounded explanation?
- **RQ4 (Component Isolation)**: What is the isolated contribution of the CWE predictor versus knowledge retrieval in reducing hallucination and false positives?

---

## 2. Dataset Composition & Scope

The Phase-1 dataset contains **exactly 40 samples across 20 vulnerable/patched function pairs**:

| Metric | Count | Description |
| :--- | :---: | :--- |
| **Total Samples** | **40** | Function-level C/C++ code samples |
| **Total Function Pairs** | **20** | Each pair comprises 1 vulnerable and 1 patched version of the same function |
| **Vulnerable Samples** | **20** | `ground_truth.vulnerable = true`, with labeled CWE and root cause |
| **Patched Samples** | **20** | `ground_truth.vulnerable = false`, `cwes = []`, with fix explanation |
| **Unique CVEs** | **16** | 16 real-world CVEs across prominent open-source projects |
| **CWE-78 Category Pairs** | **10** (20 samples) | Command injection & argument injection weaknesses |
| **CWE-119 Category Pairs** | **10** (20 samples) | Buffer bounds, memory index, and stack/heap boundary weaknesses |

### Multi-Pair CVEs
Some CVEs contribute more than one distinct function pair where a single vulnerability fix addressed multiple functions or distinct subroutines within the same repository:
- `CVE-2018-14357` (neomutt): Contributes `cmd_parse_lsub` (`cwe78_pair02`) and `compile_search` (`cwe78_pair03`).
- `CVE-2017-15924` (shadowsocks-libev): Contributes `construct_command_line` (`cwe78_pair04`) and `build_config` (`cwe78_pair05`).
- `CVE-2014-9114` (util-linux): Contributes `parse_token` (`cwe78_pair07`) and `save_dev` (`cwe78_pair08`).
- `CVE-2019-16718` (radare2): Contributes `__filterShell` (`cwe78_pair09`) and `__filterQuotedShell` (`cwe78_pair10`).

### Definition & Scope of CWE-78 Category
In this benchmark, **CWE-78 is treated as the dataset's CWE-78-labelled command-injection category** as classified in Big-Vul and NVD records. This includes:
- Direct shell metacharacter injection into command strings passed to interpreters (`/bin/sh`, `system()`, etc.).
- Command-line argument injection and unescaped parameter formatting into command buffers and configuration files executed by subprocesses or protocol engines (such as IMAP command parsers).
- Incomplete blacklist filtering and quotation escaping routines designed to guard shell and command execution.

We do **not** overclaim that every single example in this category is a conventional `/bin/sh` OS-shell execution; rather, all examples reflect real-world instances where untrusted data corrupts command structure or parameter parsing.

---

## 3. Zero-Leakage Guarantee

To prevent benchmark contamination and ensure genuine generalization, strict zero-leakage checks are enforced:

### A. CVE-ID Disjointness
- **Frozen Knowledge Base (13 items in `data/knowledge_base/knowledge_items.jsonl`)**:
  - **CWE-78 (8 CVEs)**: `CVE-1999-0067`, `CVE-2001-1583`, `CVE-2002-0061`, `CVE-2002-1660`, `CVE-2002-1898`, `CVE-2003-0041`, `CVE-2004-2732`, `CVE-2005-2368`
  - **CWE-119 (5 CVEs)**: `CVE-1999-0002`, `CVE-1999-0027`, `CVE-1999-0332`, `CVE-1999-0349`, `CVE-1999-0802`
- **Evaluation Dataset (16 unique CVEs)**:
  - `CVE-2011-0530`, `CVE-2012-1571`, `CVE-2014-9114`, `CVE-2015-8631`, `CVE-2015-9059`, `CVE-2016-2324`, `CVE-2017-1000494`, `CVE-2017-13015`, `CVE-2017-15924`, `CVE-2017-5225`, `CVE-2017-6194`, `CVE-2018-11218`, `CVE-2018-14354`, `CVE-2018-14357`, `CVE-2019-1010296`, `CVE-2019-16718`
- **Result**:
  $$\text{Evaluation CVEs} \cap \text{KB CVEs} = \emptyset \quad (0\% \text{ overlap})$$

### B. Direct Content & Source-Code Disjointness
An automated lexical content audit verified that:
1. No evaluation target function name (`imap_subscribe`, `mainloop`, `mp_pack`, etc.) appears anywhere within the knowledge base text.
2. No non-trivial source code lines (>35 characters) from any evaluation sample appear anywhere within the knowledge base.
3. The knowledge base remains completely frozen in its verified 13-record state and has not been altered to favor the evaluation dataset.

---

## 4. Complete Dataset Inventory & Provenance

### CWE-78 (Command / Parameter Injection) — 10 Pairs (20 Samples)

| Pair ID | CVE ID | Project | Target Function | Fixing Commit (`version_after_fix`) | Vulnerable Base Commit (`version_before_fix`) | Flawed Construct & Fix Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `cwe78_pair01` | CVE-2018-14354 | `neomutt` | `imap_subscribe` | `95e80bf9ff10` | `51c4efb8ccae` | Unsanitized mailbox path formatted directly into IMAP command buffer. Fixed with `imap_quote_string`. |
| `cwe78_pair02` | CVE-2018-14357 | `neomutt` | `cmd_parse_lsub` | `e52393740334` | `9bfab3552230` | Unquoted IMAP list response mailbox name passed to command buffer. Fixed with strict quoting. |
| `cwe78_pair03` | CVE-2018-14357 | `neomutt` | `compile_search` | `e52393740334` | `9bfab3552230` | Unescaped search terms and delimiters in IMAP search command string. Fixed with quote escaping. |
| `cwe78_pair04` | CVE-2017-15924 | `shadowsocks-libev` | `construct_command_line` | `c67d275803dc` | `10a2d3e3cd76` | Untrusted server parameters passed unescaped to CLI argument buffer. Fixed with numerical validation. |
| `cwe78_pair05` | CVE-2017-15924 | `shadowsocks-libev` | `build_config` | `c67d275803dc` | `10a2d3e3cd76` | Untrusted parameters written into configuration files executed by daemon. Fixed with manager binding. |
| `cwe78_pair06` | CVE-2015-9059 | `picocom` | `run_cmd` | `1ebc60b20fbe` | `d06875591ec9` | File transfer commands executed via shell string without escaping. Fixed with explicit `argv` array execution. |
| `cwe78_pair07` | CVE-2014-9114 | `util-linux` | `parse_token` | `89e90ae7b282` | `cca51b9e4546` | Incomplete quote parsing in blkid probe tokens allowed escaped quote injection. Fixed with quote unescaping. |
| `cwe78_pair08` | CVE-2014-9114 | `util-linux` | `save_dev` | `89e90ae7b282` | `cca51b9e4546` | Device tag values written unquoted into blkid cache files. Fixed with `save_quoted` escaping routine. |
| `cwe78_pair09` | CVE-2019-16718 | `radare2` | `__filterShell` | `dd739f5a45b3` | `5411543a310a` | Incomplete blacklist in command filter omitted dangerous delimiters (`=`). Fixed by extending blacklist. |
| `cwe78_pair10` | CVE-2019-16718 | `radare2` | `__filterQuotedShell` | `dd739f5a45b3` | `5411543a310a` | Quoted shell filter allowed unescaped quotation marks and backslashes. Fixed with character escaping. |

### CWE-119 (Memory Buffer Bounds Operations) — 10 Pairs (20 Samples)

| Pair ID | CVE ID | Project | Target Function | Fixing Commit (`version_after_fix`) | Vulnerable Base Commit (`version_before_fix`) | Flawed Construct & Fix Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `cwe119_pair01` | CVE-2011-0530 | `nbd` | `mainloop` | `3ef52043861a` | `50e7e7e9378c` | Inverted sign check (`+ sizeof` vs `- sizeof`) allowed request size to overflow buffer. Fixed boundary logic. |
| `cwe119_pair02` | CVE-2018-11218 | `redis` | `mp_pack` | `5ccb6f7a791b` | `1eb08bcd4634` | Unbounded arguments packed into Lua stack causing stack buffer overflow. Fixed with `lua_checkstack`. |
| `cwe119_pair03` | CVE-2017-13015 | `tcpdump` | `eap_print` | `985122081165` | `cc356512f512` | Packet fields extracted without verifying remaining buffer length. Fixed with `ND_TCHECK_8BITS` bounds checks. |
| `cwe119_pair04` | CVE-2019-1010296 | `optee_os` | `syscall_cryp_obj_populate` | `b60e1cee406a` | `8f58cdbe4168` | Integer multiplication overflow leading to undersized buffer allocation. Fixed with `MUL_OVERFLOW`. |
| `cwe119_pair05` | CVE-2012-1571 | `file` | `cdf_read_short_sector_chain` | `1aec04dbf8a2` | `67d15218f057` | Used regular sector size instead of short sector size, reading past buffer bounds. Fixed sector calculation. |
| `cwe119_pair06` | CVE-2017-5225 | `libtiff` | `cpSeparate2ContigByRow` | `5c080298d59e` | `393881da1a7f` | Missing validation of `BitsPerSample` leading to heap buffer overflow during scanline read. Fixed with `bps == 8`. |
| `cwe119_pair07` | CVE-2015-8631 | `krb5` | `get_privs_2_svc` | `83ed75feba32` | `b863de7fbf08` | Uninitialized buffer descriptors causing invalid memory release and heap corruption. Fixed with `GSS_C_EMPTY_BUFFER`. |
| `cwe119_pair08` | CVE-2017-1000494 | `miniupnp` | `ParseNameValue` | `7aeb624b44f8` | `7492fe42c280` | Incomplete buffer initialization in XML parser leading to out-of-bounds pointer write. Fixed with `memset(0)`. |
| `cwe119_pair09` | CVE-2016-2324 | `git` | `show_object` | `de1e67d07038` | `bd64516aca4d` | Recursive path buffer concatenation caused buffer overflow on deep directory trees. Fixed with static pointers. |
| `cwe119_pair10` | CVE-2017-6194 | `radare2` | `load_bytes` | `72794dc3523b` | `ee59ad6d149d` | Missing null/capacity check on newly allocated buffer before writing bytes. Fixed with `if (!tbuf) return NULL;`. |

---

## 5. JSON Schema Specification

Each record in `dataset.jsonl` follows this strict JSON schema:

```json
{
  "sample_id": "cwe78_pair01_vuln",
  "pair_id": "cwe78_pair01",
  "pair_role": "vulnerable",
  "language": "c",
  "target_function": "imap_subscribe",
  "source_code": "int imap_subscribe(char *path, bool subscribe) { ... }",
  "ground_truth": {
    "vulnerable": true,
    "cwes": ["CWE-78"],
    "flawed_construct": "snprintf(mbox, sizeof(mbox), ...)",
    "root_cause": "Unsanitized mailbox path formatted directly into IMAP command buffer."
  },
  "provenance": {
    "source_dataset": "Big-Vul",
    "original_cve": "CVE-2018-14354",
    "project": "neomutt",
    "repository": "https://github.com/neomutt/neomutt",
    "commit": "95e80bf9ff10f68cb6443f760b85df4117cb15eb",
    "fixing_commit": "95e80bf9ff10f68cb6443f760b85df4117cb15eb",
    "vulnerable_commit": "51c4efb8ccae3dab550fe8909fc76fb2462f0a89",
    "url_or_reference": "https://github.com/neomutt/neomutt/commit/95e80bf9ff10f68cb6443f760b85df4117cb15eb"
  }
}
```

For patched samples:
- `pair_role`: `"patched"`
- `ground_truth.vulnerable`: `false`
- `ground_truth.cwes`: `[]`
- `ground_truth.flawed_construct`: `null`
- `ground_truth.root_cause`: Explains the fix mechanism applied.

---

## 6. How to Run the Verification Audit

To independently audit and verify this dataset at any time:

```bash
python3 scratch/audit_dataset.py
```
