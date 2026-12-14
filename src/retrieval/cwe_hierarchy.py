#!/usr/bin/env python3
"""
MITRE CWE Hierarchy Taxonomy Engine

Encodes the official MITRE CWE parent-child taxonomy graph for C/C++ software
security weaknesses. Calculates taxonomic graph distance, relationship match
types (exact, parent_child, sibling, grandparent_grandchild), and exponential
geometric decay boost multipliers for knowledge retrieval.

Author: Antigravity Team
Date: 2026-10-16
"""

import argparse
import json
import re
from collections import deque
from typing import Dict, List, Optional, Set, Tuple


# Official MITRE CWE Definitions for C/C++ Weaknesses
CWE_DEFINITIONS: Dict[str, Dict[str, str]] = {
    "CWE-119": {
        "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "description": "The software performs operations on a memory buffer, but it can read from or write to a memory location that is outside of the intended boundary of the buffer.",
        "category": "Memory Corruption"
    },
    "CWE-120": {
        "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
        "description": "The program copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.",
        "category": "Memory Corruption"
    },
    "CWE-121": {
        "name": "Stack-based Buffer Overflow",
        "description": "A stack-based buffer overflow condition occurs when a program writes more data to a buffer located on the stack than what is allocated for that buffer.",
        "category": "Memory Corruption"
    },
    "CWE-122": {
        "name": "Heap-based Buffer Overflow",
        "description": "A heap-based buffer overflow condition occurs when a buffer that has been allocated on the heap is overwritten with more data than the allocated boundary.",
        "category": "Memory Corruption"
    },
    "CWE-125": {
        "name": "Out-of-bounds Read",
        "description": "The software reads data past the end, or before the beginning, of the intended buffer.",
        "category": "Memory Corruption"
    },
    "CWE-787": {
        "name": "Out-of-bounds Write",
        "description": "The software writes data past the end, or before the beginning, of the intended buffer.",
        "category": "Memory Corruption"
    },
    "CWE-190": {
        "name": "Integer Overflow or Wraparound",
        "description": "The software performs a calculation that can produce an integer overflow or wraparound, which can result in unexpected memory buffer allocations or checks.",
        "category": "Numeric Errors"
    },
    "CWE-416": {
        "name": "Use After Free",
        "description": "Referencing memory after it has been freed can cause a program to crash, use unexpected values, or execute arbitrary code.",
        "category": "Memory Management"
    },
    "CWE-476": {
        "name": "NULL Pointer Dereference",
        "description": "A NULL pointer dereference occurs when the application dereferences a pointer that it expects to be valid, but is NULL.",
        "category": "Pointer Errors"
    },
    "CWE-400": {
        "name": "Uncontrolled Resource Consumption",
        "description": "The software does not properly control the allocation or maintenance of a limited resource, thereby enabling an actor to influence resource usage.",
        "category": "Resource Management"
    },
    "CWE-362": {
        "name": "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
        "description": "The program executes concurrently with other code and shares a resource, but without proper synchronization, creating a race condition window.",
        "category": "Concurrency"
    },
    "CWE-20": {
        "name": "Improper Input Validation",
        "description": "The product receives input or data, but does not validate or incorrectly validates that the input has the properties required for safe processing.",
        "category": "Input Validation"
    },
    "CWE-74": {
        "name": "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')",
        "description": "The software constructs all or part of a command, data structure, or record using externally-influenced input from an upstream component without neutralizing special elements.",
        "category": "Injection"
    },
    "CWE-77": {
        "name": "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
        "description": "The software constructs all or part of a command using externally-influenced input, but it does not neutralize or incorrectly neutralizes special elements.",
        "category": "Injection"
    },
    "CWE-78": {
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "description": "The software constructs all or part of an OS command using externally-influenced input, but does not neutralize special elements that could modify the intended OS command.",
        "category": "Injection"
    },
    "CWE-88": {
        "name": "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')",
        "description": "The software constructs a string intended for use as a command line argument, but does not properly neutralize delimiters, allowing an attacker to inject additional arguments.",
        "category": "Injection"
    },
    "CWE-89": {
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "description": "The software constructs all or part of an SQL command using externally-influenced input, but does not neutralize special elements.",
        "category": "Injection"
    },
    "CWE-134": {
        "name": "Use of Externally-Controlled Format String",
        "description": "The software uses a function that accepts a format string as an argument, but the format string originates from an external source.",
        "category": "Format String"
    },
    "CWE-126": {
        "name": "Buffer Over-read",
        "description": "The software reads from a buffer using buffer boundary operations, but it reads from a memory location that is after the intended boundary.",
        "category": "Memory Corruption"
    },
    "CWE-127": {
        "name": "Buffer Under-read",
        "description": "The software reads from a buffer using buffer boundary operations, but it reads from a memory location that is before the intended boundary.",
        "category": "Memory Corruption"
    },
    "CWE-703": {
        "name": "Improper Check or Handling of Exceptional Conditions",
        "description": "The software does not properly anticipate or handle exceptional conditions that arise during execution, leading to unexpected behavior.",
        "category": "Exception Handling"
    },
    "CWE-682": {
        "name": "Incorrect Calculation",
        "description": "The software performs a calculation that produces incorrect results, potentially leading to security-critical logic flaws or buffer miscalculations.",
        "category": "Numeric Errors"
    },
    "CWE-662": {
        "name": "Improper Synchronization",
        "description": "The software does not properly synchronize access to critical resources across multiple threads or concurrent execution flows.",
        "category": "Concurrency"
    }
}

# Directed Parent -> Child relationships in MITRE taxonomy
CWE_DIRECTED_EDGES: List[Tuple[str, str]] = [
    # Memory Buffer & Lifecycle Hierarchy
    ("CWE-119", "CWE-120"),
    ("CWE-119", "CWE-125"),
    ("CWE-119", "CWE-787"),
    ("CWE-119", "CWE-416"),
    ("CWE-120", "CWE-121"),
    ("CWE-120", "CWE-122"),
    ("CWE-125", "CWE-126"),
    ("CWE-125", "CWE-127"),
    ("CWE-787", "CWE-121"),
    ("CWE-787", "CWE-122"),
    
    # Injection Hierarchy
    ("CWE-20", "CWE-74"),
    ("CWE-74", "CWE-77"),
    ("CWE-74", "CWE-89"),
    ("CWE-74", "CWE-134"),
    ("CWE-77", "CWE-78"),
    ("CWE-78", "CWE-88"),

    # Pointer & Exceptional Conditions Hierarchy
    ("CWE-703", "CWE-476"),

    # Numeric Calculation Hierarchy
    ("CWE-682", "CWE-190"),

    # Resource & Concurrency Hierarchy
    ("CWE-662", "CWE-362"),
]


def normalize_cwe_id(cwe_raw: Optional[str]) -> str:
    """Normalize any CWE representation to standard 'CWE-XXX' uppercase format."""
    if not cwe_raw:
        return ""
    cwe_str = str(cwe_raw).strip().upper()
    match = re.search(r'CWE[_-]?(\d+)', cwe_str)
    if match:
        return f"CWE-{match.group(1)}"
    return cwe_str


class CWEHierarchyGraph:
    """Graph structure managing MITRE CWE taxonomy traversal and distance queries."""

    def __init__(self):
        self.adj: Dict[str, Set[str]] = {}
        self.parents: Dict[str, Set[str]] = {}
        self.children: Dict[str, Set[str]] = {}

        # Populate all known definitions
        for cwe_id in CWE_DEFINITIONS:
            self.adj[cwe_id] = set()
            self.parents[cwe_id] = set()
            self.children[cwe_id] = set()

        # Add directed edges
        for parent, child in CWE_DIRECTED_EDGES:
            p_norm = normalize_cwe_id(parent)
            c_norm = normalize_cwe_id(child)
            
            if p_norm not in self.adj:
                self.adj[p_norm] = set()
                self.parents[p_norm] = set()
                self.children[p_norm] = set()
            if c_norm not in self.adj:
                self.adj[c_norm] = set()
                self.parents[c_norm] = set()
                self.children[c_norm] = set()

            self.children[p_norm].add(c_norm)
            self.parents[c_norm].add(p_norm)
            
            # Bidirectional adjacency for shortest path
            self.adj[p_norm].add(c_norm)
            self.adj[c_norm].add(p_norm)

    def get_distance(self, cwe_a: str, cwe_b: str, max_distance: int = 2) -> Optional[int]:
        """
        Compute shortest taxonomic distance between two CWEs.
        
        Returns:
            0 for exact match
            1 for direct parent/child
            2 for siblings (shared parent) or grandparent/grandchild
            None if distance > max_distance or no path exists.
        """
        norm_a = normalize_cwe_id(cwe_a)
        norm_b = normalize_cwe_id(cwe_b)

        if not norm_a or not norm_b:
            return None

        if norm_a == norm_b:
            return 0

        if norm_a not in self.adj or norm_b not in self.adj:
            return None

        # BFS shortest path
        queue = deque([(norm_a, 0)])
        visited = {norm_a}

        while queue:
            curr, dist = queue.popleft()
            if dist >= max_distance:
                continue

            for neighbor in self.adj.get(curr, set()):
                if neighbor == norm_b:
                    return dist + 1
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, dist + 1))

        return None

    def get_match_type(self, cwe_a: str, cwe_b: str) -> str:
        """
        Determine taxonomic relationship category between two CWEs.
        
        Returns:
            'exact': Identical CWE ID
            'parent_child': Direct 1-hop parent-child relationship
            'sibling': Share a direct parent (2 hops)
            'grandparent_grandchild': 2-hop vertical ancestor-descendant
            'unrelated': Distance > 2 or unconnected
        """
        norm_a = normalize_cwe_id(cwe_a)
        norm_b = normalize_cwe_id(cwe_b)

        if not norm_a or not norm_b:
            return "unrelated"

        if norm_a == norm_b:
            return "exact"

        dist = self.get_distance(norm_a, norm_b, max_distance=2)
        if dist is None:
            return "unrelated"

        if dist == 1:
            return "parent_child"

        if dist == 2:
            # Check if one is grandparent of the other
            # a is grandparent of b if any child of a is parent of b
            if any(c in self.parents.get(norm_b, set()) for c in self.children.get(norm_a, set())):
                return "grandparent_grandchild"
            # b is grandparent of a if any child of b is parent of a
            if any(c in self.parents.get(norm_a, set()) for c in self.children.get(norm_b, set())):
                return "grandparent_grandchild"
            
            # Check if they share a direct parent (sibling)
            common_parents = self.parents.get(norm_a, set()).intersection(self.parents.get(norm_b, set()))
            if common_parents:
                return "sibling"

            return "taxonomic_related"

        return "unrelated"


# Singleton instance
_GRAPH_INSTANCE = CWEHierarchyGraph()


def get_cwe_name(cwe_id: str) -> str:
    """Return official MITRE CWE weakness name, or fallback if unregistered."""
    norm = normalize_cwe_id(cwe_id)
    if norm in CWE_DEFINITIONS:
        return CWE_DEFINITIONS[norm]["name"]
    return f"Weakness {norm}"


def get_cwe_distance(cwe_a: str, cwe_b: str, max_distance: int = 2) -> Optional[int]:
    """Public helper to get shortest taxonomic distance between two CWE IDs."""
    return _GRAPH_INSTANCE.get_distance(cwe_a, cwe_b, max_distance=max_distance)


def get_match_type(cwe_a: str, cwe_b: str) -> str:
    """Public helper to get taxonomic match type string."""
    return _GRAPH_INSTANCE.get_match_type(cwe_a, cwe_b)


def calculate_hierarchical_boost(
    cwe_predicted: str,
    cwe_kb: str,
    confidence: float,
    boost_alpha: float = 1.5,
    gamma: float = 0.5,
    max_distance: int = 2
) -> Tuple[float, Optional[int], str]:
    """
    Calculate hierarchical graph boost multiplier using geometric distance decay.

    Formula:
        Boost = 1.0 + (boost_alpha * confidence * (gamma ** distance))
        if distance is not None and distance <= max_distance
        else 1.0

    Args:
        cwe_predicted: Predicted CWE ID (e.g. 'CWE-78' or 'CWE-119')
        cwe_kb: Knowledge Base item CWE ID (e.g. 'CWE-88' or 'CWE-120')
        confidence: Predictor confidence score [0.0, 1.0]
        boost_alpha: Peak scaling factor (default 1.5)
        gamma: Exponential decay rate per tree edge (default 0.5)
        max_distance: Maximum tree distance to apply boosting (default 2)

    Returns:
        Tuple of (boost_multiplier, distance, match_type)
    """
    dist = get_cwe_distance(cwe_predicted, cwe_kb, max_distance=max_distance)
    match_type = get_match_type(cwe_predicted, cwe_kb)

    if dist is None or dist > max_distance or boost_alpha <= 0:
        return 1.0, None, match_type

    decay = gamma ** dist
    boost = 1.0 + (boost_alpha * float(confidence) * decay)
    return round(boost, 4), dist, match_type


def main():
    """Standalone CLI entrypoint for MITRE CWE hierarchy queries and demonstrations."""
    parser = argparse.ArgumentParser(
        description="MITRE CWE Hierarchy Taxonomy Engine for C/C++ Vulnerability RAG"
    )
    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    # Subcommand: distance
    dist_parser = subparsers.add_parser("distance", help="Calculate taxonomic distance between two CWEs")
    dist_parser.add_argument("cwe_a", help="First CWE identifier (e.g. CWE-119)")
    dist_parser.add_argument("cwe_b", help="Second CWE identifier (e.g. CWE-121)")
    dist_parser.add_argument("--alpha", type=float, default=1.5, help="Boost scaling factor (default: 1.5)")
    dist_parser.add_argument("--gamma", type=float, default=0.5, help="Decay rate (default: 0.5)")
    dist_parser.add_argument("--conf", type=float, default=1.0, help="Confidence score (default: 1.0)")

    # Subcommand: info
    info_parser = subparsers.add_parser("info", help="Display details for a specific CWE")
    info_parser.add_argument("cwe_id", help="CWE identifier (e.g. CWE-78)")

    # Subcommand: list
    subparsers.add_parser("list", help="List all registered CWEs and taxonomy relationships")

    args = parser.parse_args()

    if args.command == "distance":
        norm_a = normalize_cwe_id(args.cwe_a)
        norm_b = normalize_cwe_id(args.cwe_b)
        dist = get_cwe_distance(norm_a, norm_b, max_distance=2)
        m_type = get_match_type(norm_a, norm_b)
        boost, _, _ = calculate_hierarchical_boost(
            norm_a, norm_b, confidence=args.conf, boost_alpha=args.alpha, gamma=args.gamma
        )

        print("\n" + "=" * 65)
        print("  MITRE CWE HIERARCHICAL TAXONOMY DISTANCE QUERY")
        print("=" * 65)
        print(f"  Target A       : {norm_a} ({get_cwe_name(norm_a)})")
        print(f"  Target B       : {norm_b} ({get_cwe_name(norm_b)})")
        print(f"  Graph Distance : {dist if dist is not None else 'None (Unrelated / > 2 hops)'}")
        print(f"  Match Type     : {m_type}")
        print(f"  Boost Factor   : {boost:.4f} (alpha={args.alpha}, gamma={args.gamma}, conf={args.conf})")
        print("=" * 65 + "\n")

    elif args.command == "info":
        norm = normalize_cwe_id(args.cwe_id)
        if norm in CWE_DEFINITIONS:
            data = CWE_DEFINITIONS[norm]
            parents = sorted(list(_GRAPH_INSTANCE.parents.get(norm, set())))
            children = sorted(list(_GRAPH_INSTANCE.children.get(norm, set())))
            print("\n" + "=" * 65)
            print(f"  CWE DETAILS: {norm}")
            print("=" * 65)
            print(f"  Name        : {data['name']}")
            print(f"  Category    : {data['category']}")
            print(f"  Parents     : {', '.join(parents) if parents else 'None (Root Node)'}")
            print(f"  Children    : {', '.join(children) if children else 'None (Leaf Node)'}")
            print(f"  Description : {data['description']}")
            print("=" * 65 + "\n")
        else:
            print(f"CWE '{args.cwe_id}' not found in registered C/C++ taxonomy.")

    elif args.command == "list":
        print("\n" + "=" * 75)
        print("  REGISTERED C/C++ CWE TAXONOMY NODES")
        print("=" * 75)
        for cwe_id, data in sorted(CWE_DEFINITIONS.items()):
            parents = sorted(list(_GRAPH_INSTANCE.parents.get(cwe_id, set())))
            p_str = f" [Parents: {', '.join(parents)}]" if parents else " [Root]"
            print(f"  {cwe_id:<9} : {data['name'][:50]:<50}{p_str}")
        print("=" * 75 + "\n")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
