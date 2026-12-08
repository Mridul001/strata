"""Read-only Cypher validation for the optional `graph_query` tool (disabled by default).

Defence in depth only: the primary control is that Strata connects to Memgraph with a
read-only role. This guard rejects anything that is not a single, bounded, read-only query:

  * one statement, comments stripped, string literals ignored for keyword checks
  * must start with MATCH / OPTIONAL MATCH / WITH / UNWIND / RETURN
  * no write, admin, schema, procedure or Memgraph-specific management keywords
  * no CALL (no procedures, no subqueries), no LOAD CSV
  * function calls limited to an allowlist (dotted names such as apoc.* / mg.* rejected)
  * a LIMIT is enforced (appended, or lowered to the cap)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_LIMIT_DEFAULT = 500

_START = re.compile(r"^\s*(MATCH|OPTIONAL\s+MATCH|WITH|UNWIND|RETURN)\b", re.I)
_DENY = {
    "CREATE", "MERGE", "DELETE", "DETACH", "SET", "REMOVE", "DROP", "CALL", "LOAD", "FOREACH", "INDEX",
    "CONSTRAINT", "TRIGGER", "STREAM", "STREAMS", "TERMINATE", "STORAGE", "DUMP", "REPLICA", "REPLICATION",
    "REGISTER", "FREE", "ANALYZE", "SHOW", "GRANT", "REVOKE", "DENY", "USER", "ROLE", "PASSWORD", "DATABASE",
    "SNAPSHOT", "LOCK", "UNLOCK", "MODULE", "IMPORT", "EXPORT", "PERIODIC", "COMMIT", "BEGIN", "ROLLBACK",
    "EXPLAIN", "PROFILE", "USING", "ALTER", "COORDINATOR", "INSTANCE", "ENUM", "TTL", "CONFIG", "SETTING",
    "SETTINGS", "TRANSACTIONS", "EDGE", "VERTEX", "DIAGNOSTIC",
}
_FUNCTIONS = {
    "count", "collect", "sum", "avg", "min", "max", "size", "length", "labels", "type", "id", "keys", "properties",
    "nodes", "relationships", "startnode", "endnode", "head", "last", "tail", "coalesce", "tolower", "toupper",
    "tostring", "tointeger", "tofloat", "toboolean", "trim", "ltrim", "rtrim", "substring", "replace", "split",
    "left", "right", "reverse", "exists", "range", "abs", "round", "floor", "ceil", "distinct", "all", "any",
    "none", "single", "startswith", "endswith", "contains", "percentiledisc", "percentilecont", "stdev",
    "shortestpath", "allshortestpaths", "reduce", "extract", "filter", "isempty", "valuetype", "degree",
    "indegree", "outdegree",
}
# words that look like calls but are syntax: `IN (`, `WHERE (`, `AND (`, ...
_SYNTAX_PAREN = {"in", "where", "and", "or", "not", "xor", "match", "return", "with", "when", "then", "else",
                 "case", "as", "is", "null", "optional", "unwind", "order", "by", "skip", "limit", "on",
                 "distinct", "starts", "ends", "contains", "end"}


class CypherRejected(ValueError):
    pass


@dataclass
class GuardedQuery:
    text: str
    limit: int


def _strip(q: str) -> tuple[str, str]:
    """Return (code-with-strings-blanked, code-with-comments-removed). Raises on unterminated tokens."""
    out_code, out_keep = [], []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if q.startswith("//", i):
            j = q.find("\n", i)
            i = n if j < 0 else j
            continue
        if q.startswith("/*", i):
            j = q.find("*/", i + 2)
            if j < 0:
                raise CypherRejected("unterminated comment")
            i = j + 2
            out_code.append(" ")
            out_keep.append(" ")
            continue
        if c in ("'", '"', "`"):
            j = i + 1
            while j < n and q[j] != c:
                j += 2 if q[j] == "\\" else 1
            if j >= n:
                raise CypherRejected("unterminated string or identifier")
            lit = q[i:j + 1]
            # blank literal contents for keyword checks (also backtick identifiers, so a property
            # literally named `DELETE` is not a false positive); keep them verbatim for execution.
            out_code.append(c + c)
            out_keep.append(lit)
            i = j + 1
            continue
        out_code.append(c)
        out_keep.append(c)
        i += 1
    return "".join(out_code), "".join(out_keep)


def guard(query: str, max_limit: int = MAX_LIMIT_DEFAULT) -> GuardedQuery:
    if not isinstance(query, str) or not query.strip():
        raise CypherRejected("empty query")
    if len(query) > 4000:
        raise CypherRejected("query too long")
    code, kept = _strip(query)
    code_s, kept_s = code.strip().rstrip(";").strip(), kept.strip().rstrip(";").strip()
    if ";" in code_s:
        raise CypherRejected("multiple statements are not allowed")
    if not _START.match(code_s):
        raise CypherRejected("query must start with MATCH, OPTIONAL MATCH, WITH, UNWIND or RETURN")
    words = {w.upper() for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", code_s)}
    bad = sorted(words & _DENY)
    if bad:
        raise CypherRejected(f"forbidden keyword(s): {', '.join(bad)}")
    # quoted identifiers are blanked to `` by _strip, so a backtick-quoted name cannot smuggle a call
    # (`apoc.x`(...), apoc.`x`(...)) past the function allowlist below.
    if re.search(r"``\s*\(", code_s):
        raise CypherRejected("quoted function names are not allowed")
    if re.search(r"(?:[A-Za-z_][A-Za-z0-9_]*|``)\s*\.\s*(?:[A-Za-z_][A-Za-z0-9_]*|``)\s*\(", code_s):
        raise CypherRejected("namespaced functions/procedures are not allowed")
    for fn in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", code_s):
        low = fn.lower()
        if low in _SYNTAX_PAREN:
            continue
        if low not in _FUNCTIONS:
            raise CypherRejected(f"function {fn}() is not allowed")
    if re.search(r"\$\w+", code_s):
        raise CypherRejected("parameters are not supported in graph_query")
    m = re.search(r"\bLIMIT\s+(\d+)\s*$", code_s, re.I)
    if m:
        limit = min(int(m.group(1)), max_limit)
        kept_s = re.sub(r"\bLIMIT\s+\d+\s*$", f"LIMIT {limit}", kept_s, flags=re.I)
    else:
        if re.search(r"\bLIMIT\b", code_s, re.I):
            raise CypherRejected("LIMIT must be the final clause")
        limit = max_limit
        kept_s = f"{kept_s} LIMIT {limit}"
    return GuardedQuery(kept_s, limit)
