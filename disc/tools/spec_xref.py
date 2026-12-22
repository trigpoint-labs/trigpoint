#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PREREG D7: SPEC.md and the code agree.

    python3 tools/spec_xref.py [--verbose]

1. Every requirement in SPEC.md is a bullet that starts with an identifier, **[ID]**, and holds MUST; no MUST
   appears outside such a bullet (the conventions paragraph of section 1.2 aside).
2. Every identifier is named by at least one test (a docstring line "MUST: ID, ID" in tests/), and every
   identifier a test names exists in SPEC.md.
3. Every JSON field the checker reads (trigpoint_disc/check.py and the sealed-run profile,
   trigpoint_disc/profiles/sealed_run.py: string subscripts, .get() keys, the field tables
   it passes to _types, and the field names it loops over) is defined in a table of SPEC.md, and so is every field
   the witness client reads or writes (trigpoint_disc/witness.py: its state files and refusal records).
4. Every field the leak probe reports (trigpoint_disc/leakprobe.py: REPORT_FIELDS and ROUTE_FIELDS) is defined in
   a table of SPEC.md (section 20).

Prints both lists and exits non-zero if they do not match.
"""
import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ID = re.compile(r"\*\*\[([A-Z]+-[0-9]+)\]\*\*")
NAMED = re.compile(r"MUST:\s*([A-Z]+-[0-9]+(?:\s*,\s*[A-Z]+-[0-9]+)*)")


def spec_requirements(text):
    problems, ids = [], {}
    body = text.split("## 2. Canonical JSON", 1)
    head, rest = body[0], body[1] if len(body) > 1 else ""
    if "MUST" in head.split("### 1.2 Conventions", 1)[0]:
        problems.append("a MUST before section 1.2 is not a named requirement")
    blocks = re.split(r"\n(?=- |\n|#|\|)", rest)
    for b in blocks:
        s = b.strip()
        m = ID.match(s[2:]) if s.startswith("- ") else None
        if m:
            if m.group(1) in ids:
                problems.append("identifier %s is used twice" % m.group(1))
            if "MUST" not in s:
                problems.append("requirement %s holds no MUST" % m.group(1))
            ids[m.group(1)] = " ".join(s.split())[:100]
        elif "MUST" in s:
            problems.append("a MUST outside a named requirement: %r" % " ".join(s.split())[:100])
    return ids, problems


def test_names():
    named = {}
    tdir = os.path.join(ROOT, "tests")
    for name in sorted(os.listdir(tdir)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(tdir, name), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node) or ""
                for m in NAMED.finditer(doc):
                    for i in re.split(r"\s*,\s*", m.group(1)):
                        named.setdefault(i, []).append("%s:%s" % (name, node.name))
    return named


def spec_fields(text):
    fields = set()
    for line in text.splitlines():
        if line.startswith("|") and not line.startswith("|---"):
            fields |= set(re.findall(r"`([a-z_][a-z0-9_]*)`", line))
    return fields


def _str(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


SOURCES = ("check.py", "witness.py", "profiles/sealed_run.py")


def checked_fields(sources=SOURCES):
    found = {}
    for name in sources:
        with open(os.path.join(ROOT, "trigpoint_disc", name), encoding="utf-8") as f:
            _fields(ast.parse(f.read()), name, found)
    return found


def _fields(tree, source, found):
    def add(s, node):
        if s and re.fullmatch(r"[a-z_][a-z0-9_]*", s):
            found.setdefault(s, "%s line %d" % (source, node.lineno))

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            add(_str(node.slice), node)
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in ("get", "pop") and node.args:
                add(_str(node.args[0]), node)
            if isinstance(fn, ast.Name) and fn.id == "_types" and len(node.args) > 1:
                spec = node.args[1]
                if isinstance(spec, ast.Dict):
                    for k in spec.keys:
                        add(_str(k), node)
        elif isinstance(node, ast.Set):
            for e in node.elts:
                add(_str(e), node)
        elif isinstance(node, ast.For) and isinstance(node.iter, ast.Tuple):
            for e in node.iter.elts:
                add(_str(e), node)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(v, ast.Tuple) and all(_str(e) for e in v.elts):
                    for e in v.elts:
                        add(_str(e), node)
                if isinstance(v, ast.Dict):          # field tables kept in a variable and passed to _types
                    for k2, v2 in zip(v.keys, v.values):
                        if isinstance(v2, ast.Tuple) and len(v2.elts) == 2 and _str(v2.elts[0]):
                            add(_str(k2), node)
                if isinstance(v, ast.Tuple) and len(v.elts) == 2 and _str(v.elts[0]) and isinstance(
                        v.elts[1], ast.Constant) and isinstance(v.elts[1].value, bool):
                    add(_str(k), node)
                elif _str(k) and source != "check.py":    # a record the witness builds: every key is a field
                    add(_str(k), node)


def probe_fields():
    """The report and route fields trigpoint-leakprobe writes, read from its REPORT_FIELDS and ROUTE_FIELDS."""
    with open(os.path.join(ROOT, "trigpoint_disc", "leakprobe.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Tuple) and any(
                isinstance(t, ast.Name) and t.id in ("REPORT_FIELDS", "ROUTE_FIELDS") for t in node.targets):
            for e in node.value.elts:
                if _str(e):
                    found.setdefault(_str(e), node.lineno)
    return found


# words in check.py that are values or names of things, not JSON fields: each listed with why
NOT_FIELDS = {
    "witness": "a part name (SPEC 9)", "lock": "a part name and a log name (SPEC 9, 5.2)",
    "reflection": "a part name, and the value of via (SPEC 9.3, 10.1)", "record": "a log name (SPEC 5.2)",
    "growth": "a log name, and a manifest field (SPEC 8)", "change": "a row type (SPEC 11.1)",
    "propose": "a row type (SPEC 10.1)", "accept": "a row type (SPEC 10.1)", "decline": "a row type (SPEC 10.1)",
    "seal": "a row type (SPEC 12)", "caps": "a target value, and a field of lock (SPEC 9.2, 11.1)",
}


def main():
    verbose = "--verbose" in sys.argv
    with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
        text = f.read()
    ids, problems = spec_requirements(text)
    named = test_names()
    untested = sorted(set(ids) - set(named), key=lambda x: (x.split("-")[0], int(x.split("-")[1])))
    unknown = sorted(set(named) - set(ids))
    sfields = spec_fields(text)
    cfields = checked_fields()
    undefined = sorted(k for k in cfields if k not in sfields and k not in NOT_FIELDS)
    pfields = probe_fields()
    pundefined = sorted(k for k in pfields if k not in sfields)
    print("SPEC.md: %d requirements; tests name %d identifiers" % (len(ids), len(named)))
    for p in problems:
        print("  problem: " + p)
    print("requirements no test names: %s" % (", ".join(untested) or "none"))
    print("identifiers tests name that SPEC.md does not have: %s" % (", ".join(unknown) or "none"))
    print("fields the checker reads: %d; defined in SPEC.md tables: %d" % (len(cfields), len(sfields)))
    print("fields the checker reads that no SPEC.md table defines: %s" % (
        ", ".join("%s (%s)" % (k, cfields[k]) for k in undefined) or "none"))
    print("fields the leak probe reports: %d; that no SPEC.md table defines: %s" % (len(pfields), ", ".join(
        "%s (leakprobe.py line %d)" % (k, pfields[k]) for k in pundefined) or "none"))
    if verbose:
        for i in sorted(ids):
            print("  %-8s %s" % (i, ", ".join(sorted(set(named.get(i, []))))))
        print("  checked fields: " + ", ".join(sorted(cfields)))
    return 1 if problems or untested or unknown or undefined or pundefined or not pfields else 0


if __name__ == "__main__":
    sys.exit(main())
