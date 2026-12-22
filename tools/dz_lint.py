#!/usr/bin/env python3
"""dz_lint.py - source rules for the dizam implementation region (PLAN.md s4).

usage: python tools/dz_lint.py dizam.h
       python tools/dz_lint.py --self-test

Checks the region from `#ifdef DZ_IMPLEMENTATION` to end of file, minus the
generated block between /* DZ_TABLES_BEGIN */ and /* DZ_TABLES_END */.
Prints `file:line: rule: text` per finding; exit 0 clean, 1 findings, 2 usage.

Table layout: outside the generated region and the accessor block (from
`/* table access: the only code that knows the layout */` to
`/* table access: end */`) nothing may name DZ__TAB or dz__tab.

This is a token-level checker, not a C parser.  It does not run the
preprocessor: code in every #if branch is checked, macro bodies get the
token rules only (switch, float, alloca, function pointer, loop marker).
"""
from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from typing import Any

LOOP_OK = ('op_slots', 'prefix_scan', 'putc', 'relax_move')

RE_IMPL = re.compile(r'^\s*#\s*ifdef\s+DZ_IMPLEMENTATION\b')
RE_MARK = re.compile(r'/\*\s*dz:loop\s+([A-Za-z0-9_]+)\s*\*/')
RE_UPPER = re.compile(r'^[A-Z_][A-Z0-9_]*$')
RE_TOK = re.compile(r'''
	(?P<id>[A-Za-z_]\w*)
	|(?P<num>0[xX][0-9a-fA-F]+[uUlL]*|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?[uUlLfF]*)
	|(?P<str>""|'')
	|(?P<op><<=|>>=|\.\.\.|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^!=<>]=|\#\#
	   |[][(){};,.?:~!+\-*/%&|^=<>\#])
	|(?P<ws>\s+)
''', re.X)

QUALS = {'DZ__UNINIT', 'const', 'volatile', 'static', 'register', 'auto',
         'extern', 'inline', '__inline', '__forceinline', 'DZ__FN',
         'DZ__AINLINE', 'DZ_API', 'DZ_INLINE', 'restrict', '__restrict'}
BTYPES = {'void', 'char', 'short', 'int', 'long', 'signed', 'unsigned',
          '_Bool', 'float', 'double', 'struct', 'union', 'enum',
          '__int64', '__int32', '__int16', '__int8'}
KEYWORDS = {'return', 'goto', 'sizeof', 'else', 'do', 'if', 'while', 'for',
            'switch', 'case', 'default', 'break', 'continue'}
T64 = {'dz_u64', 'dz_i64', '__UINT64_TYPE__', '__INT64_TYPE__', '__int64'}
ARITH = {'+', '-', '*', '/', '%'}


class Tok:
    """One token: kind (id, num, str, op), text and line."""

    __slots__ = ('k', 's', 'ln')

    def __init__(self, k: str, s: str, ln: int) -> None:
        self.k, self.s, self.ln = k, s, ln

    def __repr__(self) -> str:
        return '%s@%d' % (self.s, self.ln)


def strip(src: str) -> str:
    """Blank comments and string/char literal contents, keep newlines."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and src.startswith('/*', i):
            j = src.find('*/', i + 2)
            j = n if j < 0 else j + 2
            out.append(' ' + '\n' * src.count('\n', i, j))
            i = j
        elif c == '/' and src.startswith('//', i):
            j = src.find('\n', i)
            i = n if j < 0 else j
            out.append(' ')
        elif c == '"' or c == "'":
            j = i + 1
            nl = 0
            while j < n and src[j] != c:
                if src[j] == '\\':
                    j += 1
                if j < n and src[j] == '\n':
                    nl += 1
                    if c == "'" or src[j - 1] != '\\':
                        break  # unterminated: stop at line end
                j += 1
            out.append(c + c + '\n' * nl)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def tokenize(text: str, ln0: int) -> list[Tok]:
    toks = []
    ln = ln0
    for m in RE_TOK.finditer(text):
        k = m.lastgroup
        s = m.group()
        if k == 'ws':
            ln += s.count('\n')
            continue
        toks.append(Tok(k, s, ln))
    return toks


def tokenize_lines(lines: list[str], first: int) -> list[Tok]:
    """lines: list of str, numbered from `first`."""
    toks = []
    for i, l in enumerate(lines):
        if l.strip():
            toks.extend(tokenize(l, first + i))
    return toks


def matches(toks: list[Tok]) -> dict[int, int]:
    m = {}
    st = []
    pair = {')': '(', ']': '[', '}': '{'}
    for i, t in enumerate(toks):
        if t.k != 'op':
            continue
        if t.s in '([{':
            st.append(i)
        elif t.s in ')]}':
            while st and toks[st[-1]].s != pair[t.s]:
                st.pop()  # tolerate imbalance from #if branches
            if st:
                j = st.pop()
                m[i] = j
                m[j] = i
    return m


# name, pointer depth, is an array, array bounds, initialiser, is a function,
# the whole declarator
Declarator = tuple['Tok', int, bool, list[list['Tok']], list['Tok'], bool, list['Tok']]


class Lint:
    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.out = []
        self.run(text)

    def f(self, ln: int, rule: str, msg: str) -> None:
        self.out.append((ln, rule, msg))

    def run(self, text: str) -> None:
        lines = text.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        start = None
        for i, l in enumerate(lines):
            if RE_IMPL.match(l):
                start = i
                break
        if start is None:
            self.f(1, 'region', 'no `#ifdef DZ_IMPLEMENTATION` line found')
            return
        first = start + 1		  # 1-based line of region start
        raw = lines[start:]

        self.marks = {}
        for i, l in enumerate(raw):
            for m in RE_MARK.finditer(l):
                self.marks.setdefault(first + i, []).append(m.group(1))

        sl = strip('\n'.join(raw)).split('\n')
        # generated tables
        inside = False
        for i, l in enumerate(raw):
            b = '/* DZ_TABLES_BEGIN */' in l
            e = '/* DZ_TABLES_END */' in l
            if b:
                inside = True
            if inside:
                sl[i] = ''
            if e:
                inside = False
                sl[i] = ''

        # table access: only the accessor block (and the generated region,
        # blanked above) may name the table object
        self.tabok = set()
        inside = False
        for i, l in enumerate(raw):
            if '/* table access: the only code that knows the layout */' in l:
                inside = True
            if inside:
                self.tabok.add(first + i)
            if '/* table access: end */' in l:
                inside = False

        self.exempt = {}		  # line -> in a DZ__X32-off block
        macros = []
        frames = []
        i = 0
        while i < len(sl):
            l = sl[i]
            if not l.lstrip().startswith('#'):
                self.exempt[first + i] = any(fr[1] for fr in frames)
                i += 1
                continue
            j = i
            d = l
            while d.rstrip().endswith('\\') and j + 1 < len(sl):
                d = d.rstrip()[:-1] + ' ' + sl[j + 1]
                j += 1
            ln = first + i
            self.ppdir(d, ln, frames, macros)
            for k in range(i, j + 1):
                self.exempt[first + k] = any(fr[1] for fr in frames)
                sl[k] = ''
            i = j + 1

        toks = tokenize_lines(sl, first)
        self.toks = toks
        self.m = matches(toks)
        self.tokrules(toks, self.m, True)
        for mt in macros:
            self.tokrules(mt, matches(mt), False)
        self.structure()
        self.out.sort()

    def ppdir(self, d: str, ln: int, frames: list[list[Any]],
              macros: list[list[Tok]]) -> None:
        m = re.match(r'\s*#\s*(\w*)(.*)$', d)
        name, rest = m.group(1), m.group(2)
        if name == 'include':
            self.f(ln, 'include', '#include in the implementation region')
        elif name in ('if', 'ifdef', 'ifndef'):
            r = rest.strip()
            off = ((name == 'ifndef' and r == 'DZ__X32') or
                   (name == 'if' and re.fullmatch(r'!\s*defined\s*\(?\s*DZ__X32\s*\)?', r)))
            on = ((name == 'ifdef' and r == 'DZ__X32') or
                  (name == 'if' and re.fullmatch(r'defined\s*\(?\s*DZ__X32\s*\)?', r)))
            frames.append([('off' if off else 'on' if on else ''), bool(off)])
        elif name in ('else', 'elif'):
            if frames:
                fr = frames[-1]
                fr[1] = fr[0] == 'on' and name == 'else'
                if name == 'elif':
                    fr[0] = ''
        elif name == 'endif':
            if frames:
                frames.pop()
        elif name == 'define':
            mm = re.match(r'\s*\w+(\([^)]*\))?', rest)
            body = rest[mm.end():] if mm else rest
            mt = tokenize(body, ln)
            for t in mt:
                t.ln = ln
            macros.append(mt)

    def tokrules(self, toks: list[Tok], m: dict[int, int], code: bool) -> None:
        skip = set()
        for i, t in enumerate(toks):
            s = t.s
            if t.k == 'id':
                if s == 'switch':
                    self.f(t.ln, 'switch', '`switch` (jump tables)')
                elif s in ('DZ__TAB', 'dz__tab') and t.ln not in self.tabok:
                    self.f(t.ln, 'table-access',
                           '`%s` outside the table accessor block (use DZ__T_*)' % s)
                elif s in ('float', 'double'):
                    self.f(t.ln, 'float', '`%s` (_fltused, soft-float)' % s)
                elif s in ('alloca', '_alloca', '__builtin_alloca'):
                    self.f(t.ln, 'alloca', '`%s`' % s)
                elif s == 'do' and i not in skip:
                    w = self.dowhile(toks, m, i)
                    if w is not None and self.cond0(toks, m, w):
                        skip.add(w)
                        continue
                    if w is not None:
                        skip.add(w)
                    self.loop(t)
                elif s in ('while', 'for') and i not in skip:
                    self.loop(t)
            elif t.k == 'num' and re.match(r'(\d+\.|\.\d|\d+[eE])', s) and \
                 not s.lower().startswith('0x'):
                self.f(t.ln, 'float', 'floating literal `%s`' % s)
            elif t.k == 'op':
                if code and s in ('/', '%', '/=', '%='):
                    self.f(t.ln, 'divmod', '`%s` operator (__udivdi3, _alldiv)' % s)
                if s == '(' and i + 1 < len(toks) and toks[i + 1].s == '*':
                    j = m.get(i)
                    if j is not None and j + 1 < len(toks) and toks[j + 1].s == '(':
                        inner = [x.s for x in toks[i + 2:j]]
                        if all(x in QUALS or re.match(r'^[A-Za-z_]\w*$', x)
                               for x in inner) and len(inner) <= 3:
                            self.f(t.ln, 'funcptr',
                                   'function pointer `(*%s)(`' % ' '.join(inner))

    def dowhile(self, toks: list[Tok], m: dict[int, int], i: int) -> int | None:
        """index of the `while` closing the do at i, or None."""
        if i + 1 < len(toks) and toks[i + 1].s == '{':
            e = m.get(i + 1)
            if e is not None and e + 1 < len(toks) and toks[e + 1].s == 'while':
                return e + 1
            return None
        depth = 0
        for j in range(i + 1, len(toks)):
            s = toks[j].s
            if s in '([{':
                depth += 1
            elif s in ')]}':
                depth -= 1
            elif s == ';' and depth == 0:
                if j + 1 < len(toks) and toks[j + 1].s == 'while':
                    return j + 1
                return None
        return None

    @staticmethod
    def cond0(toks: list[Tok], m: dict[int, int], w: int) -> bool:
        return (w + 3 < len(toks) and toks[w + 1].s == '(' and
                toks[w + 2].s == '0' and toks[w + 3].s == ')')

    def loop(self, t: Tok) -> None:
        names = self.marks.get(t.ln, []) + self.marks.get(t.ln - 1, [])
        if not names:
            self.f(t.ln, 'loop', '`%s` loop without /* dz:loop <name> */ marker' % t.s)
            return
        bad = [n for n in names if n not in LOOP_OK]
        if bad and len(bad) == len(names):
            self.f(t.ln, 'loop', '`%s` loop marker `%s` not in allow-list %s'
                   % (t.s, bad[0], ', '.join(LOOP_OK)))

    def structure(self) -> None:
        toks, m = self.toks, self.m
        stmt = []
        ext = 0
        i = 0
        while i < len(toks):
            t = toks[i]
            s = t.s
            if s == '{':
                prev = stmt[-1].s if stmt else ''
                if prev == '""':
                    ext += 1
                    stmt = []
                    i += 1
                    continue
                if prev == ')' and self.sdepth(stmt) == 0 and \
                   'typedef' not in [x.s for x in stmt] and \
                   (len(stmt) < 2 or stmt[0].s != '='):
                    j = m.get(i)
                    if j is None:
                        j = len(toks) - 1
                    self.func(stmt, i, j)
                    stmt = []
                    i = j + 1
                    continue
                j = m.get(i, i)
                stmt.extend(toks[i:j + 1])
                i = j + 1
                continue
            if s == '}' and ext:
                ext -= 1
                stmt = []
            elif s == ';':
                self.decl(stmt, None)
                stmt = []
            else:
                stmt.append(t)
            i += 1

    @staticmethod
    def sdepth(stmt: list[Tok]) -> int:
        d = 0
        for t in stmt:
            if t.s in '([':
                d += 1
            elif t.s in ')]':
                d -= 1
        return d

    @staticmethod
    def split_top(ts: list[Tok], sep: str = ',') -> list[list[Tok]]:
        out, cur, d = [], [], 0
        for t in ts:
            if t.s in '([{':
                d += 1
            elif t.s in ')]}':
                d -= 1
            if t.s == sep and d == 0:
                out.append(cur)
                cur = []
            else:
                cur.append(t)
        out.append(cur)
        return out

    def specs(self, ts: list[Tok]) -> tuple[list[Tok], list[Tok]]:
        """split a declaration into (specifier tokens, declarator rest)."""
        k = 0
        n = len(ts)
        while k < n:
            s = ts[k].s
            if s in QUALS or s in BTYPES and s not in ('struct', 'union', 'enum'):
                k += 1
            elif s in ('struct', 'union', 'enum'):
                k += 2
                if k < n and ts[k].s == '{':
                    k = n  # definition; not a variable we track
            elif s == '__attribute__' or s == '__declspec':
                k += 1
                if k < n and ts[k].s == '(':
                    d = 0
                    while k < n:
                        if ts[k].s == '(':
                            d += 1
                        elif ts[k].s == ')':
                            d -= 1
                            if d == 0:
                                break
                        k += 1
                    k += 1
            elif ts[k].k == 'id' and not any(x.s in BTYPES or x.k == 'id'
                                             and re.match(r'dz_\w+$|\w+_t$|__\w+_TYPE__$', x.s)
                                             for x in ts[:k]) and \
                 re.match(r'dz_[a-z0-9]+$|\w+_t$|__\w+_TYPE__$', s):
                k += 1  # typedef name
            else:
                break
        return ts[:k], ts[k:]

    def is_decl(self, ts: list[Tok]) -> bool:
        if not ts:
            return False
        k = 0
        while k < len(ts) and ts[k].s in QUALS:
            k += 1
        if k >= len(ts):
            return False
        a = ts[k]
        if a.s in BTYPES or a.s in ('__attribute__', '__declspec'):
            return True
        if a.k != 'id' or a.s in KEYWORDS or k + 1 >= len(ts):
            return False
        b = ts[k + 1]
        if b.k == 'id' and b.s not in KEYWORDS:
            return True
        if b.s == '*' and re.match(r'dz_\w+$|\w+_t$|__\w+_TYPE__$', a.s):
            return True
        return k > 0 and b.s in (',', ';', '=', '[')

    def declarators(self, rest: list[Tok]) -> Iterator[Declarator]:
        """yield (name_tok, nstar, is_array, brackets, init_tokens, is_func)."""
        for d in self.split_top(rest):
            init = []
            for k, t in enumerate(d):
                if t.s == '=':
                    init = d[k + 1:]
                    d = d[:k]
                    break
            nstar = 0
            name = None
            arr = False
            brk = []
            fn = False
            k = 0
            while k < len(d):
                t = d[k]
                if t.s == '*':
                    nstar += 1
                elif t.s == '(' and name is None and k + 1 < len(d) and d[k + 1].s == '*':
                    nstar += 1  # (*name)...: pointer, also caught as funcptr
                elif t.k == 'id' and name is None and t.s not in QUALS:
                    name = t
                elif t.s == '[' and name is not None:
                    arr = True
                    e = k + 1
                    dd = 1
                    while e < len(d) and dd:
                        if d[e].s == '[':
                            dd += 1
                        elif d[e].s == ']':
                            dd -= 1
                        e += 1
                    brk.append(d[k + 1:e - 1])
                    k = e
                    continue
                elif t.s == '(' and name is not None and not arr:
                    fn = True
                    break
                k += 1
            if name is not None:
                yield name, nstar, arr, brk, init, fn, d

    def decl(self, stmt: list[Tok], fs: dict[str, set[str]] | None) -> None:
        """a declaration statement at file scope (fs None) or in a function."""
        if not stmt or stmt[0].s == 'typedef':
            return
        if not self.is_decl(stmt):
            return
        sp, rest = self.specs(stmt)
        sps = [t.s for t in sp]
        is_struct = ('struct' in sps or 'union' in sps) and not \
                    any(t.s == '{' for t in stmt)
        is64 = any(s in T64 for s in sps) or sps.count('long') >= 2
        static = 'static' in sps
        for name, nstar, arr, brk, init, fn, d in self.declarators(rest):
            if fn:
                if fs is None:
                    self.byval_proto(sp, d, name)
                continue
            # mutable static
            if static:
                if nstar:
                    last = max(k for k, t in enumerate(d) if t.s == '*')
                    ok = any(t.s == 'const' for t in d[last:])
                else:
                    ok = 'const' in sps
                if not ok:
                    self.f(name.ln, 'mutable-static',
                           'mutable static object `%s`' % name.s)
            if fs is None:
                continue
            if is_struct and not nstar and not arr:
                fs['sobj'].add(name.s)
                if init and init[0].s != '{':
                    self.f(name.ln, 'struct-assign',
                           'struct `%s` initialised by copy' % name.s)
            if is_struct and (nstar or arr):
                (fs['sptr'] if nstar else fs['sarr']).add(name.s)
            if is64 and not nstar:
                (fs['arr64'] if arr else fs['v64']).add(name.s)
            if arr and not static:
                if 'DZ__UNINIT' not in sps:
                    self.f(name.ln, 'uninit-array',
                           'local array `%s` without DZ__UNINIT' % name.s)
                for b in brk:
                    bad = [t.s for t in b if t.k == 'id' and t.s != 'sizeof'
                           and not RE_UPPER.match(t.s)]
                    if bad and 'sizeof' not in [t.s for t in b]:
                        self.f(name.ln, 'vla', 'variable-length array `%s[%s]`'
                               % (name.s, ' '.join(t.s for t in b)))

    def params(self, ts: list[Tok]) -> list[list[Tok]]:
        """split a parameter list into declarations."""
        if len(ts) == 1 and ts[0].s == 'void' or not ts:
            return []
        return self.split_top(ts)

    def byval(self, ret: list[Tok], plist: list[Tok], name: Tok) -> None:
        rs = [t.s for t in ret]
        if ('struct' in rs or 'union' in rs) and '*' not in rs:
            self.f(name.ln, 'struct-byvalue',
                   '`%s` returns a struct by value' % name.s)
        for p in self.params(plist):
            ps = [t.s for t in p]
            if ('struct' in ps or 'union' in ps) and '*' not in ps and \
               '[' not in ps:
                self.f(p[0].ln if p else name.ln, 'struct-byvalue',
                       '`%s` takes a struct by value: `%s`' % (name.s, ' '.join(ps)))

    def byval_proto(self, sp: list[Tok], d: list[Tok], name: Tok) -> None:
        k = [x.s for x in d].index('(', [x.s for x in d].index(name.s))
        e = k + 1
        dd = 1
        while e < len(d) and dd:
            if d[e].s == '(':
                dd += 1
            elif d[e].s == ')':
                dd -= 1
            e += 1
        pre = sp + d[:[x.s for x in d].index(name.s)]
        self.byval(pre, d[k + 1:e - 1], name)

    def func(self, hdr: list[Tok], ob: int, cb: int) -> None:
        toks, m = self.toks, self.m
        hs = [t.s for t in hdr]
        # locate name: identifier before the `(` matching the final `)`
        d = 0
        k = len(hdr) - 1
        while k >= 0:
            if hdr[k].s == ')':
                d += 1
            elif hdr[k].s == '(':
                d -= 1
                if d == 0:
                    break
            k -= 1
        if k <= 0 or hdr[k - 1].k != 'id':
            return
        name = hdr[k - 1]
        ret = hdr[:k - 1]
        plist = hdr[k + 1:-1]
        if 'DZ__FN' not in hs and 'DZ__AINLINE' not in hs:
            self.f(name.ln, 'fn-attr',
                   'function `%s` defined without DZ__FN' % name.s)
        self.byval(ret, plist, name)

        fs = {'v64': set(), 'arr64': set(), 'sobj': set(), 'sptr': set(),
              'sarr': set()}
        for p in self.params(plist):
            sp, rest = self.specs(p)
            sps = [t.s for t in sp]
            for nm, nstar, arr, brk, init, fn, dd in self.declarators(rest):
                if (any(s in T64 for s in sps) or sps.count('long') >= 2) and not nstar:
                    fs['v64'].add(nm.s)
                if 'struct' in sps:
                    (fs['sptr'] if nstar or arr else fs['sobj']).add(nm.s)

        body = toks[ob + 1:cb]
        # aggregate initialiser and recursion
        for x in range(ob + 1, cb):
            t = toks[x]
            if t.s == '=' and toks[x + 1].s == '{':
                self.f(t.ln, 'aggregate-init', '`= {` in a function body (memset)')
            if t.k == 'id' and t.s == name.s and toks[x + 1].s == '(':
                self.f(t.ln, 'recursion', '`%s` calls itself' % name.s)
        # statements
        for st in self.stmts(ob + 1, cb):
            st = self.unprefix(st)
            if not st:
                continue
            if self.is_decl(st):
                self.decl(st, fs)
            else:
                self.assign(st, fs)
        self.shifts(ob + 1, cb, fs)

    def stmts(self, a: int, b: int) -> Iterator[list[Tok]]:
        toks, m = self.toks, self.m
        cur = []
        pd = 0
        x = a
        while x < b:
            t = toks[x]
            s = t.s
            if s == '(':
                pd += 1
            elif s == ')':
                pd -= 1
            if s == '{' and cur and cur[-1].s == '=':
                e = m.get(x, x)
                cur.extend(toks[x:e + 1])
                x = e + 1
                continue
            if pd == 0 and s in (';', '{', '}'):
                yield cur
                cur = []
            else:
                cur.append(t)
            x += 1
        if cur:
            yield cur

    def unprefix(self, st: list[Tok]) -> list[Tok]:
        while st:
            s = st[0].s
            if s in ('if', 'while', 'for', 'switch') and len(st) > 1 and st[1].s == '(':
                d = 0
                k = 1
                while k < len(st):
                    if st[k].s == '(':
                        d += 1
                    elif st[k].s == ')':
                        d -= 1
                        if d == 0:
                            break
                    k += 1
                st = st[k + 1:]
            elif s in ('else', 'do'):
                st = st[1:]
            elif st[0].k == 'id' and len(st) > 1 and st[1].s == ':' and \
                 s not in KEYWORDS:
                st = st[2:]
            elif s in ('case', 'default'):
                k = [t.s for t in st].index(':') if ':' in [t.s for t in st] else len(st)
                st = st[k + 1:]
            else:
                break
        return st

    def assign(self, st: list[Tok], fs: dict[str, set[str]]) -> None:
        ss = [t.s for t in st]
        if '=' not in ss:
            return
        k = ss.index('=')
        lhs, rhs = ss[:k], ss[k + 1:]
        bad = False
        if len(lhs) == 2 and lhs[0] == '*' and len(rhs) == 2 and rhs[0] == '*':
            bad = True
        elif len(lhs) == 1 and lhs[0] in fs['sobj']:
            bad = True
        elif len(lhs) == 2 and lhs[0] == '*' and lhs[1] in fs['sptr']:
            bad = True
        elif len(lhs) >= 3 and lhs[1] == '[' and lhs[-1] == ']' and \
             lhs[0] in fs['sarr'] | fs['sptr']:
            bad = True
        if bad:
            self.f(st[0].ln, 'struct-assign',
                   'struct assignment `%s = %s` (memcpy)' % (' '.join(lhs), ' '.join(rhs)))

    def shifts(self, a: int, b: int, fs: dict[str, set[str]]) -> None:
        toks, m = self.toks, self.m
        for x in range(a, b):
            t = toks[x]
            if t.s not in ('<<', '>>', '<<=', '>>='):
                continue
            if self.exempt.get(t.ln):
                continue
            if not self.left64(x, a, fs):
                continue
            r = toks[x + 1] if x + 1 < b else None
            const = False
            if r is not None:
                nxt = toks[x + 2].s if x + 2 < b else ';'
                if (r.k == 'num' or RE_UPPER.match(r.s)) and nxt not in ARITH:
                    const = True
                elif r.s == '(':
                    e = m.get(x + 1)
                    inner = toks[x + 2:e] if e else []
                    nxt = toks[e + 1].s if e and e + 1 < b else ';'
                    if inner and all(i.k == 'num' or RE_UPPER.match(i.s) or
                                     i.s in ARITH | {'<<', '>>', '(', ')', '&', '|'}
                                     for i in inner) and nxt not in ARITH:
                        const = True
            if not const:
                self.f(t.ln, 'shift64',
                       'variable shift `%s` of a 64-bit value outside #ifndef DZ__X32'
                       % t.s)

    def left64(self, x: int, a: int, fs: dict[str, set[str]]) -> bool:
        toks, m = self.toks, self.m
        p = x - 1
        if p < a:
            return False
        t = toks[p]
        w = False
        if t.s == ')':
            q = m.get(p, p)
            grp = [g.s for g in toks[q + 1:p]]
            w = any(g in fs['v64'] or g in T64 for g in grp)
            p = q - 1
        elif t.s == ']':
            q = m.get(p, p)
            w = q - 1 >= a and toks[q - 1].s in fs['arr64']
            p = q - 2
        elif t.k == 'id':
            w = t.s in fs['v64'] and not (p - 1 >= a and toks[p - 1].s in ('.', '->'))
            p -= 1
        elif t.k == 'num':
            w = 'll' in t.s.lower()
            p -= 1
        # casts in front of the operand; the leftmost one wins
        while p >= a and toks[p].s == ')':
            q = m.get(p)
            if q is None:
                break
            inner = toks[q + 1:p]
            if not inner or not all(i.k == 'id' and (i.s in BTYPES or i.s in QUALS or
                                                     re.match(r'dz_[a-z0-9]+$|__\w+_TYPE__$', i.s))
                                    or i.s == '*' for i in inner):
                break
            ss = [i.s for i in inner]
            w = ('*' not in ss) and (any(s in T64 for s in ss) or ss.count('long') >= 2)
            p = q - 1
        return w


def lint_text(path: str, text: str) -> list[tuple[int, str, str]]:
    return Lint(path, text).out


PRE = '#ifdef DZ_IMPLEMENTATION\n'
POST = '\n#endif\n'

SELF = [
        ('include', '#include <string.h>\n'),
        ('switch', 'DZ__FN static int f(int x)\n{\n\tswitch (x) { default: return 0; }\n}\n'),
        ('divmod', 'DZ__FN static int f(int x)\n{\n\treturn x / 3;\n}\n'),
        ('divmod', 'DZ__FN static int f(int x)\n{\n\tx %= 7;\n\treturn x;\n}\n'),
        ('float', 'DZ__FN static int f(int x)\n{\n\tdouble d = x;\n\treturn (int)d;\n}\n'),
        ('aggregate-init', 'DZ__FN static int f(void)\n{\n\tDZ__UNINIT int a[4] = { 0 };\n'
                           '\treturn a[1];\n}\n'),
        ('struct-assign', 'DZ__FN static void f(struct dz_op *a, const struct dz_op *b)\n'
                          '{\n\t*a = *b;\n}\n'),
        ('struct-assign', 'DZ__FN static int f(const struct dz_insn *p)\n{\n'
                          '\tstruct dz_insn i = *p;\n\treturn i.len;\n}\n'),
        ('struct-byvalue', 'DZ__FN static int f(struct dz_op o)\n{\n\treturn o.kind;\n}\n'),
        ('struct-byvalue', 'DZ__FN static struct dz_op *g(struct dz_op *o)\n{\n\treturn o;\n}\n'
                           'DZ__FN static struct dz_info h(void *o);\n'),
        ('alloca', 'DZ__FN static char *f(dz_usize n)\n{\n\treturn __builtin_alloca(n);\n}\n'),
        ('vla', 'DZ__FN static int f(dz_u32 n)\n{\n\tDZ__UNINIT dz_u8 b[n];\n\treturn b[0];\n}\n'),
        ('recursion', 'DZ__FN static int f(int n)\n{\n\treturn n ? f(n - 1) : 0;\n}\n'),
        ('funcptr', 'DZ__FN static int f(int (*cb)(int))\n{\n\treturn cb(1);\n}\n'),
        ('mutable-static', 'static dz_u32 counter;\n'),
        ('mutable-static', 'static const char *names[] = { "a" };\n'),
        ('loop', 'DZ__FN static int f(int n)\n{\n\tint s = 0;\n\n\twhile (n)\n\t\ts += n--;\n'
                 '\treturn s;\n}\n'),
        ('loop', 'DZ__FN static int f(int n)\n{\n\tint s = 0;\n\n\t/* dz:loop selector_walk */\n'
                 '\tfor (; n; n--)\n\t\ts += n;\n\treturn s;\n}\n'),
        ('loop', 'DZ__FN static int f(const dz_u8 *p)\n{\n\tint n = 0;\n\n'
                 '\tdo {\n\t\tn++;\n\t} while (*p++);\n\treturn n;\n}\n'),
        ('fn-attr', 'DZ_API dz_u32 dz_version(void)\n{\n\treturn 1;\n}\n'),
        ('uninit-array', 'DZ__FN static int f(void)\n{\n\tdz_u8 b[8];\n\n\tb[0] = 1;\n'
                         '\treturn b[0];\n}\n'),
        ('shift64', 'DZ__FN static dz_u64 f(dz_u64 v, dz_u32 n)\n{\n\treturn v >> n;\n}\n'),
        ('shift64', 'DZ__FN static dz_u64 f(dz_u32 v, dz_u32 n)\n{\n'
                    '\treturn (dz_u64)v << (n & 31);\n}\n'),
        ('shift64', '#ifndef DZ__X32\n#else\nDZ__FN static dz_u64 f(dz_u64 v, dz_u32 n)\n{\n'
                    '\treturn v >> n;\n}\n#endif\n'),
        ('table-access', 'DZ__FN static dz_u32 f(dz_u32 i)\n{\n\treturn DZ__TAB.lt[i];\n}\n'),
        ('table-access', '#define DZ__MY_LT(i) (dz__tab.lt[i])\n'),
        ('clean', r'''
/* A comment with / and % and switch, float, (*fp)(), while (x) { }. */
#define DZ__WIDTH (64 / 8)
#define DZ__ST(p, v) do { *(p) = (v); } while (0)
#if DZ__WIDTH % 2
#endif
/* DZ_TABLES_BEGIN */
static int tab[] = { 1 / 2, 3 % 4 }; switch float
/* DZ_TABLES_END */
#ifdef __cplusplus
extern "C" {
#endif
/* table access: the only code that knows the layout */
#define DZ__T_LT(row, op) ((dz_u32)DZ__TAB.lt[((row) << 8) + (op)])
/* table access: end */
static const dz_u8 dz__lut[4] = { 1, 2, 4, 8 };
static const char *const dz__nm[2] = { "a/b", "c%d" };
DZ__FN static dz_u32 dz__sum(const dz_u8 *p, dz_u32 n)
{
	DZ__UNINIT dz_u8 win[DZ_MAX_LEN];
	dz_u32 s = 0, i;
	const char *q = "/* not a comment */ while switch";
	char c = '/';

	(void)q; (void)c;
	win[0] = p[0];
	/* dz:loop prefix_scan */
	for (i = 0; i < n; i++)
		s += p[i] * 2u;	/* 2u is fine; so is this comment's / */
	/* dz:loop putc */
	while (s > 100)
		s -= 100;
	/* dz:loop relax_move */
	do {
		s ^= 1;
	} while (s & 0x80);
	if (s == 3)
		goto out;
out:
	return s + win[0] + dz__lut[n & 3];
}

DZ__FN static dz_u64 dz__sh(dz_u64 v, dz_u32 n, struct dz_op *o, const struct dz_op *b)
{
	dz_u32 lo = (dz_u32)v >> n;
	dz_u64 w = v << 3;

	o->kind = b->kind;
	o->val = b->val;
#ifndef DZ__X32
	w |= v >> n;
#endif
	w |= (dz_u64)lo << 32;
	return w + (v >> DZ_MAX_LEN) + lo;
}

DZ__AINLINE dz_u32 dz__helper(dz_u32 x)
{
	return x * 3u;
}
#ifdef __cplusplus
}
#endif
'''),
]


def self_test() -> int:
    ok = True
    per = {}
    for rule, code in SELF:
        got = lint_text('<self>', PRE + code + POST)
        rules = sorted({r for _, r, _ in got})
        if rule == 'clean':
            p = not rules
        else:
            p = rules == [rule]
        per.setdefault(rule, []).append(p)
        if not p:
            ok = False
            print('FAIL %-15s expected %s, got %s' % (rule, rule if rule != 'clean'
                  else 'nothing', rules or 'nothing'))
            for ln, r, msg in got:
                print('     %d: %s: %s' % (ln - 1, r, msg))
    for rule in per:
        print('%s %-15s (%d snippet%s)' % ('pass' if all(per[rule]) else 'FAIL', rule,
              len(per[rule]), '' if len(per[rule]) == 1 else 's'))
    print('self-test: %s' % ('pass' if ok else 'FAIL'))
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == '--self-test':
        return self_test()
    if len(argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    path = argv[1]
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            text = fh.read()
    except OSError as e:
        sys.stderr.write('%s: %s\n' % (path, e))
        return 2
    out = lint_text(path, text)
    for ln, rule, msg in out:
        print('%s:%d: %s: %s' % (path, ln, rule, msg))
    return 1 if out else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
