#!/usr/bin/env python3
"""dz_audit.py - prove dizam objects call no C runtime (PLAN.md section 9).

usage: python tools/dz_audit.py [--quick] [--keep] [-j N] [-v]

  --quick   only -O0 and -O2 (/Od and /O2 on clang-cl)
  --keep    keep build/audit/ (objects, generated TU, disassembly)
  -j N      parallel jobs (default: CPU count)
  -v        print the command line of failing rows

Translation units:
  impl     build/audit/impl.c: #define DZ_IMPLEMENTATION + #include "dizam.h"
  byvalue  tests/audit_byvalue.c: declarations, constructors, dz_enc/dz_emit
  readme   tests/readme_examples.c (language rows only)

Pass conditions per object (numbers from PLAN.md section 9):
  1 llvm-nm -u lists only dz_/dz__ names (+ i386 PIC GOT/pc-thunk names)
  2 no relocation inside the bytes of dz__tab
  3 no indirect jmp in the code (x86 only; other targets: not checked)
  4 -Wframe-larger-than=256 promoted to an error
  5 impl only: ld.lld -nostdlib --no-undefined (ELF) / lld-link
    /nodefaultlib /subsystem:efi_application (COFF) with entry dz_version
  7 every code relocation resolves to dz__tab or a dz_/dz__ function
Exit 0 when no row FAILs (SKIP rows do not fail the run).
"""
from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

# One entry per row family:
#   (label, driver, flags, opts, ffree, tus, kind)
# driver  clang | clang++ | clang-cl | gcc | g++
# opts    optimisation flags, one object per entry (filtered by --quick)
# ffree   variants appended to flags: [''] or ['', '-ffreestanding']
# tus     any of impl, byvalue, readme
# kind    obj (all conditions) | syntax (-fsyntax-only, compile must succeed)
#
# `-DDZ_PORTABLE_LOADS` goes on big-endian and strict-alignment targets.

O5 = ['-O0', '-O1', '-O2', '-O3', '-Os']
FF = ['', '-ffreestanding']
NOFF = ['']
AB = ('impl', 'byvalue')
A = ('impl',)
B = ('byvalue',)
ABR = ('impl', 'byvalue', 'readme')
PL = '-DDZ_PORTABLE_LOADS'
KERNEL = ('-fno-pie -mno-sse -mno-mmx -mno-80387 -mgeneral-regs-only '
          '-mno-red-zone -mcmodel=kernel')
SSP = ' -fstack-protector-strong'
INIT = ' -ftrivial-auto-var-init='

ROWS = [
    # clang target matrix
    ('x86_64-linux pic',   'clang', '--target=x86_64-linux-gnu -fPIC',      O5, FF, AB, 'obj'),
    ('x86_64-linux nopic', 'clang', '--target=x86_64-linux-gnu -fno-pic',   O5, FF, AB, 'obj'),
    ('i686-linux pic',     'clang', '--target=i686-linux-gnu -fPIC',        O5, FF, AB, 'obj'),
    ('x86_64-win',         'clang', '--target=x86_64-pc-windows-msvc',      O5, FF, AB, 'obj'),
    ('i686-win',           'clang', '--target=i686-pc-windows-msvc',        O5, FF, AB, 'obj'),
    ('x86_64-macos',       'clang', '--target=x86_64-apple-macosx',         O5, FF, AB, 'obj'),
    ('aarch64-linux',      'clang', '--target=aarch64-linux-gnu',           O5, FF, AB, 'obj'),
    ('armv7-linux',        'clang', '--target=armv7-linux-gnueabihf',       O5, FF, AB, 'obj'),
    ('riscv32-elf',        'clang', '--target=riscv32-unknown-elf ' + PL,   O5, FF, AB, 'obj'),
    ('aarch64_be-linux',   'clang', '--target=aarch64_be-linux-gnu ' + PL,  O5, FF, AB, 'obj'),
    ('armeb-linux',        'clang', '--target=armeb-linux-gnueabihf ' + PL, O5, FF, AB, 'obj'),
    # stack protector, ELF x86 (impl only: byvalue follows the user's policy)
    ('x86_64-linux pic ssp',   'clang', '--target=x86_64-linux-gnu -fPIC' + SSP,
     O5, FF, A, 'obj'),
    ('x86_64-linux nopic ssp', 'clang', '--target=x86_64-linux-gnu -fno-pic' + SSP,
     O5, FF, A, 'obj'),
    ('i686-linux pic ssp',     'clang', '--target=i686-linux-gnu -fPIC' + SSP,
     O5, FF, A, 'obj'),
    # trivial auto var init
    ('x86_64-linux init=zero',    'clang', '--target=x86_64-linux-gnu -fPIC' + INIT + 'zero',
     ['-O0'], NOFF, AB, 'obj'),
    ('x86_64-linux init=pattern', 'clang', '--target=x86_64-linux-gnu -fPIC' + INIT + 'pattern',
     ['-O0'], NOFF, AB, 'obj'),
    ('x86_64-win init=zero',      'clang', '--target=x86_64-pc-windows-msvc' + INIT + 'zero',
     ['-O0'], NOFF, AB, 'obj'),
    ('x86_64-win init=pattern',   'clang', '--target=x86_64-pc-windows-msvc' + INIT + 'pattern',
     ['-O0'], NOFF, AB, 'obj'),
    # kernel flags
    ('x86_64-linux kernel', 'clang', '--target=x86_64-linux-gnu ' + KERNEL, O5, NOFF, AB, 'obj'),
    # clang-cl (defaults to /GS; byvalue rows use /GS-, see above)
    ('clang-cl /GS',  'clang-cl', '/GS',  ['/Od', '/O2'], NOFF, A, 'obj'),
    ('clang-cl /GS-', 'clang-cl', '/GS-', ['/Od', '/O2'], NOFF, B, 'obj'),
    # gcc (MinGW-w64, x86-64 COFF)
    ('gcc mingw', 'gcc', '', ['-O0', '-O2', '-Os'], NOFF, AB, 'obj'),
    # language rows
    ('lang clang c99',   'clang',   '-std=c99 -pedantic-errors',
     ['-O0'], NOFF, ABR, 'syntax'),
    ('lang clang++ c11', 'clang++', '-x c++ -std=c++11 -pedantic-errors',
     ['-O0'], NOFF, ABR, 'syntax'),
    ('lang gcc c99',     'gcc',     '-std=c99 -pedantic-errors',
     ['-O0'], NOFF, ABR, 'syntax'),
    ('lang g++ c11',     'g++',     '-x c++ -std=c++11 -pedantic-errors',
     ['-O0'], NOFF, ABR, 'syntax'),
] + [
    # configuration rows: one setting alone, x86_64-linux -O2
    ('cfg ' + c, 'clang', '--target=x86_64-linux-gnu -fPIC -D' + c, ['-O2'], NOFF, A, 'obj')
    for c in ('DZ_STATIC', 'DZ_USE_STDINT', 'DZ_LEN_ONLY', 'DZ_NO_DETAIL', 'DZ_NO_FORMAT',
              'DZ_NO_ENCODER', 'DZ_NO_DECODER', 'DZ_NO_VEX', 'DZ_NO_EVEX', 'DZ_NO_AMD',
              'DZ_CFG_ATT', 'DZ_CFG_NAME_LOOKUP', 'DZ_CFG_SELFTEST', 'DZ_CFG_KNC',
              'DZ_CFG_DRAFT')
]

Job = dict[str, Any]
Sym = dict[str, Any]
Sec = tuple[int, str, int]
Reloc = tuple[str, int, str, str, int]
JobResult = tuple[str, str, str, tuple[list[str] | None, list[str]] | None]

QUICK_OPTS = {'-O0', '-O2', '/Od', '/O2'}
FRAME = {  # GCC rejects the clang spelling and vice versa
    'clang': '-Wframe-larger-than=256 -Werror=frame-larger-than',
    'clang++': '-Wframe-larger-than=256 -Werror=frame-larger-than',
    'clang-cl': '/clang:-Wframe-larger-than=256 /clang:-Werror=frame-larger-than',
    'gcc': '-Werror=frame-larger-than=256',
    'g++': '-Werror=frame-larger-than=256',
}
# The 256-byte frame rule is for library functions.  The by-value TU is user
# code: at -O0 the inlined constructors keep every temporary, so it gets the
# stack-probe threshold with margin instead.
FRAME_USER = 2048


def frame_flags(job: Job) -> list[str]:
    f = FRAME[job['drv']]
    if job['tu'] != 'impl':
        f = f.replace('=256', '=%d' % FRAME_USER)
    return f.split()


TOOLS = ('llvm-nm', 'llvm-objdump', 'ld.lld', 'lld-link')

ROOT = Path(os.path.abspath(__file__)).parent.parent
BUILD = ROOT / 'build' / 'audit'
SRC = {
    'impl': BUILD / 'impl.c',
    'byvalue': ROOT / 'tests' / 'audit_byvalue.c',
    'readme': ROOT / 'tests' / 'readme_examples.c',
}

PIC386 = re.compile(r'^(_GLOBAL_OFFSET_TABLE_|__x86\.get_pc_thunk\.\w+)$')
IGNORE_RTYPE = re.compile(r'RELAX|ALIGN|_NONE$|V4BX|R_ARM_NONE')
CODE_SEC = re.compile(r'^(\.text|__text|\.ltext)')
INDIRECT_JMP = re.compile(r'\b(?:notrack\s+)?(?:l?jmp[lqw]?)\s+\*')


_which: dict[str, str | None] = {}


def which(tool: str) -> str | None:
    if tool not in _which:
        _which[tool] = shutil.which(tool) or shutil.which(tool + '.exe')
    return _which[tool]


def run(cmd: list[str]) -> tuple[int, str]:
    exe = which(cmd[0])
    if exe:
        cmd = [exe] + list(cmd[1:])
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, errors='replace')
    except OSError as e:
        return 127, str(e)
    return r.returncode, r.stdout


def expand(quick: bool) -> list[Job]:
    jobs: list[Job] = []
    for label, drv, flags, opts, ffree, tus, kind in ROWS:
        for o in opts:
            if quick and o not in QUICK_OPTS:
                continue
            for ff in ffree:
                for tu in tus:
                    jobs.append({'label': label, 'drv': drv, 'flags': flags.split(),
                                 'opt': o, 'ff': ff, 'tu': tu, 'kind': kind})
    return jobs


def target_of(job: Job) -> tuple[str, str, bool, bool]:
    """(triple-ish string, object format, is_x86, is_i386_pic)."""
    t = ''
    for f in job['flags']:
        if f.startswith('--target='):
            t = f[len('--target='):]
    if job['drv'] == 'clang-cl':
        t = 'x86_64-pc-windows-msvc'
    elif not t:
        t = 'x86_64-w64-mingw32' if job['drv'] in ('gcc', 'g++') else 'host'
    fmt = 'macho' if 'apple' in t else 'coff' if ('windows' in t or 'mingw' in t) else 'elf'
    x86 = bool(re.match(r'(x86_64|i[3-6]86)', t))
    i386pic = t.startswith('i') and fmt == 'elf' and '-fPIC' in job['flags']
    return t, fmt, x86, i386pic


def job_name(job: Job) -> str:
    parts = [job['label'], job['opt']]
    if job['ff']:
        parts.append(job['ff'])
    return '%s [%s]' % (' '.join(parts), job['tu'])


def job_file(job: Job, n: int) -> str:
    s = re.sub(r'[^A-Za-z0-9_.+=-]+', '_', '%03d_%s_%s_%s%s' % (
        n, job['label'], job['opt'].strip('-/'), job['tu'], '_ff' if job['ff'] else ''))
    return str(BUILD / s)


def norm(sym: str, fmt: str, t: str) -> str:
    """strip the C-level underscore on Mach-O and 32-bit COFF."""
    if fmt == 'macho' or (fmt == 'coff' and t.startswith('i')):
        if sym.startswith('_'):
            return sym[1:]
    return sym


def ours(sym: str) -> bool:
    return sym.startswith('dz_')


def compile_cmd(job: Job, obj: str) -> list[str]:
    src = str(SRC[job['tu']])
    drv = job['drv']
    if drv == 'clang-cl':
        cmd = [drv, '/nologo', '/c', job['opt'], '/I' + str(ROOT)] + job['flags'] + \
              frame_flags(job) + ['/Fo' + obj, src]
        return cmd
    cmd = [drv] + job['flags'] + [job['opt'], '-I' + str(ROOT), '-fno-lto']
    if drv in ('gcc', 'g++'):
        cmd.remove('-fno-lto')
    if job['ff']:
        cmd.append(job['ff'])
    if job['kind'] == 'syntax':
        return cmd + ['-fsyntax-only', src]
    return cmd + frame_flags(job) + ['-c', src, '-o', obj]


def symbols(obj: str) -> list[Sym]:
    """llvm-objdump -t: list of (name, section, value, size or None, defined)."""
    rc, out = run(['llvm-objdump', '-t', obj])
    syms: list[Sym] = []
    for l in out.splitlines():
        m = re.match(r'^\[\s*\d+\]\(sec\s+(-?\d+)\)\(fl [^)]*\)\(ty\s+([0-9a-f]+)\)'
                     r'\(scl\s+([0-9a-f]+)\)\s*\(nx \d+\)\s+0x([0-9a-f]+)\s+(\S+)', l)
        if m:  # COFF
            sec = int(m.group(1))
            syms.append({'name': m.group(5), 'sec': sec, 'val': int(m.group(4), 16),
                         'size': None, 'func': m.group(2) == '20'})
            continue
        m = re.match(r'^([0-9a-f]+)\s+(.{7})\s+(\S+)\s+(?:([0-9a-f]+)\s+)?'
                     r'(?:\.hidden\s+)?(\S+)$', l)
        if m:  # ELF / Mach-O
            syms.append({'name': m.group(5), 'sec': m.group(3), 'val': int(m.group(1), 16),
                         'size': int(m.group(4), 16) if m.group(4) else None,
                         'func': 'F' in m.group(2)})
    return syms


def sections(obj: str) -> list[Sec]:
    """llvm-objdump -h: list of (index, name, size)."""
    rc, out = run(['llvm-objdump', '-h', obj])
    secs: list[Sec] = []
    for l in out.splitlines():
        m = re.match(r'^\s*(\d+)\s+(\S+)\s+([0-9a-f]+)\s+[0-9a-f]+', l)
        if m:
            secs.append((int(m.group(1)), m.group(2), int(m.group(3), 16)))
    return secs


def relocs(obj: str) -> list[Reloc]:
    """llvm-objdump -r: list of (section, offset, type, symbol, addend)."""
    rc, out = run(['llvm-objdump', '-r', obj])
    rs: list[Reloc] = []
    sec = None
    for l in out.splitlines():
        m = re.match(r'^RELOCATION RECORDS FOR \[(.*)\]:', l)
        if m:
            sec = m.group(1)
            continue
        m = re.match(r'^([0-9a-f]+)\s+(\S+)\s*(\S*)$', l)
        if m and sec is not None:
            v = m.group(3)
            add = 0
            mm = re.match(r'^(.*?)([+-]0x[0-9a-f]+)$', v)
            if mm:
                v = mm.group(1)
                add = int(mm.group(2), 16)
            rs.append((sec, int(m.group(1), 16), m.group(2), v, add))
    return rs


def sec_name(s: int | str, secs: list[Sec]) -> str:
    if isinstance(s, int):
        for i, n, sz in secs:
            if i + 1 == s or (i == s and secs and secs[0][0] == 1):
                return n
        return str(s)
    if ',' in s:  # Mach-O "__TEXT,__text"
        return s.split(',')[1]
    return s


def sym_extent(sym: Sym, syms: list[Sym], secs: list[Sec],
               fmt: str) -> tuple[str, int, int]:
    """(section name, start, end) of a defined symbol."""
    sn = sec_name(sym['sec'], secs)
    start = sym['val']
    size = sym['size']
    if not size:
        later = sorted(x['val'] for x in syms if sec_name(x['sec'], secs) == sn
                       and x['val'] > start)
        ssz = [sz for i, n, sz in secs if n == sn]
        end = later[0] if later else (ssz[0] if ssz else start)
        if fmt == 'elf' and size == 0:
            end = start
    else:
        end = start + size
    return sn, start, end


def check_obj(job: Job, obj: str, t: str, fmt: str, x86: bool,
              i386pic: bool) -> tuple[list[str], list[str]]:
    fails: list[str] = []
    notes: list[str] = []
    # 1. undefined symbols
    rc, out = run(['llvm-nm', '-u', obj])
    if rc:
        return ['1: llvm-nm failed: ' + out.strip()[:200]], notes
    for l in out.split():
        if l == 'U':
            continue
        n = norm(l, fmt, t)
        if ours(n) or (i386pic and PIC386.match(n)):
            continue
        fails.append('1: undefined `%s`' % l)

    syms = symbols(obj)
    secs = sections(obj)
    rs = relocs(obj)
    defined: dict[str, Sym] = {}
    for s in syms:
        if s['sec'] not in ('*UND*', 0, -1, '*ABS*', '*COM*', -2) and s['name']:
            defined.setdefault(norm(s['name'], fmt, t), s)

    # 2. relocation inside dz__tab
    tab = defined.get('dz__tab')
    tab_ext = sym_extent(tab, syms, secs, fmt) if tab else None
    if tab_ext:
        sn, a, b = tab_ext
        for sec, off, typ, v, add in rs:
            if sec_name(sec, secs) == sn and a <= off < b:
                fails.append('2: relocation %s -> %s at dz__tab+0x%x' % (typ, v, off - a))
    else:
        notes.append('2: no dz__tab yet')

    # 3. indirect jmp
    if x86:
        rc, out = run(['llvm-objdump', '-d', '--no-show-raw-insn', obj])
        fn = '?'
        for l in out.splitlines():
            m = re.match(r'^[0-9a-f]+ <(.*)>:', l)
            if m:
                fn = m.group(1)
            elif INDIRECT_JMP.search(l):
                fails.append('3: indirect jmp in `%s`: %s' % (fn, l.strip()))
    else:
        notes.append('3: not checked')

    # 7. code relocations (library code only: constants the compiler makes
    #    for the caller's own operand values belong to the caller)
    if job['tu'] != 'impl':
        notes.append('7: not applied to user code')
        return fails, notes
    funcs: dict[str, list[tuple[int, int, str]]] = {}
    for name, s in defined.items():
        sn, a, b = sym_extent(s, syms, secs, fmt)
        funcs.setdefault(sn, []).append((a, b, name))
    secnames = {n for i, n, sz in secs}
    for sec, off, typ, v, add in rs:
        if not CODE_SEC.match(sec_name(sec, secs)):
            continue
        if IGNORE_RTYPE.search(typ) and (v in ('', '*ABS*') or 'RELAX' in typ
                                         or 'ALIGN' in typ):
            continue
        if 'PCREL_LO12' in typ and v.startswith('.L'):
            continue  # points at its own auipc, whose HI20 is checked
        n = norm(v, fmt, t)
        if ours(n) or (i386pic and PIC386.match(n)):
            continue
        target = sec_name(n, secs) if not n.startswith('.L') else None
        if n in secnames or (n.startswith('.') and target):
            # section symbol + addend: must land in dz__tab or a dz_ function
            hit = None
            for adj in (0, 4, 8):
                x = add + adj
                for a, b, name in funcs.get(n, []):
                    if a <= x < b and (name == 'dz__tab' or ours(name)):
                        hit = name
                if hit:
                    break
            if hit:
                continue
            fails.append('7: %s reloc %s -> %s%+#x (not dz__tab / dz_ fn)'
                         % (sec_name(sec, secs), typ, v, add))
            continue
        fails.append('7: %s reloc %s -> `%s`' % (sec_name(sec, secs), typ, v))

    # 5. freestanding link (impl only)
    if job['tu'] == 'impl':
        ent = defined.get('dz_version')
        if not ent:
            notes.append('5: no dz_version entry')
        elif fmt == 'elf':
            if which('ld.lld'):
                exe = obj + '.elf'
                rc, out = run(['ld.lld', '-o', exe, '--no-undefined', '-e',
                               ent['name'], '--static', obj])
                if rc:
                    fails.append('5: ld.lld -nostdlib --no-undefined: ' +
                                 ' | '.join(out.strip().splitlines()[:3]))
            else:
                notes.append('5: ld.lld missing')
        elif fmt == 'coff':
            if which('lld-link'):
                exe = obj + '.efi'
                rc, out = run(['lld-link', '/nologo', '/nodefaultlib',
                               '/subsystem:efi_application', '/entry:dz_version',
                               '/machine:' + ('x86' if t.startswith('i') else 'x64'),
                               '/out:' + exe, obj])
                if rc:
                    fails.append('5: lld-link /nodefaultlib: ' +
                                 ' | '.join(out.strip().splitlines()[:3]))
            else:
                notes.append('5: lld-link missing')
        else:
            notes.append('5: no Mach-O link')
    return fails, notes


def do_job(job: Job, n: int, verbose: bool) -> JobResult:
    name = job_name(job)
    if not which(job['drv']):
        return 'SKIP', name, '%s not found' % job['drv'], None
    t, fmt, x86, i386pic = target_of(job)
    obj = job_file(job, n) + '.o'
    cmd = compile_cmd(job, obj)
    rc, out = run(cmd)
    if rc:
        diag = [l for l in out.splitlines() if 'error' in l.lower()] or out.splitlines()
        msg = diag[0].strip() if diag else 'exit %d' % rc
        msg = msg.replace(str(ROOT) + os.sep, '').replace(str(ROOT) + '/', '')
        if re.search(r'unknown target|No available targets|unable to create target'
                     r'|unknown argument.*target', out):
            return 'SKIP', name, 'target not supported: ' + msg, None
        if job['kind'] == 'syntax' or not ('frame-larger-than' in out
                                           or 'stack frame size' in out):
            return 'FAIL', name, 'compile: ' + msg, (cmd if verbose else None, [])
        # condition 4 failed: rebuild without the limit to check the rest
        frames = {re.sub(r'^.*?error: ', '', l.strip()).replace(
                  ' [-Werror,-Wframe-larger-than]', '').replace(
                  ' [-Werror=frame-larger-than=]', '')
                  for l in out.splitlines() if 'frame' in l and 'error:' in l}
        frames = sorted(frames, key=lambda x: -int((re.findall(r'\d+', x) or ['0'])[0]))
        fl = frame_flags(job)
        rc, out = run([c for c in cmd if c not in fl])
        pre = ['4: ' + f for f in frames]
        if rc:
            return 'FAIL', name, pre[0], (cmd if verbose else None, pre)
    else:
        pre = []
    if job['kind'] == 'syntax':
        return 'PASS', name, '', None
    missing = [x for x in ('llvm-nm', 'llvm-objdump') if not which(x)]
    if missing:
        return 'SKIP', name, 'compiled; %s not found' % ', '.join(missing), None
    fails, notes = check_obj(job, obj, t, fmt, x86, i386pic)
    fails = pre + fails
    if fails:
        more = '' if len(fails) == 1 else ' (+%d more)' % (len(fails) - 1)
        return 'FAIL', name, fails[0] + more, (cmd if verbose else None, fails)
    return 'PASS', name, '; '.join(notes), None


def main(argv: list[str]) -> int:
    quick = '--quick' in argv
    keep = '--keep' in argv
    verbose = '-v' in argv
    jn = os.cpu_count() or 4
    if '-j' in argv:
        jn = int(argv[argv.index('-j') + 1])
    for a in argv[1:]:
        if a not in ('--quick', '--keep', '-v', '-j') and not a.isdigit():
            sys.stderr.write(__doc__)
            return 2

    try:
        BUILD.mkdir(parents=True, exist_ok=True)
        with open(SRC['impl'], 'w') as fh:
            fh.write('#define DZ_IMPLEMENTATION\n#include "dizam.h"\n')
    except OSError as e:
        sys.stderr.write('dz_audit: cannot write %s: %s\n' % (SRC['impl'], e.strerror or e))
        return 1
    for tl in TOOLS:
        if not which(tl):
            print('note: %s not found; the conditions that need it are skipped' % tl)

    jobs = expand(quick)
    res: list[Any] = [None] * len(jobs)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jn) as ex:
        fut = {ex.submit(do_job, j, i, verbose): i for i, j in enumerate(jobs)}
        for f in concurrent.futures.as_completed(fut):
            res[fut[f]] = f.result()

    cnt = {'PASS': 0, 'FAIL': 0, 'SKIP': 0}
    for st, name, msg, extra in res:
        cnt[st] += 1
        print('%-4s %s%s' % (st, name, (': ' + msg) if msg else ''))
        if st == 'FAIL' and extra:
            cmd, fl = extra if isinstance(extra, tuple) else (extra, [])
            if verbose:
                for x in fl[1:]:
                    print('       ' + x)
            if cmd:
                print('       $ ' + ' '.join(cmd))
    print('audit: %d rows: %d pass, %d fail, %d skip%s' % (
        len(res), cnt['PASS'], cnt['FAIL'], cnt['SKIP'], ' (quick)' if quick else ''))
    if not keep:
        shutil.rmtree(BUILD, ignore_errors=True)
        try:
            BUILD.parent.rmdir()
        except OSError:
            pass
    return 1 if cnt['FAIL'] else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
