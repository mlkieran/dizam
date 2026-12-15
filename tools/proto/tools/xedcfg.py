# Resolve the list of XED data files used by a default build (all chips on).
# Mirrors xed_mbuild.py:_configure_libxed_extensions + _parse_extf_files_new, as read (not executed).
import os, re, sys, ast, collections

BASE_EXT = ['rdrand','glm','sha','xsaveopt','xsaves','xsavec','clflushopt','rdrand','rdseed',
            'fsgsbase','smap','xsaveopt','sgx','rdpid','pt','tremont','movdir','waitpkg','cldemote',
            'avx','xsaveopt','fsgsbase','rdrand','ivbavx','hswavx','hswbmi','hsw','bdw','smap','rdseed']

def chips_to_layers(xed_root):
    """Extract the CHIPS_TO_LAYER literal from pysrc/xed_chips_to_layers.py without importing it."""
    src = open(os.path.join(xed_root, 'pysrc', 'xed_chips_to_layers.py'), encoding='utf-8').read()
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == 'CHIPS_TO_LAYER':
            return ast.literal_eval(node.value)
    raise SystemExit('CHIPS_TO_LAYER not found')

def resolve(xed_root, disabled=()):
    df = os.path.join(xed_root, 'datafiles')
    extf = []
    def add(path):
        e = os.path.join(df, *path.strip().split('/'))
        if not path.endswith('.cfg'):
            e = os.path.join(e, 'files.cfg')
        e = os.path.normpath(e)
        if e not in extf:
            extf.append(e)
    for p in BASE_EXT:
        add(p)
    for chip, layers in chips_to_layers(xed_root).items():
        if chip in disabled:
            continue
        for l in layers:
            add(l)
    extf = [os.path.normpath(os.path.join(df, 'files.cfg')),
            os.path.normpath(os.path.join(df, 'files-xregs.cfg'))] + extf
    # Same semantics as xed_mbuild.py generator_inputs_t.add_file(): each file type has a current priority
    # (initially 1); a file with a higher priority clears the list and raises the priority, a file with a
    # lower priority is skipped, equal priority appends.  "remove" lines are applied after all cfg files.
    files = collections.defaultdict(list)
    prio = collections.defaultdict(lambda: 1)
    removes = collections.defaultdict(list)
    other = []
    def add_file(pt, fname, p):
        if prio[pt] > p:
            other.append(('(priority)', 'skipped low-priority %s %s' % (pt, fname)))
            return
        if prio[pt] < p:
            other.append(('(priority)', 'priority %d file %s cleared %d %s files' % (p, fname, len(files[pt]), pt)))
            files[pt] = []
            prio[pt] = p
        if fname in files[pt]:
            raise SystemExit('duplicate line %s:%s' % (pt, fname))
        files[pt].append(fname)
    for ef in extf:
        if not os.path.exists(ef):
            raise SystemExit('missing cfg ' + ef)
        edir = os.path.dirname(ef)
        for line in open(ef, encoding='utf-8', errors='replace'):
            line = re.sub(r'#.*$', '', line.strip()).strip()
            if not line:
                continue
            w = [x.strip() for x in line.split(':')]
            cmd = w[0]
            fx = lambda s: os.path.normpath(os.path.join(edir, s))
            if cmd == 'clear':
                files[w[1]] = []
                other.append((ef, line))
            elif cmd in ('define', 'remove-source', 'add-source', 'replace-source', 'add-tests',
                         'no-enc2-instructions'):
                other.append((ef, line))
            elif cmd == 'remove':
                removes[w[1]].append(fx(w[2]))
                other.append((ef, line))
            elif cmd == 'add':
                add_file(w[1], fx(w[2]), int(w[3]) if len(w) > 3 else 1)
            else:
                if len(w) not in (2, 3):
                    raise SystemExit('bad cfg line %s: %s' % (ef, line))
                add_file(w[0], fx(w[1]), int(w[2]) if len(w) > 2 else 1)
    out = {}
    for pt, lst in files.items():
        out[pt] = [x for x in lst if x not in removes.get(pt, [])]
    return extf, out, other

if __name__ == '__main__':
    root = sys.argv[1]
    extf, files, other = resolve(root)
    print('cfg files:', len(extf))
    for k, v in sorted(files.items()):
        print(k, len(v))
    for o in other:
        print('OTHER', os.path.basename(os.path.dirname(o[0])), o[1])
    allcfg = set()
    for d, _, fs in os.walk(os.path.join(root, 'datafiles')):
        for f in fs:
            if f.endswith('.cfg'):
                allcfg.add(os.path.normpath(os.path.join(d, f)))
    print('cfg NOT used:', sorted(os.path.relpath(x, root) for x in allcfg - set(extf)))
    missing = [f for v in files.values() for f in v if not os.path.exists(f)]
    print('missing data files:', missing)
