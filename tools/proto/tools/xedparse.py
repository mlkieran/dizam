# Stage 1: read XED instruction-definition blocks from the dec-instructions file list.
# Standard library only. Reads XED text as data; executes nothing from the XED tree.
import os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xedcfg

SLASH = re.compile(r'(?P<l>[a-z])/(?P<n>[0-9]+)')
def expand_slashes(s):
    m = SLASH.search(s)
    while m:
        s = s.replace(m.group(0), int(m.group('n')) * m.group('l'), 1)
        m = SLASH.search(s)
    return s

def continuations(lines):
    out = []; i = 0; n = len(lines)
    cur = None
    while i < n:
        line = re.sub(r'#.*$', '', lines[i]).strip() if cur is None else lines[i]
        i += 1
        if cur is not None:
            # XED joins the stripped, de-commented previous line with the RAW next line, then reprocesses
            line = re.sub(r'#.*$', '', cur + line).strip()
            cur = None
        if line == '':
            continue
        if line.endswith('\\'):
            cur = line[:-1]
            if i >= n:
                out.append(cur); cur = None
            continue
        out.append(line)
    return out

def load_state_bits(files):
    d = []
    for f in files:
        for line in open(f, encoding='utf-8', errors='replace'):
            line = re.sub(r'#.*$', '', line).strip()
            if not line:
                continue
            line = expand_slashes(line)
            m = re.match(r'(?P<k>\S+)\s+(?P<v>.*)', line)
            if not m:
                raise SystemExit('bad state line ' + line)
            d.append((re.compile(r'\b' + m.group('k') + r'\b'), m.group('v').strip()))
    return d

def parse_files(files, state_bits, root):
    """Return (records, udeletes, deletes). A record is one PATTERN line with its block's fields."""
    recs = []; udel = set(); idel = set(); problems = []
    nt = 'Unknown'   # XED concatenates the files, so the nonterminal header carries over to the next file
    for fn in files:
        rel = os.path.relpath(fn, root).replace('\\', '/')
        lines = continuations(open(fn, encoding='utf-8', errors='replace').read().split('\n'))
        d = None; blk = 0
        for line in lines:
            line = expand_slashes(line)
            if line.startswith('UDELETE'):
                m = re.match(r'^UDELETE\s*:\s*(\S+)', line); udel.add(m.group(1)); continue
            if line.startswith('DELETE'):
                m = re.match(r'^DELETE\s*:\s*(\S+)', line); idel.add(m.group(1)); continue
            raw = line
            for k, v in state_bits:
                line = k.sub(v, line)
            m = re.match(r'^([A-Za-z_0-9]+)\(\)::', line)
            if m:
                nt = m.group(1); continue
            if line == '{':
                if d is not None: problems.append((rel, 'nested {'))
                d = collections.defaultdict(list); d['_nt'] = nt; d['_raw'] = []; blk += 1
                continue
            if line == '}':
                if d is None:
                    problems.append((rel, 'stray }')); continue
                P = d['PATTERN']; O = d['OPERANDS']
                if len(P) != len(O):
                    problems.append((rel, 'pattern/operands count mismatch %s' % d.get('ICLASS')))
                for i in range(len(P)):
                    r = {'file': rel, 'nt': d['_nt'], 'block': blk, 'sub': i,
                         'pattern': P[i], 'pattern_unexpanded': d['_raw'][i],
                         'operands': O[i] if i < len(O) else '',
                         'iform': d['IFORM'][i] if i < len(d['IFORM']) else ''}
                    for k, v in d.items():
                        if k in ('PATTERN', 'OPERANDS', 'IFORM', '_nt', '_raw'):
                            continue
                        if len(v) == 1: r[k.lower()] = v[0]
                        elif i < len(v): r[k.lower()] = v[i]
                        else: problems.append((rel, 'field %s has %d values' % (k, len(v))))
                    recs.append(r)
                d = None
                continue
            if d is None:
                problems.append((rel, 'line outside block: ' + line[:60])); continue
            if ':' not in line:
                problems.append((rel, 'no colon: ' + line[:60])); continue
            k, v = line.split(':', 1); k = k.strip(); v = v.strip()
            if k == 'PATTERN':
                d['IFORM'].append('')
                d['_raw'].append(raw.split(':', 1)[1].strip())
            if k == 'IFORM':
                d['IFORM'][-1] = v
            else:
                d[k].append(v)
    return recs, udel, idel, problems

def apply_deletes(recs, udel, idel):
    stats = {}
    a = [r for r in recs if r.get('uname') not in udel]
    stats['udelete_dropped'] = len(recs) - len(a)
    # version override, as in XED's generator.py:remove_overridden_versions(): applied separately inside
    # each instruction nonterminal (INSTRUCTIONS, AVX_INSTRUCTIONS, EVEX_INSTRUCTIONS, XOP_INSTRUCTIONS, ...);
    # per iclass only the records carrying the highest VERSION survive (no VERSION line = version 0).
    keep = collections.OrderedDict(); dropped = 0
    for r in a:
        key = (r['nt'], r['iclass']); v = int(r.get('version', 0))
        if key not in keep:
            keep[key] = (v, [r])
        elif v == keep[key][0]:
            keep[key][1].append(r)
        elif v > keep[key][0]:
            dropped += len(keep[key][1]); keep[key] = (v, [r])
        else:
            dropped += 1
    stats['version_dropped'] = dropped
    out = [r for _, lst in keep.values() for r in lst]
    stats['iclass_delete_names'] = sorted(idel)
    return out, stats

def load(root, disabled=()):
    extf, files, other = xedcfg.resolve(root, disabled)
    sb = load_state_bits(files['state'])
    recs, udel, idel, problems = parse_files(files['dec-instructions'], sb, root)
    raw_n = len(recs)
    recs, stats = apply_deletes(recs, udel, idel)
    stats.update(raw_patterns=raw_n, udelete_names=sorted(udel), problems=problems,
                 n_dec_instruction_files=len(files['dec-instructions']), n_cfg=len(extf))
    return recs, stats, files

if __name__ == '__main__':
    recs, stats, files = load(sys.argv[1])
    print({k: (v if not isinstance(v, list) or len(v) < 30 else len(v)) for k, v in stats.items()})
    print('patterns', len(recs), 'iclasses', len({r['iclass'] for r in recs}))
    keys = collections.Counter(k for r in recs for k in r)
    print(keys)
    tok = collections.Counter()
    for r in recs:
        for t in r['pattern'].split():
            t2 = re.sub(r'0x[0-9A-Fa-f]+', '0xNN', t)
            tok[t2] += 1
    for t, c in sorted(tok.items()):
        print(c, t)
