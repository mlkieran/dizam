# Build the mnemonic id list and printed texts from the dataset's mnemonics.txt.
# Rules (README section 8 / PLAN 8.4):
#   _NEAR dropped; *_LOCK and REP_/REPE_/REPNE_ classes have no id (base class gets one if missing);
#   ids alphabetical by id name, except the six condition-code families, each one block of 16 in
#   condition order placed where its slot-0 member (xO) sorts;
#   printed text = assembler spelling, lower case, XED disambiguation suffixes not printed.
import re

CC = ['O', 'NO', 'B', 'NB', 'Z', 'NZ', 'BE', 'NBE', 'S', 'NS', 'P', 'NP', 'L', 'NL', 'LE', 'NLE']
CC_TF = CC[:10] + ['T', 'F'] + CC[12:]
FAMS = {'J': CC, 'SET': CC, 'CMOV': CC, 'CFCMOV': CC, 'CCMP': CC_TF, 'CTEST': CC_TF}

# printed text where it is not just the lower-cased id name (judgment calls, tiny size effect)
TEXT = {
    'RET_FAR': 'retf', 'CALL_FAR': 'call', 'JMP_FAR': 'jmp',
    'MOVSD_XMM': 'movsd', 'CMPSD_XMM': 'cmpsd', 'BEXTR_XOP': 'bextr',
    'PEXTRW_SSE4': 'pextrw', 'VPEXTRW_C5': 'vpextrw',
    'SYSCALL_AMD': 'syscall', 'SYSRET_AMD': 'sysret', 'MOV_CR': 'mov', 'MOV_DR': 'mov',
    'FDISI8087_NOP': 'fdisi', 'FENI8087_NOP': 'feni', 'FSETPM287_NOP': 'fsetpm',
    'PREFETCH_EXCLUSIVE': 'prefetchw', 'PREFETCH_RESERVED': 'prefetch',
}


def fold_iclass(x):
    """XED iclass -> id name (README rules 1 and 2)."""
    x = re.sub(r'^(REP|REPE|REPNE)_', '', x)
    x = re.sub(r'_LOCK$', '', x)
    x = re.sub(r'_NEAR$', '', x)
    return x


def cc_family(idname):
    """-> (family, slot) or None"""
    for f, cc in FAMS.items():
        if idname.startswith(f) and idname[len(f):] in cc:
            # SETSSBSY, JMP etc. do not match because the tail must be a condition
            return f, cc.index(idname[len(f):])
    return None


def build(path):
    raw = open(path).read().split()
    ids = sorted(set(fold_iclass(x) for x in raw))
    fam_members = {}
    rest = []
    for x in ids:
        f = cc_family(x)
        if f:
            fam_members.setdefault(f[0], {})[f[1]] = x
        else:
            rest.append(x)
    for f, m in fam_members.items():
        assert sorted(m) == list(range(16)), (f, m)
    # place each family block where its slot-0 member sorts
    keyed = [(x, [x]) for x in rest]
    for f, m in fam_members.items():
        keyed.append((m[0], [m[i] for i in range(16)]))
    keyed.sort(key=lambda t: t[0])
    order = ['INVALID']
    for _, blk in keyed:
        order += blk
    text = ['' if x == 'INVALID' else TEXT.get(x, x.lower()) for x in order]
    for x, t in zip(order, text):
        assert '_' not in t, x
    return raw, order, text


if __name__ == '__main__':
    import sys, collections
    raw, order, text = build(sys.argv[1])
    print('xed iclasses', len(raw), 'ids incl INVALID', len(order))
    print('distinct printed texts', len(set(text)))
    c = collections.Counter(''.join(text))
    print('alphabet size', len(c), ''.join(sorted(c)))
    print('digit chars', sum(v for k, v in c.items() if k.isdigit()), 'of', sum(c.values()))
    print('char counts', sorted(c.items(), key=lambda x: -x[1]))
    print('max len', max(map(len, text)), [t for t in text if len(t) >= 16])
    print('total chars', sum(map(len, text)))
