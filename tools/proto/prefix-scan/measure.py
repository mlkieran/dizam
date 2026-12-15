# measure.py - compile every size TU with four compiler/target pairs at -Os, then report per object:
# code bytes (instruction bytes, padding excluded), read-only data bytes, undefined symbols,
# backward branches (loops), calls. Usage: python -I measure.py [tu ...]
import subprocess, re, sys, os
here = os.path.dirname(os.path.abspath(__file__))
os.chdir(here)
CF = ["-Os", "-ffreestanding", "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-Wall", "-Wextra", "-c"]
CFG = [
    ("clang-x64",  ["clang", "--target=x86_64-pc-windows-gnu"]),
    ("gcc-x64",    ["gcc", "-fno-ident"]),
    ("clang-i686", ["clang", "--target=i686-pc-windows-gnu"]),
    ("gcc-i686",   ["gcc", "-m32", "-fno-ident"]),
]
tus = sys.argv[1:] or ["v_l0", "v_l1", "v_u", "v_s"]
PAD = {"nop", "int3", "nopw", "nopl", "xchg", "data16", "cs"}
def run(a):
    return subprocess.run(a, capture_output=True, text=True)
rows = []
for tu in tus:
    for name, cc in CFG:
        obj = "obj/%s.%s.o" % (tu, name)
        os.makedirs("obj", exist_ok=True)
        r = run(cc + CF + [tu + ".c", "-o", obj])
        if r.returncode or r.stderr.strip():
            print(name, tu, "COMPILER:", r.stderr.strip())
            if r.returncode: continue
        d = run(["objdump", "-d", "-w", "--no-addresses" if False else "-z", obj]).stdout
        code = 0; back = []; calls = 0; insns = []
        func = None; fsz = {}
        for ln in d.splitlines():
            m = re.match(r"^([0-9a-f]+) <(.+)>:$", ln)
            if m:
                func = m.group(2); continue
            m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(\S+)?\s*(.*)$", ln)
            if not m: continue
            addr = int(m.group(1), 16); nb = len(m.group(2).split()); mn = m.group(3) or ""; ops = m.group(4)
            insns.append((func, addr, nb, mn, ops))
        # strip padding: nops / int3 that follow a ret/jmp up to the next function start are alignment
        keep = []
        for i, (func, addr, nb, mn, ops) in enumerate(insns):
            if mn in ("nop", "int3", "nopw", "nopl") or (mn in ("xchg",) and "%ax,%ax" in ops) or (mn in ("data16", "cs") ):
                # padding only if everything until next function start / end is padding
                j = i; allpad = True
                while j < len(insns) and insns[j][0] == func:
                    if not (insns[j][3] in ("nop", "int3", "nopw", "nopl", "data16", "cs") or (insns[j][3] == "xchg" and "%ax,%ax" in insns[j][4])):
                        allpad = False; break
                    j += 1
                if allpad: continue
            keep.append((func, addr, nb, mn, ops))
        for func, addr, nb, mn, ops in keep:
            code += nb; fsz[func] = fsz.get(func, 0) + nb
            if mn.startswith("call"): calls += 1
            elif mn.startswith("j") or mn.startswith("loop"):
                m = re.match(r"^([0-9a-f]+) <", ops)
                if m and int(m.group(1), 16) <= addr:
                    # a tail jump to an earlier function is not a loop: require same function
                    tgt = int(m.group(1), 16)
                    tf = [f for f, a, n2, _, _ in keep if a == tgt]
                    if tf and tf[0] == func and not re.search(r"<%s>$" % re.escape(func), ops.strip()) or (tf and tf[0] == func and "+0x" in ops):
                        back.append("%s@%x->%x" % (mn, addr, tgt))
        h = run(["objdump", "-h", obj]).stdout
        ro = 0
        for m in re.finditer(r"^\s*\d+\s+(\.rdata\S*|\.rodata\S*|\.data\S*|\.bss\S*)\s+([0-9a-f]+)", h, re.M):
            ro += int(m.group(2), 16)
        und = [l.split()[-1] for l in run(["nm", "-u", obj]).stdout.splitlines() if l.strip()]
        rows.append((tu, name, code, ro, und, back, calls, fsz))
print("%-6s %-11s %5s %6s  %-5s %-5s %s" % ("tu", "build", "code", "rodata", "calls", "back", "undefined / per-function bytes"))
for tu, name, code, ro, und, back, calls, fsz in rows:
    print("%-6s %-11s %5d %6d  %-5d %-5d %s | %s %s" % (tu, name, code, ro, calls, len(back), ",".join(und) or "-", " ".join("%s=%d" % kv for kv in fsz.items()), " ".join(back)))
