# measure2.py - -Os objects for each TU and compiler/target; reports .text and
# read-only data bytes (llvm-size -A), backward jumps (llvm-objdump), undefined
# symbols (llvm-nm -u), and instruction counts. Usage: python -I measure2.py
import subprocess, re, os
os.chdir(os.path.dirname(os.path.abspath(__file__)))
os.makedirs("o", exist_ok=True)
F = ["-Os", "-ffreestanding", "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-Wall", "-Wextra", "-c"]
CC = {
	"clang-x64":  ["clang", "--target=x86_64-pc-windows-msvc"],
	"gcc-x64":    ["gcc", "-fno-ident"],
	"clang-i686": ["clang", "--target=i686-pc-windows-msvc"],
	"gcc-i686":   ["gcc", "-m32", "-fno-ident"],
}
JOBS = []
for tu in ("scan64", "scan64_v1", "ref"):
	for cc in ("clang-x64", "gcc-x64"):
		JOBS.append((tu, cc, []))
JOBS.append(("scan64", "clang-x64", ["-DDZ__CLS_ATTR=inline"]))
JOBS.append(("scan64", "gcc-x64", ["-DDZ__CLS_ATTR=inline"]))
for tu in ("scan32", "scan32_v1", "ref"):
	for cc in ("clang-i686", "gcc-i686"):
		JOBS.append((tu, cc, []))
JOBS.append(("scan32", "clang-i686", ["-DDZ__CLS_ATTR=inline"]))
JOBS.append(("scan32", "gcc-i686", ["-DDZ__CLS_ATTR=inline"]))
for cc in CC:
	JOBS.append(("scanS", cc, []))
JOBS.append(("scan32", "clang-x64", []))
JOBS.append(("scan32", "gcc-x64", []))

def sh(a):
	r = subprocess.run(a, capture_output=True, text=True)
	if r.returncode:
		raise SystemExit(" ".join(a) + "\n" + r.stderr)
	return r.stdout

print("%-10s %-11s %-7s %5s %6s %5s %5s %s" % ("tu", "build", "attr", "text", "rodata", "insns", "back", "undef"))
for tu, cc, extra in JOBS:
	obj = "o/%s.%s%s.o" % (tu, cc, ".inl" if extra else "")
	sh(CC[cc] + F + extra + [tu + ".c", "-o", obj])
	text = ro = 0
	for ln in sh(["llvm-size", "-A", obj]).splitlines():
		m = re.match(r"^(\S+)\s+(\d+)\s+\d+$", ln)
		if not m: continue
		if m.group(1).startswith(".text"): text += int(m.group(2))
		elif m.group(1).startswith((".rdata", ".rodata", ".data", ".bss")): ro += int(m.group(2))
	d = sh(["llvm-objdump", "-d", "--no-show-raw-insn", obj])
	back = 0; insns = 0; pad = 0
	for ln in d.splitlines():
		m = re.match(r"^\s+([0-9a-f]+):\s+(\S+)\s*(.*)$", ln)
		if not m: continue
		insns += 1
		if m.group(2) in ("nop", "int3") or m.group(2).startswith("nop"): pad += 1
		if m.group(2).startswith(("j", "loop")):
			t = re.match(r"^(?:0x)?([0-9a-f]+)\b", m.group(3))
			if t and int(t.group(1), 16) <= int(m.group(1), 16):
				back += 1
	und = sh(["llvm-nm", "-u", obj]).split()
	print("%-10s %-11s %-7s %5d %6d %5d %5d %s" % (tu, cc, "inline" if extra else "", text, ro, insns - pad, back, ",".join(und) or "-"))
