import sys, collections

TR = sys.argv[1]
targets = set(a.lower() for a in sys.argv[2:])

prev = None
succ = collections.Counter()      # (prev, cur) for selected prevs
hits = collections.Counter()
prevpc = None
with open(TR, 'rb') as f:
    for line in f:
        p = line.split()
        if len(p) < 2:
            continue
        pc = p[1].decode()
        if prevpc is not None and prevpc in targets:
            hits[prevpc] += 1
            succ[(prevpc, pc)] += 1
        if pc in targets:
            pass
        prevpc = pc

print("hits:", dict(hits))
for (a, b), n in sorted(succ.items(), key=lambda x: -x[1]):
    print(f"{a} -> {b} : {n}")
