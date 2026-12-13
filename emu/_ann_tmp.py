import sys
from fr_emu import TABLE, sx
SCALE={"disp10":4,"disp9":2,"disp8":1,"udisp6":4,"u10":4,"dir10":4,"dir9":2,"dir8":1}
BASE=0x40000
data=open('../data/B3000111.bin','rb').read()

def se(raw,k):
    return sx(raw,8)*SCALE[k]

def fmt(a):
    off=a-BASE
    ins=TABLE.decode(data,off)
    if ins is None:
        return f"{a:06X}  ?? {data[off:off+2].hex()}"
    mn,bs,v,size,w=ins
    g=v.get
    s=""
    ri=g('ri'); rj=g('rj')
    if mn in ("ld","lduh","ldub"):
        sz={"ld":4,"lduh":2,"ldub":1}[mn]
        if bs in (0x400,0x500,0x600): base=f"[r{rj}]"
        elif bs in (0,0x100,0x200): base=f"[r13+r{rj}]"
        elif bs in (0x2000,): base=f"[r14{se(g('disp10'),'disp10'):+d}]"
        elif bs in (0x4000,): base=f"[r14{se(g('disp9'),'disp9'):+d}]"
        elif bs in (0x6000,): base=f"[r14{se(g('disp8'),'disp8'):+d}]"
        elif bs==0x300: base=f"[r15+{g('udisp6')*4}]"
        elif bs==0x700: base="[r15+]"
        else: base=f"base{bs:x}"
        return f"{a:06X}  {mn}: r{ri} <- u{sz*8}{base}"
    if mn in ("st","sth","stb"):
        sz={"st":4,"sth":2,"stb":1}[mn]
        if bs in (0x1400,0x1500,0x1600): base=f"[r{rj}]"
        elif bs in (0x1000,0x1100,0x1200): base=f"[r13+r{rj}]"
        elif bs==0x3000: base=f"[r14{se(g('disp10'),'disp10'):+d}]"
        elif bs==0x5000: base=f"[r14{se(g('disp9'),'disp9'):+d}]"
        elif bs==0x7000: base=f"[r14{se(g('disp8'),'disp8'):+d}]"
        elif bs==0x1300: base=f"[r15+{g('udisp6')*4}]"
        elif bs==0x1700: base="[-r15] (push)"
        elif bs==0x1780: return f"{a:06X}  push dr{g('rs2')}"
        elif bs==0x1790: return f"{a:06X}  push PS"
        else: base=f"base{bs:x}"
        return f"{a:06X}  {mn}: u{sz*8}{base} <- r{ri}"
    if mn in ("and","or","eor","add","sub","subn","addn","cmp","andh","orh","eorh","andb","orb","eorb","xchb"):
        if rj is not None:
            return f"{a:06X}  {mn}: r{ri} = r{ri} {mn} r{rj} ; ri={ri} rj={rj}"
    if mn in ("add","addn") and 'u4' in v:
        return f"{a:06X}  {mn}: r{ri} += {g('u4')}"
    if mn.startswith('ldi'):
        for k in ('i8','i20','i32'):
            if k in v: return f"{a:06X}  {mn}: r{ri} = 0x{v[k]:X}"
    if mn in ("mov",):
        return f"{a:06X}  mov: r{ri} = r{rj}"
    # default: original
    import fr_dis
    return fr_dis.line(data,off,BASE)[0]

if __name__=="__main__":
    a=int(sys.argv[1],0); b=int(sys.argv[2],0) if len(sys.argv)>2 else a+0x60
    x=a
    while x<b:
        t=fmt(x)
        print(t)
        off=x-BASE
        ins=TABLE.decode(data,off)
        x+= ins[3] if ins else 2
