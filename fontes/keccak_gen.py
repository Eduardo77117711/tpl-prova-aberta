# ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
# TPL v8 degrau 2 · gerador do nucleo Keccak-f[1600] (FIPS 202) e da ROM de vetores OFICIAIS do NIST (ACVP) para o chip.
# Escolhe 4 vetores por funcao (SHA3-256, SHA3-512, SHAKE128, SHAKE256): mensagem de 0 byte, 3 bytes, meia taxa e taxa-1
# (o caso em que o 0x06/0x1F e o 0x80 do padding caem no MESMO byte). Cada vetor e conferido tambem com o hashlib do Python.
# Escreve keccak_f1600.v (rodada combinacional, gerada) e keccak_kat.vh (ROM). Imprime o SELO dos dois arquivos.
import hashlib, json, os, sys
os.chdir(os.path.dirname(os.path.abspath(__file__)))
FUN = [('SHA3-256-2.0', 136, 0x06, 32, hashlib.sha3_256), ('SHA3-512-2.0', 72, 0x06, 64, hashlib.sha3_512),
       ('SHAKE-128-1.0', 168, 0x1F, 32, hashlib.shake_128), ('SHAKE-256-1.0', 136, 0x1F, 32, hashlib.shake_256)]
vet = []
for fn, (d, rate, ds, ob, hf) in enumerate(FUN):
    tests = json.load(open(f'vetores/{d}/internalProjection.json'))['testGroups'][0]['tests']
    for L in [0, 3, rate // 2, rate - 1]:
        t = next(x for x in tests if x['len'] == 8 * L)
        msg = bytes.fromhex(t['msg'])[:L]; md = bytes.fromhex(t['md'])[:ob]; ob2 = len(md)
        mine = hf(msg).digest(ob2) if d.startswith('SHAKE') else hf(msg).digest()
        assert mine == md, (d, L)
        vet.append((fn, L, msg, md, t['tcId'], d, ob2))
NV = len(vet)
rom = [f'// ROM gerada por keccak_gen.py: {NV} vetores oficiais NIST ACVP (tcId abaixo). Nao editar a mao.']
rom.append(f'localparam integer NV = {NV};')
fnbits = 0; lenbits = 0; msgbits = 0; mdbits = 0; obbits = 0
for i, (fn, L, msg, md, tc, d, ob2) in enumerate(vet):
    fnbits |= fn << (2 * i); lenbits |= L << (8 * i); obbits |= ob2 << (8 * i)
    msgbits |= int.from_bytes(msg.ljust(168, b'\0'), 'little') << (1344 * i)
    mdbits |= int.from_bytes(md.ljust(64, b'\0'), 'little') << (512 * i)
    rom.append(f'// v{i:02d} {d} tcId {tc} len {L} bytes, saida {ob2} bytes')
rom.append(f"localparam [{2*NV-1}:0] KFN = {2*NV}'h{fnbits:0{(2*NV+3)//4}x};")
rom.append(f"localparam [{8*NV-1}:0] KLEN = {8*NV}'h{lenbits:0{2*NV}x};")
rom.append(f"localparam [{8*NV-1}:0] KOB = {8*NV}'h{obbits:0{2*NV}x};")
rom.append(f"localparam [{1344*NV-1}:0] KMSG = {1344*NV}'h{msgbits:0{336*NV}x};")
rom.append(f"localparam [{512*NV-1}:0] KMD = {512*NV}'h{mdbits:0{128*NV}x};")
open('keccak_kat.vh', 'w', newline='\n').write('\n'.join(rom) + '\n')

R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]  # R[x][y]
def rc():
    out = []; lfsr = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            if lfsr & 1: c |= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)) & 0xFF
        out.append(c)
    return out
RC = rc()
L = lambda x, y: f'a[{64*(x+5*y)+63}:{64*(x+5*y)}]'
def rot(e, n): return e if n == 0 else f'{{{e}[{63-n}:0], {e}[63:{64-n}]}}'
v = ['// ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.',
     '// Keccak-f[1600] (FIPS 202), 1 rodada por ciclo. GERADO por keccak_gen.py (Arbitro 2). Lane (x,y) = bits [64*(x+5y) +: 64].',
     'module keccak_f1600 (input clk, input load, input [1599:0] din, output reg [1599:0] st, output busy);',
     '  reg [4:0] r = 5\'d24; assign busy = (r != 5\'d24);',
     '  reg [63:0] rcv; always @(*) case (r)']
v += [f"    5'd{i}: rcv = 64'h{c:016x};" for i, c in enumerate(RC)] + ["    default: rcv = 64'h0;", '  endcase']
v.append('  wire [1599:0] a = st;')
for x in range(5): v.append(f'  wire [63:0] c{x} = ' + ' ^ '.join(L(x, y) for y in range(5)) + ';')
for x in range(5): v.append(f'  wire [63:0] d{x} = c{(x-1)%5} ^ {rot(f"c{(x+1)%5}", 1)};')
for x in range(5):
    for y in range(5):
        v.append(f'  wire [63:0] t{x}{y} = {L(x, y)} ^ d{x};')
for x in range(5):
    for y in range(5):
        v.append(f'  wire [63:0] b{y}{(2*x+3*y)%5} = {rot(f"t{x}{y}", R[x][y])};')
for x in range(5):
    for y in range(5):
        e = f'b{x}{y} ^ (~b{(x+1)%5}{y} & b{(x+2)%5}{y})' + (' ^ rcv' if (x, y) == (0, 0) else '')
        v.append(f'  wire [63:0] n{x}{y} = {e};')
v.append('  wire [1599:0] nx = {' + ', '.join(f'n{x}{y}' for y in reversed(range(5)) for x in reversed(range(5))) + '};')
v += ['  initial st = 1600\'d0;',
      '  always @(posedge clk) begin',
      '    if (load) begin st <= din; r <= 5\'d0; end',
      '    else if (busy) begin st <= nx; r <= r + 5\'d1; end',
      '  end', 'endmodule', '// ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.']
open('keccak_f1600.v', 'w', newline='\n').write('\n'.join(v) + '\n')

# modelo Python identico ao Verilog gerado, conferido contra hashlib (controle do proprio gerador)
def perm(s):
    for r in range(24):
        A = [[s[x + 5 * y] for y in range(5)] for x in range(5)]
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        rl = lambda w, n: ((w << n) | (w >> (64 - n))) & (2**64 - 1) if n else w
        D = [C[(x - 1) % 5] ^ rl(C[(x + 1) % 5], 1) for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5): B[y][(2 * x + 3 * y) % 5] = rl(A[x][y] ^ D[x], R[x][y])
        s = [B[x][y] ^ (~B[(x + 1) % 5][y] & B[(x + 2) % 5][y]) & (2**64 - 1) for y in range(5) for x in range(5)]
        s = [s[y * 5 + x] for x in range(5) for y in range(5)]  # volta para ordem s[x+5y]
        s = [s[(i % 5) * 5 + i // 5] for i in range(25)]
        s[0] ^= RC[r]
    return s
ok = 0
for fn, Lb, msg, md, tc, d, ob in vet:
    rate, ds = FUN[fn][1], FUN[fn][2]
    blk = bytearray(200); blk[:Lb] = msg; blk[Lb] ^= ds; blk[rate - 1] ^= 0x80
    s = perm([int.from_bytes(blk[8 * i:8 * i + 8], 'little') for i in range(25)])
    out = b''.join(w.to_bytes(8, 'little') for w in s)[:ob]
    ok += out == md
print(f'MODELO PYTHON DO NUCLEO: {ok}/{NV} vetores')
for f in ['keccak_f1600.v', 'keccak_kat.vh']: print('SHA256', hashlib.sha256(open(f, 'rb').read()).hexdigest(), f)
print('Psi(r) = soma k=1..8 de cos(2*pi*|r - s_k| / lambda_k + phi_k)'); print('O que permanece quando tudo muda.')
sys.exit(0 if ok == NV else 1)
# ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
# O que permanece quando tudo muda.
# Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
# Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
