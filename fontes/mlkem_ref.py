# ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
# TPL v8 degrau 1 · ML-KEM (FIPS 203, 2024) em Python puro, escrito pelo Arbitro 2 (Claude) a partir do texto do padrao.
# Confere contra os vetores oficiais do NIST (ACVP-Server, gen-val/json-files): keyGen, encapsulation, decapsulation
# (inclusive rejeicao implicita), e os testes de chave (encapsulationKeyCheck, decapsulationKeyCheck), para 512/768/1024.
# Controle negativo: o mesmo codigo com 1 constante errada (zeta 17 -> 18) tem que falhar em todos os vetores de keyGen.
# Uso: python3 mlkem_ref.py <pasta com ML-KEM-keyGen-FIPS203/ e ML-KEM-encapDecap-FIPS203/>
import hashlib, json, os, sys
Q, N = 3329, 256
PARAMS = {'ML-KEM-512': (2, 3, 2, 10, 4), 'ML-KEM-768': (3, 2, 2, 10, 4), 'ML-KEM-1024': (4, 2, 2, 11, 5)}  # k, eta1, eta2, du, dv

def brv7(i): return int(f'{i:07b}'[::-1], 2)
def zetas(z):
    ZE = [pow(z, brv7(i), Q) for i in range(128)]
    GA = [pow(z, 2 * brv7(i) + 1, Q) for i in range(128)]
    return ZE, GA
ZETA = 17

H = lambda s: hashlib.sha3_256(s).digest()
J = lambda s: hashlib.shake_256(s).digest(32)
G = lambda s: (lambda d: (d[:32], d[32:]))(hashlib.sha3_512(s).digest())
def PRF(eta, s, b): return hashlib.shake_256(s + bytes([b])).digest(64 * eta)

def bits(b): return [(x >> i) & 1 for x in b for i in range(8)]
def byte_encode(F, d):
    m = (1 << d) if d < 12 else Q
    bs = [(a % m >> j) & 1 for a in F for j in range(d)]
    return bytes(sum(bs[8 * i + j] << j for j in range(8)) for i in range(len(bs) // 8))
def byte_decode(B, d):
    m = (1 << d) if d < 12 else Q
    bs = bits(B)
    return [sum(bs[i * d + j] << j for j in range(d)) % m for i in range(N)]
def compress(x, d): return ((x << d) + Q // 2) // Q % (1 << d)
def decompress(y, d): return (y * Q + (1 << (d - 1))) >> d

def sample_ntt(B):
    x = hashlib.shake_128(B).digest(840 * 3)  # mais que suficiente; consumo e sequencial
    a, i, j = [], 0, 0
    while j < N:
        d1 = x[i] + 256 * (x[i + 1] % 16); d2 = (x[i + 1] >> 4) + 16 * x[i + 2]
        if d1 < Q: a.append(d1); j += 1
        if d2 < Q and j < N: a.append(d2); j += 1
        i += 3
    return a
def sample_cbd(B, eta):
    b = bits(B)
    return [(sum(b[2 * i * eta + j] for j in range(eta)) - sum(b[2 * i * eta + eta + j] for j in range(eta))) % Q for i in range(N)]

def ntt(f, ZE):
    f = f[:]; i = 1; ln = 128
    while ln >= 2:
        for st in range(0, N, 2 * ln):
            z = ZE[i]; i += 1
            for j in range(st, st + ln):
                t = z * f[j + ln] % Q; f[j + ln] = (f[j] - t) % Q; f[j] = (f[j] + t) % Q
        ln //= 2
    return f
def intt(f, ZE):
    f = f[:]; i = 127; ln = 2
    while ln <= 128:
        for st in range(0, N, 2 * ln):
            z = ZE[i]; i -= 1
            for j in range(st, st + ln):
                t = f[j]; f[j] = (t + f[j + ln]) % Q; f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]
def mul_ntt(f, g, GA):
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1, gm = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], GA[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gm) % Q; h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h
add = lambda f, g: [(a + b) % Q for a, b in zip(f, g)]
sub = lambda f, g: [(a - b) % Q for a, b in zip(f, g)]

class KEM:
    def __init__(s, ps, zeta=ZETA):
        s.k, s.e1, s.e2, s.du, s.dv = PARAMS[ps]; s.ZE, s.GA = zetas(zeta)
    def A(s, rho, tr=False):
        return [[sample_ntt(rho + bytes([j, i]) if not tr else rho + bytes([i, j])) for j in range(s.k)] for i in range(s.k)]
    def pke_keygen(s, d):
        rho, sig = G(d + bytes([s.k])); A = s.A(rho); n = 0
        sv = [ntt(sample_cbd(PRF(s.e1, sig, n + i), s.e1), s.ZE) for i in range(s.k)]; n += s.k
        ev = [ntt(sample_cbd(PRF(s.e1, sig, n + i), s.e1), s.ZE) for i in range(s.k)]
        t = [ev[i] for i in range(s.k)]
        for i in range(s.k):
            for j in range(s.k): t[i] = add(t[i], mul_ntt(A[i][j], sv[j], s.GA))
        return b''.join(byte_encode(x, 12) for x in t) + rho, b''.join(byte_encode(x, 12) for x in sv)
    def pke_enc(s, ek, m, r):
        t = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(s.k)]; rho = ek[384 * s.k:]
        A = s.A(rho); n = 0
        y = [ntt(sample_cbd(PRF(s.e1, r, i), s.e1), s.ZE) for i in range(s.k)]; n = s.k
        e1 = [sample_cbd(PRF(s.e2, r, n + i), s.e2) for i in range(s.k)]; n += s.k
        e2 = sample_cbd(PRF(s.e2, r, n), s.e2)
        u = []
        for i in range(s.k):
            acc = [0] * N
            for j in range(s.k): acc = add(acc, mul_ntt(A[j][i], y[j], s.GA))
            u.append(add(intt(acc, s.ZE), e1[i]))
        mu = [decompress(b, 1) for b in byte_decode(m, 1)]
        acc = [0] * N
        for i in range(s.k): acc = add(acc, mul_ntt(t[i], y[i], s.GA))
        v = add(add(intt(acc, s.ZE), e2), mu)
        return b''.join(byte_encode([compress(x, s.du) for x in ui], s.du) for ui in u) + byte_encode([compress(x, s.dv) for x in v], s.dv)
    def pke_dec(s, dk, c):
        cu = 32 * s.du * s.k
        u = [[decompress(x, s.du) for x in byte_decode(c[32 * s.du * i:32 * s.du * (i + 1)], s.du)] for i in range(s.k)]
        v = [decompress(x, s.dv) for x in byte_decode(c[cu:], s.dv)]
        sv = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(s.k)]
        acc = [0] * N
        for i in range(s.k): acc = add(acc, mul_ntt(sv[i], ntt(u[i], s.ZE), s.GA))
        w = sub(v, intt(acc, s.ZE))
        return byte_encode([compress(x, 1) for x in w], 1)
    def keygen(s, d, z):
        ek, dkp = s.pke_keygen(d); return ek, dkp + ek + H(ek) + z
    def encaps(s, ek, m):
        K, r = G(m + H(ek)); return K, s.pke_enc(ek, m, r)
    def decaps(s, dk, c):
        k = s.k; dkp = dk[:384 * k]; ek = dk[384 * k:768 * k + 32]; h = dk[768 * k + 32:768 * k + 64]; z = dk[768 * k + 64:]
        m2 = s.pke_dec(dkp, c); K2, r2 = G(m2 + h); Kb = J(z + c)
        return K2 if s.pke_enc(ek, m2, r2) == c else Kb
    def ek_check(s, ek):
        if len(ek) != 384 * s.k + 32: return False
        return all(byte_encode(byte_decode(ek[384 * i:384 * (i + 1)], 12), 12) == ek[384 * i:384 * (i + 1)] for i in range(s.k))
    def dk_check(s, dk):
        k = s.k
        if len(dk) != 768 * k + 96: return False
        return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]

def roda(pasta, zeta=ZETA):
    hx = bytes.fromhex; res = {}; linhas = []
    kg = json.load(open(os.path.join(pasta, 'ML-KEM-keyGen-FIPS203', 'internalProjection.json')))
    for g in kg['testGroups']:
        K = KEM(g['parameterSet'], zeta)
        for t in g['tests']:
            ek, dk = K.keygen(hx(t['d']), hx(t['z']))
            ok = ek == hx(t['ek']) and dk == hx(t['dk'])
            res.setdefault(('keyGen', g['parameterSet']), []).append(ok); linhas.append(f"{t['tcId']}:{int(ok)}")
    ed = json.load(open(os.path.join(pasta, 'ML-KEM-encapDecap-FIPS203', 'internalProjection.json')))
    for g in ed['testGroups']:
        K = KEM(g['parameterSet'], zeta); f = g['function']
        for t in g['tests']:
            if f == 'encapsulation':
                k_, c_ = K.encaps(hx(t['ek']), hx(t['m'])); ok = k_ == hx(t['k']) and c_ == hx(t['c'])
            elif f == 'decapsulation':
                ok = K.decaps(hx(t['dk']), hx(t['c'])) == hx(t['k'])
            elif f == 'encapsulationKeyCheck':
                ok = K.ek_check(hx(t['ek'])) == t['testPassed']
            else:
                ok = K.dk_check(hx(t['dk'])) == t['testPassed']
            res.setdefault((f, g['parameterSet']), []).append(ok); linhas.append(f"{t['tcId']}:{int(ok)}")
    return res, linhas

if __name__ == '__main__':
    pasta = sys.argv[1] if len(sys.argv) > 1 else 'vetores'
    for f in ['ML-KEM-keyGen-FIPS203/internalProjection.json', 'ML-KEM-encapDecap-FIPS203/internalProjection.json']:
        print('VETOR', hashlib.sha256(open(os.path.join(pasta, f), 'rb').read()).hexdigest(), f)
    res, linhas = roda(pasta)
    tot = sum(len(v) for v in res.values()); okt = sum(sum(v) for v in res.values())
    for (f, ps), v in sorted(res.items()): print(f'TPL V8 {f:24s} {ps:12s} {sum(v)}/{len(v)}')
    print(f'TPL V8 TOTAL {okt}/{tot}')
    selo = hashlib.sha256(('\n'.join(linhas) + '\n').encode()).hexdigest()
    print('SELO V8 (sha256 dos resultados por tcId):', selo)
    neg, _ = roda(pasta, zeta=18)
    nk = sum(sum(v) for (f, ps), v in neg.items() if f == 'keyGen'); nt = sum(len(v) for (f, ps), v in neg.items() if f == 'keyGen')
    print(f'TPL V8 NEGATIVO zeta=18: keyGen {nk}/{nt} (tem que ser 0)')
    ok = okt == tot and nk == 0
    print('TPL V8 PASSOU' if ok else 'TPL V8 FALHOU')
    print('Psi(r) = soma k=1..8 de cos(2*pi*|r - s_k| / lambda_k + phi_k)'); print('O que permanece quando tudo muda.')
    sys.exit(0 if ok else 1)
# ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
# O que permanece quando tudo muda.
# Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
# Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
