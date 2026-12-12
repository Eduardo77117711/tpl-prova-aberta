# ==============================================================================
# DECLARACAO TPL DE USO: este codigo nunca sera usado para guerra, dano ao humano
# ou destruicao mutua assegurada. Ferramenta baseada no amor, na vida, na paz e no
# aproveitamento humano, feita para a evolucao humana.
# ==============================================================================
# TPL - Fronteira - Peca Ascon (NIST SP 800-232, agosto/2025)
# Implementacao propria, escrita a partir da especificacao, em Python puro, com
# cadeias de BITS (comprimentos nao multiplos de 8), como o NIST exige no ACVP.
# Nada de biblioteca de cripto: S-box em forma booleana (bitsliced), nao em tabela.
#
# Conferencia contra duas fontes oficiais e independentes:
#   F1 NIST ACVP (github.com/usnistgov/ACVP-Server, gen-val/json-files/*SP800-232*)
#      AEAD128 240 casos, Hash256 60, XOF128 60, CXOF128 60 (inclui 60 casos de
#      tag adulterada que DEVEM ser rejeitados).
#   F2 equipe Ascon (github.com/ascon/ascon-c, LWC_*_KAT_*.txt): AEAD 1089 casos,
#      Hash256 1025, CXOF128 1089.
# Invariantes:
#   I1 vetores: toda saida bate bit a bit com os vetores oficiais
#   I2 ida-e-volta: decifrar(cifrar(P)) == P em todos os casos
#   I3 rejeicao: toda tag adulterada e recusada (decifrar devolve FALHA)
#   I4 avalanche: trocar 1 bit da mensagem muda ~50% dos bits da tag/resumo
# Uso: python3 ascon_tpl_v1.py <pasta_dos_vetores>
# ==============================================================================
import gzip, hashlib, json, os, random, sys, time

M64 = (1 << 64) - 1
IV_AEAD, IV_HASH, IV_XOF, IV_CXOF = 0x00001000808c0001, 0x0000080100cc0002, 0x0000080000cc0003, 0x0000080000cc0004

def rotr(x, n): return ((x >> n) | (x << (64 - n))) & M64

def perm(s, rounds):
    x0, x1, x2, x3, x4 = s
    for i in range(12 - rounds, 12):
        x2 ^= ((0xf - i) << 4) | i                      # constante de rodada
        x0 ^= x4; x4 ^= x3; x2 ^= x1                    # S-box chi-like, bitsliced
        t0 = ~x0 & x1; t1 = ~x1 & x2; t2 = ~x2 & x3; t3 = ~x3 & x4; t4 = ~x4 & x0
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2
        x0 &= M64; x1 &= M64; x2 &= M64; x3 &= M64; x4 &= M64
        x0 ^= rotr(x0, 19) ^ rotr(x0, 28)               # difusao linear
        x1 ^= rotr(x1, 61) ^ rotr(x1, 39)
        x2 ^= rotr(x2, 1) ^ rotr(x2, 6)
        x3 ^= rotr(x3, 10) ^ rotr(x3, 17)
        x4 ^= rotr(x4, 7) ^ rotr(x4, 41)
    s[:] = [x0, x1, x2, x3, x4]

# Cadeia de bits = (inteiro, comprimento). Bit i = bit (i%8) do byte i//8 (little-endian, SP 800-232 Apendice A)
def bits(b, L): return int.from_bytes(b, 'little') & ((1 << L) - 1)
def unbits(v, L): return (v & ((1 << L) - 1)).to_bytes((L + 7) // 8, 'little')

def blocks_padded(v, L, r):
    """pad(X) = X || 1 || 0* ate multiplo de r; devolve lista de blocos de r bits"""
    v |= 1 << L
    n = L // r + 1
    return [(v >> (r * i)) & ((1 << r) - 1) for i in range(n)]

def init_aead(K, N):
    k0, k1 = K & M64, K >> 64
    s = [IV_AEAD, k0, k1, N & M64, N >> 64]
    perm(s, 12); s[3] ^= k0; s[4] ^= k1
    return s, k0, k1

def ad_phase(s, A, La):
    if La > 0:
        for blk in blocks_padded(A, La, 128):
            s[0] ^= blk & M64; s[1] ^= blk >> 64; perm(s, 8)
    s[4] ^= 1 << 63                                     # separacao de dominio

def final_tag(s, k0, k1, Lt):
    s[2] ^= k0; s[3] ^= k1; perm(s, 12)
    T = (s[3] ^ k0) | ((s[4] ^ k1) << 64)
    return T & ((1 << Lt) - 1)

def aead_encrypt(K, N, A, La, P, Lp, Lt=128, K2=None):
    if K2 is not None: N ^= K2                          # mascaramento de nonce (SP 800-232 sec. 4.2)
    s, k0, k1 = init_aead(K, N); ad_phase(s, A, La)
    blks = blocks_padded(P, Lp, 128); C = 0
    for i, blk in enumerate(blks):
        s[0] ^= blk & M64; s[1] ^= blk >> 64
        C |= (s[0] | (s[1] << 64)) << (128 * i)
        if i < len(blks) - 1: perm(s, 8)
    return C & ((1 << Lp) - 1), final_tag(s, k0, k1, Lt)

def aead_decrypt(K, N, A, La, C, Lc, T, Lt=128, K2=None):
    if K2 is not None: N ^= K2
    s, k0, k1 = init_aead(K, N); ad_phase(s, A, La)
    nfull, l = Lc // 128, Lc % 128; P = 0
    for i in range(nfull):
        c = (C >> (128 * i)) & ((1 << 128) - 1)
        P |= ((s[0] | (s[1] << 64)) ^ c) << (128 * i)
        s[0], s[1] = c & M64, c >> 64; perm(s, 8)
    c = (C >> (128 * nfull)) & ((1 << l) - 1)
    r = s[0] | (s[1] << 64)
    p = (r ^ c) & ((1 << l) - 1)
    P |= p << (128 * nfull)
    r ^= (p | (1 << l))                                 # S <- S xor pad(P_ultimo)
    s[0], s[1] = r & M64, r >> 64
    ok = final_tag(s, k0, k1, Lt) == T
    return (P & ((1 << Lc) - 1)) if ok else None

def sponge(iv, M, Lm, Lout, Z=None, Lz=0):
    s = [iv, 0, 0, 0, 0]; perm(s, 12)
    if Z is not None:                                   # CXOF: |Z| em 64 bits, depois Z com pad
        for blk in [Lz] + blocks_padded(Z, Lz, 64):
            s[0] ^= blk; perm(s, 12)
    for blk in blocks_padded(M, Lm, 64):
        s[0] ^= blk; perm(s, 12)
    out, got = 0, 0
    while got < Lout:
        out |= s[0] << got; got += 64
        if got < Lout: perm(s, 12)
    return out & ((1 << Lout) - 1)

hash256 = lambda M, Lm: sponge(IV_HASH, M, Lm, 256)
xof128 = lambda M, Lm, Lo: sponge(IV_XOF, M, Lm, Lo)
cxof128 = lambda M, Lm, Z, Lz, Lo: sponge(IV_CXOF, M, Lm, Lo, Z, Lz)

H = bytes.fromhex
def hx(v, L): return unbits(v, L).hex().upper()

def run_acvp(pasta, R):
    ld = lambda n: json.load(gzip.open(os.path.join(pasta, n + '.json.gz')))
    d = ld('Ascon-AEAD128-SP800-232'); c = dict(total=0, ok=0, enc=0, dec_ok=0, rej=0, rej_ok=0, idavolta=0)
    for g in d['testGroups']:
        for t in g['tests']:
            c['total'] += 1
            K, N = bits(H(t['key']), 128), bits(H(t['nonce']), 128)
            K2 = bits(H(t['secondKey']), 128) if g['supportsNonceMasking'] else None
            La, Lp, Lt = t['adLen'], t['payloadLen'], t['tagLen']
            A, P, C, T = bits(H(t['ad']), La), bits(H(t['pt']), Lp), bits(H(t['ct']), Lp), bits(H(t['tag']), Lt)
            if g['direction'] == 'encrypt':
                c['enc'] += 1
                C2, T2 = aead_encrypt(K, N, A, La, P, Lp, Lt, K2)
                good = (C2 == C and T2 == T)
                if good and aead_decrypt(K, N, A, La, C2, Lp, T2, Lt, K2) == P: c['idavolta'] += 1
            else:
                P2 = aead_decrypt(K, N, A, La, C, Lp, T, Lt, K2)
                if t['testPassed']:
                    c['dec_ok'] += 1; good = (P2 == P)
                else:
                    c['rej'] += 1; good = (P2 is None)
                    if good: c['rej_ok'] += 1
            c['ok'] += good
    R['ACVP_AEAD128'] = c
    for nome, f in [('Hash256', lambda t: hash256(bits(H(t['msg']), t['len']), t['len'])),
                    ('XOF128', lambda t: xof128(bits(H(t['msg']), t['len']), t['len'], t['outLen'])),
                    ('CXOF128', lambda t: cxof128(bits(H(t['msg']), t['len']), t['len'], bits(H(t['cs']), t['csLen']), t['csLen'], t['outLen']))]:
        d = ld('Ascon-%s-SP800-232' % nome); n = ok = 0
        for g in d['testGroups']:
            for t in g['tests']:
                n += 1; Lo = t.get('outLen', 256)
                ok += f(t) == bits(H(t['md']), Lo)
        R['ACVP_' + nome] = dict(total=n, ok=ok)

def kat(path):
    recs, cur = [], {}
    for line in open(path):
        line = line.strip()
        if not line:
            if cur: recs.append(cur); cur = {}
            continue
        k, _, v = line.partition('='); cur[k.strip()] = v.strip()
    if cur: recs.append(cur)
    return recs

def run_kat(pasta, R):
    n = ok = 0
    for t in kat(os.path.join(pasta, 'LWC_AEAD_KAT_128_128.txt')):
        n += 1; K, N = bits(H(t['Key']), 128), bits(H(t['Nonce']), 128)
        P, A, CT = H(t['PT']), H(t['AD']), H(t['CT'])
        C, T = aead_encrypt(K, N, bits(A, 8 * len(A)), 8 * len(A), bits(P, 8 * len(P)), 8 * len(P))
        ok += (unbits(C, 8 * len(P)) + unbits(T, 128)) == CT if P else unbits(T, 128) == CT
    R['KAT_AEAD128'] = dict(total=n, ok=ok)
    n = ok = 0
    for t in kat(os.path.join(pasta, 'LWC_HASH_KAT_128_256.txt')):
        n += 1; m = H(t['Msg']); ok += unbits(hash256(bits(m, 8 * len(m)), 8 * len(m)), 256) == H(t['MD'])
    R['KAT_Hash256'] = dict(total=n, ok=ok)
    n = ok = 0
    for t in kat(os.path.join(pasta, 'LWC_CXOF_KAT_128_512.txt')):
        n += 1; m, z = H(t['Msg']), H(t['Z'])
        ok += unbits(cxof128(bits(m, 8 * len(m)), 8 * len(m), bits(z, 8 * len(z)), 8 * len(z), 512), 512) == H(t['MD'])
    R['KAT_CXOF128'] = dict(total=n, ok=ok)

def avalanche(R, n=2000):
    rnd = random.Random(20261129); tot_t = tot_h = 0
    for _ in range(n):
        K, N, P = rnd.getrandbits(128), rnd.getrandbits(128), rnd.getrandbits(256)
        b = 1 << rnd.randrange(256)
        _, T1 = aead_encrypt(K, N, 0, 0, P, 256); _, T2 = aead_encrypt(K, N, 0, 0, P ^ b, 256)
        tot_t += bin(T1 ^ T2).count('1')
        tot_h += bin(hash256(P, 256) ^ hash256(P ^ b, 256)).count('1')
    R['I4_avalanche'] = dict(amostras=n, tag_bits_mudados_medio=round(tot_t / n, 3), tag_esperado=64,
                             hash_bits_mudados_medio=round(tot_h / n, 3), hash_esperado=128)

if __name__ == '__main__':
    pasta = sys.argv[1] if len(sys.argv) > 1 else 'vetores'
    t0 = time.time(); R = {'peca': 'Ascon SP 800-232 implementacao TPL v1'}
    run_acvp(pasta, R); run_kat(pasta, R); avalanche(R)
    R['tudo_bate'] = all(v['ok'] == v['total'] for k, v in R.items() if isinstance(v, dict) and 'ok' in v)
    R['codigo_sha256'] = hashlib.sha256(open(__file__, 'rb').read()).hexdigest()
    R['segundos'] = round(time.time() - t0, 1)
    selo = hashlib.sha256(json.dumps({k: v for k, v in R.items() if k != 'segundos'}, sort_keys=True).encode()).hexdigest()
    R['selo'] = selo
    for k, v in R.items(): print(k, v)
    json.dump(R, open('ascon_tpl_v1_resultado.json', 'w'), indent=1, sort_keys=True)
# ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
# O que permanece quando tudo muda.
# Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
# Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
