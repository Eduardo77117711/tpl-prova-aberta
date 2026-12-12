# ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
# HW-02 (chip v6): vetores OFICIAIS do Ascon-Hash256 para o autoteste em hardware.
# Fonte: LWC_HASH_KAT_128_256.txt (KAT oficial do Ascon, o mesmo que a peca Ascon TPL v1 passou 1025/1025).
# Escolha fixa: os 33 primeiros vetores (mensagens de 0 a 32 bytes: cobre bloco vazio, parcial, 1 bloco cheio e varios blocos).
# Confere cada digest com a implementacao de referencia ascon_tpl_v1.py antes de escrever a ROM.
# Gera hash256_kat.vh: MSG[k] (256 bits, byte i em [8i+:8]), LEN[k] (6 bits), MD[k] (256 bits, byte i em [8i+:8]).
import hashlib, json, os
AQUI = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(AQUI, "ascon_tpl_v1.py")).read().split("\nif __name__")[0]
g = {}; exec(compile(src, "ascon_tpl_v1.py", "exec"), g)
kat = os.path.join(AQUI, "LWC_HASH_KAT_128_256.txt")
recs = g["kat"](kat)[:33]
N = len(recs); msg = []; ln = []; md = []; conf = 0
for r in recs:
    m = bytes.fromhex(r["Msg"]); d = bytes.fromhex(r["MD"])
    calc = g["unbits"](g["sponge"](0x0000080100cc0002, g["bits"](m, 8*len(m)), 8*len(m), 256), 256)
    conf += (calc == d)
    msg.append(int.from_bytes(m.ljust(32, b"\0"), "little")); ln.append(len(m)); md.append(int.from_bytes(d, "little"))
assert N == 33 and conf == 33, (N, conf)
with open(os.path.join(AQUI, "hash256_kat.vh"), "w", newline="\n") as f:
    f.write("// gerado por hw02_kat_gen.py a partir do KAT oficial; nao editar\n")
    f.write(f"localparam integer NKAT = {N};\n")
    f.write(f"localparam [{256*N-1}:0] KMSG = {256*N}'h" + "".join(format(x, "064x") for x in reversed(msg)) + ";\n")
    f.write(f"localparam [{6*N-1}:0] KLEN = {6*N}'h" + format(sum(l << (6*i) for i, l in enumerate(ln)), "0%dx" % ((6*N+3)//4)) + ";\n")
    f.write(f"localparam [{256*N-1}:0] KMD = {256*N}'h" + "".join(format(x, "064x") for x in reversed(md)) + ";\n")
R = {"fonte_sha256": hashlib.sha256(open(kat, "rb").read()).hexdigest(), "vetores": N, "conferidos_com_ref": conf,
     "vh_sha256": hashlib.sha256(open(os.path.join(AQUI, "hash256_kat.vh"), "rb").read()).hexdigest(),
     "md_vazio": recs[0]["MD"], "md_32": recs[32]["MD"]}
j = json.dumps(R, sort_keys=True); print(j); print("SELO", hashlib.sha256(j.encode()).hexdigest())
print("Psi(r) = soma k=1..8 de cos(2*pi*|r - s_k| / lambda_k + phi_k)"); print("O que permanece quando tudo muda.")
# ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
# O que permanece quando tudo muda.
# Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
# Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
