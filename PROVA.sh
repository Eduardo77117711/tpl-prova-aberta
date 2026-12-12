#!/usr/bin/env bash
# ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
# TPL PROVA ABERTA: anyone can run this. It downloads the OFFICIAL test vectors directly from NIST (usnistgov/ACVP-Server)
# and from the Ascon designers (ascon/ascon-c), NOT from us, then checks our code against them:
#   1) ML-KEM-512/768/1024 (FIPS 203), pure Python: 240 NIST ACVP vectors + negative control
#   2) SHA3-256/512, SHAKE128/256 (FIPS 202) in Verilog hardware, simulated: 16 NIST ACVP vectors + negative control
#   3) Ascon-Hash256 (SP 800-232) in Verilog hardware, simulated: 33 official KAT vectors + negative control
# Needs: bash, curl, python3, iverilog (Colab/Ubuntu: apt-get install -y iverilog). About 3-5 minutes.
set -euo pipefail
AQUI=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
cp "$AQUI"/fontes/* "$W"/
cd "$W"
NIST=https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
ASCON=https://raw.githubusercontent.com/ascon/ascon-c/main/crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt
echo "== 0. OFFICIAL VECTORS, downloaded now from the source =="
for d in ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 SHA3-256-2.0 SHA3-512-2.0 SHAKE-128-1.0 SHAKE-256-1.0; do
  mkdir -p vetores/$d
  curl -sfL -o vetores/$d/internalProjection.json "$NIST/$d/internalProjection.json"
  echo "NIST $d sha256 $(sha256sum vetores/$d/internalProjection.json | cut -d' ' -f1)"
done
curl -sfL -o LWC_HASH_KAT_128_256.txt "$ASCON"
echo "ASCON LWC_HASH_KAT_128_256.txt sha256 $(sha256sum LWC_HASH_KAT_128_256.txt | cut -d' ' -f1)"

echo; echo "== 1. ML-KEM (FIPS 203), 240 NIST vectors =="
python3 -I mlkem_ref.py vetores | tee r1.txt | grep -E '^TPL V8 (TOTAL|NEGATIVO|PASSOU|FALHOU)'
grep -q '^TPL V8 PASSOU' r1.txt && R1=PASS || R1=FAIL

echo; echo "== 2. SHA-3/SHAKE hardware (Verilog), 16 NIST vectors =="
python3 -I keccak_gen.py > r2gen.txt; grep 'MODELO' r2gen.txt
iverilog -g2012 -I. -Wno-timescale -o sim8 tb_f8.v tpl_f8_keccak_bist.v keccak_f1600.v
vvp -n sim8 | grep '^TPL' | tee r2.txt
grep -q '^TPL F8 PASSOU' r2.txt && R2=PASS || R2=FAIL

echo; echo "== 3. Ascon-Hash256 hardware (Verilog), 33 official KAT vectors =="
python3 -I hw02_kat_gen.py > r3gen.txt; tail -1 r3gen.txt
iverilog -g2012 -I. -Wno-timescale -o sim6 tb_f6.v tpl_f6_hash256_bist.v ascon_hw.v
vvp -n sim6 | grep -E '^(TPL|CICLOS)' | tee r3.txt
grep -q 'TPL F6 PASSOU' r3.txt && R3=PASS || R3=FAIL

echo; echo "== RESULT =="
echo "ML-KEM 240 NIST vectors ........ $R1"
echo "SHA-3/SHAKE hardware 16 NIST ... $R2"
echo "Ascon-Hash256 hardware 33 KAT .. $R3"
echo "Each block also ran a negative control (a deliberately broken copy) that must fail."
echo "Code sha256:"; (cd "$AQUI"/fontes && sha256sum *)
echo "Psi(r) = soma k=1..8 de cos(2*pi*|r - s_k| / lambda_k + phi_k)"; echo "O que permanece quando tudo muda."
[ "$R1$R2$R3" = PASSPASSPASS ]
# ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
# O que permanece quando tudo muda.
# Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
# Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
