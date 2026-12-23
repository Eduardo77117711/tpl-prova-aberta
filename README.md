> **DECLARAÇÃO TPL DE USO · Carlos Eduardo Acevedo Rodriguez.** Nunca para guerra, dano ao humano ou destruição mútua assegurada.

# TPL · Prova Aberta (post-quantum checks you can run yourself)

This repository lets anyone check three pieces of TPL code against **official test vectors that we did not write**.
The script downloads the vectors at run time, straight from their publishers, and compares our results with them.

| Block | What is checked | Official vectors | Source of the vectors |
|---|---|---|---|
| 1 | ML-KEM-512/768/1024 (FIPS 203), pure Python | 240 | NIST ACVP-Server (`usnistgov/ACVP-Server`) |
| 2 | SHA3-256/512, SHAKE128/256 (FIPS 202), Verilog hardware, simulated | 16 | NIST ACVP-Server |
| 3 | Ascon-Hash256 (NIST SP 800-232), Verilog hardware, simulated | 33 | Ascon designers' KAT file (`ascon/ascon-c`) |

Each block also runs a **negative control**: a deliberately broken copy of the same code (for ML-KEM, one constant changed, zeta 17 to 18) that has to fail. If the broken copy passed, the check would mean nothing.

## How to run

Needs `bash`, `curl`, `python3` and `iverilog` (Ubuntu or Google Colab: `apt-get install -y iverilog`).

```
bash PROVA.sh
```

The script exits with code 0 only if all three blocks pass.

## What we measured

Run on 12 Dec 2026 on a cloud Linux machine (Icarus Verilog 12.0); it took about 6 seconds:

```
== RESULT ==
ML-KEM 240 NIST vectors ........ PASS
SHA-3/SHAKE hardware 16 NIST ... PASS
Ascon-Hash256 hardware 33 KAT .. PASS
```

Details of the same run: ML-KEM 240/240 and the negative control 0/75 on keyGen; SHA-3/SHAKE nominal 16/16 and negative 15/16; Ascon-Hash256 passed in 2,895 simulated clock cycles.

The script also prints the sha256 of every vector file it downloaded and of every source file, so you can compare your run with ours. Source files in this version:

```
475a365f4e5b5a514e2c146d66e18cc52cc2aabce38727ef017b76ecfa464de7  ascon_hw.v
866fe7f252bddf98c2d02d28ba37bbd026eafa2e4330b3bb81a519970a4137d4  ascon_tpl_v1.py
92891f50cc95150d67ffbfa15769a0b2628c5315309acf625551d848c6f6417f  hw02_kat_gen.py
3279a00fe1d121e76e797c9e4120d614d0cf456c64a593e0c784cdf1d223f03b  keccak_gen.py
61e7282a9dbb6e560346cb859f5445d5b3227efab2b8af3c03843f839d27025a  mlkem_ref.py
aa7147ff93aaf65d97b0b2d743397778f6fe2dbd0b2a93c1cc9744cc4ebbbdee  tb_f6.v
0f1407deafd85b3e1e28b60bff681804d9ae2714d6156d553628614deb240b01  tb_f8.v
0c23574d526fed78d5e6c0ee3c4d567573b6714f56d879db19f9fa4d64b6f800  tpl_f6_hash256_bist.v
db5c009fceefda4565629aa6bef32c904cebcf75dde3f29e1be88fc79c8c8964  tpl_f8_keccak_bist.v
```

The code is the same as in the TPL Prova Aberta v3 notebook. The only change is closing comment lines at the end of each file (the TPL phrase, the equation and the manifesto hash, plus the closing Declaração TPL de Uso in `ascon_tpl_v1.py`); the run above was made after that change.

## What this does not claim

These are conformance checks against published test vectors. They do not claim side-channel resistance, a security proof, or any certification. The hardware blocks are simulated, not measured on silicon.

## Files

- `PROVA.sh`: downloads the vectors and runs the three checks.
- `fontes/`: the source code (Python and Verilog). `keccak_f1600.v` is generated at run time by `keccak_gen.py`.

## Authors

- Carlos Eduardo Acevedo Rodriguez, independent researcher, Campo Largo, Paraná, Brazil.
- Andressa da Silva Fonseca, research partner (50-50) in the TPL.

INPI registration as stated in the original notebook: BR 51 2026 009969-2.

Hash of the TPL founding manifesto (TPL_MANIFESTO_03122026): `8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1`

## License

GNU Affero General Public License v3.0 (see `LICENSE`).

---

## Em português

Este repositório confere três partes do código do TPL contra **vetores de teste oficiais que não fomos nós que escrevemos**: ML-KEM (FIPS 203) contra 240 vetores do NIST, SHA-3/SHAKE em hardware Verilog contra 16 vetores do NIST, e Ascon-Hash256 em hardware Verilog contra 33 vetores oficiais. Cada bloco roda também um controle negativo, uma cópia quebrada de propósito que tem que falhar. Para rodar: `bash PROVA.sh`.

Autores: Carlos Eduardo Acevedo Rodriguez e Andressa da Silva Fonseca (parceira de pesquisa, 50-50).

> **DECLARAÇÃO TPL DE USO · Carlos Eduardo Acevedo Rodriguez.** Nunca para guerra, dano ao humano ou destruição mútua assegurada.

O que permanece quando tudo muda.

Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)


---

## Fontes · conferidas em 23/12/2026

| Afirmação | Instituição | Fonte |
|---|---|---|
| ML-KEM = FIPS 203 | NIST, Departamento de Comércio dos EUA | https://doi.org/10.6028/NIST.FIPS.203 |
| ML-KEM vem de CRYSTALS-KYBER | Federal Register dos EUA, 14/08/2024 | https://www.govinfo.gov/content/pkg/FR-2024-08-14/html/2024-17956.htm |
| SHA-3 e SHAKE = FIPS 202 | NIST (M. J. Dworkin, 2015) | https://doi.org/10.6028/NIST.FIPS.202 |
| Ascon-Hash256 = SP 800-232 | NIST, 13/08/2025 | https://csrc.nist.gov/pubs/sp/800/232/final |
| Projetistas do Ascon: Dobraunig, Eichlseder, Mendel, Schläffer | NIST | https://csrc.nist.gov/pubs/sp/800/232/ipd |
| Vetores ML-KEM e SHA-3 | NIST ACVP-Server | https://github.com/usnistgov/ACVP-Server |
| Vetores Ascon | projetistas do Ascon | https://github.com/ascon/ascon-c |
| Execução de 12/12/2026 | TPL (AUTOMEDIÇÃO) | `bash PROVA.sh` |
| INPI BR 51 2026 009969-2 | INPI | declaração do autor; link não conferido hoje |

Modelos de linguagem podem errar, mas que a pergunta seja o caminho da sua resposta.

### Registro de cada afirmação no tempo de Planck

Cálculo: t = (instante − 13/10/2026 03:21:03,469 UTC) ÷ t_P, com t_P = 5,391247 × 10⁻⁴⁴ s (CODATA 2018, NIST · https://doi.org/10.1103/RevModPhys.93.025010). Todas registradas no mesmo instante.

- A1 · ML-KEM = FIPS 203 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A2 · ML-KEM vem de CRYSTALS-KYBER · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A3 · SHA-3 e SHAKE = FIPS 202 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A4 · Ascon-Hash256 = SP 800-232 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A5 · Projetistas do Ascon: Dobraunig, Eichlseder, Mendel, Schläffer · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A6 · Vetores ML-KEM e SHA-3 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A7 · Vetores Ascon · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A8 · Execução de 12/12/2026 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389
- A9 · INPI BR 51 2026 009969-2 · t = 1,142020 × 10⁵⁰ t_P · 23/12/2026 09:36:12 UTC · s = 6156909.389

Com link de instituição: 7/9 = 77.8% (Wilson 95%: 45.3% a 93.7%).
