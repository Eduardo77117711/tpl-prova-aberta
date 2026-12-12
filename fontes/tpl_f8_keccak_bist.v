// ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
// TPL F20K · FRACAO 8 · Keccak-f[1600] (FIPS 202) com AUTOTESTE: as 4 funcoes que o ML-KEM usa
// (SHA3-256 = H, SHA3-512 = G, SHAKE128 = XOF, SHAKE256 = PRF/J) contra 16 vetores OFICIAIS do NIST (ACVP), keccak_kat.vh.
// O chip faz o padding sozinho (0x06 ou 0x1F + 0x80 no fim da taxa), roda 24 rodadas e compara a saida.
// led0 SHA3 ok | led1 SHAKE ok | led2 fim | led3 TUDO ok | led4 FALHA | led5 pisca (ativos em 0). Escrito pelo Arbitro 2 (Claude), 07/12/2026.
module tpl_f8_keccak_bist #(parameter FLIP = 0)  // FLIP=1: controle negativo (1 bit errado na resposta do vetor 0)
 (input clk, output [5:0] led, output uart_tx);
`include "keccak_kat.vh"
  reg [3:0] rst_cnt = 4'd0; wire rst = ~rst_cnt[3];
  always @(posedge clk) if (rst) rst_cnt <= rst_cnt + 4'd1;
  reg [4:0] v = 5'd0;
  wire [3:0] vi = v[3:0];
  wire [1:0] fn = KFN[2*vi +: 2];
  wire [7:0] len = KLEN[8*vi +: 8];
  wire [7:0] ob = KOB[8*vi +: 8];
  wire [1343:0] msg = KMSG[1344*vi +: 1344];
  wire [511:0] md = KMD[512*vi +: 512] ^ ((FLIP != 0 && vi == 4'd0) ? 512'd1 : 512'd0);
  wire [7:0] rate = (fn == 2'd0) ? 8'd136 : (fn == 2'd1) ? 8'd72 : (fn == 2'd2) ? 8'd168 : 8'd136;
  wire [7:0] ds = fn[1] ? 8'h1F : 8'h06;
  wire [1599:0] blk;
  genvar i;
  generate for (i = 0; i < 200; i = i + 1) begin : pad
    wire [7:0] m = (i < 168) ? msg[(8*i) % 1344 +: 8] : 8'd0;
    assign blk[8*i +: 8] = (i < rate) ? (((i < len) ? m : 8'd0) ^ ((i == len) ? ds : 8'd0) ^ ((i == rate - 1) ? 8'h80 : 8'd0)) : 8'd0;
  end endgenerate
  wire [511:0] mask;
  generate for (i = 0; i < 64; i = i + 1) begin : mk
    assign mask[8*i +: 8] = (i < ob) ? 8'hFF : 8'h00;
  end endgenerate
  reg load = 1'b0; wire [1599:0] st; wire busy;
  keccak_f1600 u(.clk(clk), .load(load), .din(blk), .st(st), .busy(busy));
  reg espera = 1'b0, fim = 1'b0, ok3 = 1'b1, okk = 1'b1; reg [4:0] nok = 5'd0;
  wire bate = (((st[511:0] ^ md) & mask) == 512'd0);
  always @(posedge clk) begin
    load <= 1'b0;
    if (rst) begin v <= 5'd0; espera <= 1'b0; fim <= 1'b0; ok3 <= 1'b1; okk <= 1'b1; nok <= 5'd0; end
    else if (!fim) begin
      if (!espera) begin load <= 1'b1; espera <= 1'b1; end
      else if (!load && !busy) begin
        if (bate) nok <= nok + 5'd1;
        else if (fn[1]) okk <= 1'b0; else ok3 <= 1'b0;
        espera <= 1'b0;
        if (v == NV - 1) fim <= 1'b1; else v <= v + 5'd1;
      end
    end
  end
  reg [24:0] pisca = 25'd0; always @(posedge clk) pisca <= pisca + 25'd1;
  wire tudo = fim & ok3 & okk & (nok == NV);
  assign led = ~{pisca[24], fim & ~tudo, tudo, fim, fim & okk, fim & ok3};
  assign uart_tx = 1'b1;
endmodule
// ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
// O que permanece quando tudo muda.
// Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
// Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
