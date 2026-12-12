// ==== DECLARACAO TPL DE USO · CARLOS EDUARDO ACEVEDO RODRIGUEZ ==== Nunca para guerra, dano ao humano ou destruicao mutua assegurada.
// Testbench F8 Keccak: nominal tem que acender TUDO com 16/16 vetores oficiais; FLIP=1 tem que acender FALHA.
`timescale 1ns/1ps
module tb_f8;
  reg clk = 1'b0; always #5 clk = ~clk;
  wire [5:0] lo, ln; wire t1, t2;
  tpl_f8_keccak_bist #(.FLIP(0)) dut (.clk(clk), .led(lo), .uart_tx(t1));
  tpl_f8_keccak_bist #(.FLIP(1)) neg (.clk(clk), .led(ln), .uart_tx(t2));
  integer ciclos = 0;
  initial begin
    repeat (20) @(posedge clk);
    while (!((lo[3] === 1'b0 || lo[4] === 1'b0) && (ln[3] === 1'b0 || ln[4] === 1'b0)) && ciclos < 100000) begin @(posedge clk); ciclos = ciclos + 1; end
    repeat (2) @(posedge clk);
    $display("TPL F8 CICLOS=%0d", ciclos);
    $display("TPL F8 NOMINAL vetores_ok=%0d/16 led(ativo=0)=%b", dut.nok, lo);
    $display("TPL F8 NEGATIVO vetores_ok=%0d/16 led(ativo=0)=%b", neg.nok, ln);
    if (lo[3] === 1'b0 && lo[4] === 1'b1 && dut.nok == 16 && ln[4] === 1'b0 && ln[3] === 1'b1 && neg.nok == 15) $display("TPL F8 PASSOU");
    else $display("TPL F8 FALHOU");
    $finish;
  end
endmodule
// ==== DECLARACAO TPL DE USO ==== O que permanece quando tudo muda.
// O que permanece quando tudo muda.
// Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
// Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
