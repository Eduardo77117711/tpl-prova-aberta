// DECLARACAO TPL DE USO: nunca para guerra, dano humano ou destruicao mutua assegurada.
`timescale 1ns/1ps
module tb_f6;
  reg clk = 1'b0;
  always #5 clk = ~clk;
  wire [5:0] led_ok, led_bad;
  wire tx_ok, tx_bad;
  tpl_f6_hash256_bist #(.FLIP(0)) dut(.clk(clk),.led(led_ok),.uart_tx(tx_ok));
  tpl_f6_hash256_bist #(.FLIP(1)) neg(.clk(clk),.led(led_bad),.uart_tx(tx_bad));
  integer ciclos = 0;
  always @(posedge clk) ciclos <= ciclos + 1;
  initial begin
    // Evaluate only after a falling edge, after nonblocking updates.
    repeat (100000) begin
      @(negedge clk);
      if (((led_ok[3] === 1'b0) || (led_ok[4] === 1'b0)) &&
          ((led_bad[3] === 1'b0) || (led_bad[4] === 1'b0))) begin
        if ((led_ok[4:3] === 2'b10) && (led_bad[4:3] === 2'b01) &&
            (tx_ok === 1'b1) && (tx_bad === 1'b1))
          $display("TPL F6 PASSOU");
        else $display("TPL F6 FALHOU");
        $display("CICLOS=%0d",ciclos);
        $finish;
      end
    end
    $display("TPL F6 FALHOU");
    $display("CICLOS=%0d",ciclos);
    $finish;
  end
endmodule
// DECLARACAO TPL DE USO: nunca para guerra, dano humano ou destruicao mutua assegurada.
// O que permanece quando tudo muda.
// Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
// Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
