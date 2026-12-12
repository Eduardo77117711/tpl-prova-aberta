// DECLARACAO TPL DE USO: nunca para guerra, dano humano ou destruicao mutua assegurada.
// F6 HW-02: Ascon-Hash256, NIST SP 800-232, Verilog-2005.
// ROM: hw02/hash256_kat.vh; compile with its directory in the include path.
module tpl_f6_hash256_bist #(parameter FLIP = 0)
 (input clk, output [5:0] led, output uart_tx);
  `include "hash256_kat.vh"
  localparam [63:0] IV = 64'h0000080100cc0002 ^ (FLIP ? 64'd1 : 64'd0);
  localparam [2:0] LOAD=3'd0, PERM=3'd1, ABSORB=3'd2,
                   SQUEEZE=3'd3, NEXT_KAT=3'd4, DONE=3'd5;
  reg [3:0] rst_cnt = 4'd0;
  wire rst = ~rst_cnt[3];
  always @(posedge clk) if (rst) rst_cnt <= rst_cnt + 4'd1;
  reg [2:0] phase, after_perm;
  reg [5:0] k, remaining;
  reg [1:0] word_idx;
  reg [3:0] round_idx;
  reg [319:0] st;
  wire [319:0] nx;
  reg [255:0] msg;
  reg all_ok, done;
  wire [255:0] kat_msg = KMSG[256*k +: 256];
  wire [5:0] kat_len = KLEN[6*k +: 6];
  wire [255:0] kat_md = KMD[256*k +: 256];
  wire [63:0] expected_word = kat_md[64*word_idx +: 64];
  ascon_round u(.si(st), .i(round_idx), .so(nx));
  reg [63:0] padded;
  integer j;
  always @* begin
    padded = 64'd0;
    for (j=0; j<8; j=j+1) begin
      if (j < remaining) padded[8*j +: 8] = msg[8*j +: 8];
      else if (j == remaining) padded[8*j +: 8] = 8'h01;
    end
  end
  always @(posedge clk) begin
    if (rst) begin
      phase <= LOAD; after_perm <= ABSORB; k <= 0; remaining <= 0;
      word_idx <= 0; round_idx <= 0; st <= 0; msg <= 0;
      all_ok <= 1'b1; done <= 1'b0;
    end else begin
      case (phase)
        LOAD: begin
          st <= {IV,256'd0}; msg <= kat_msg; remaining <= kat_len;
          word_idx <= 0; round_idx <= 0;
          after_perm <= ABSORB; phase <= PERM;
        end
        PERM: begin
          st <= nx;
          if (round_idx == 4'd11) phase <= after_perm;
          else round_idx <= round_idx + 4'd1;
        end
        ABSORB: begin
          if (remaining >= 6'd8) begin
            st <= {st[319:256] ^ msg[63:0], st[255:0]};
            msg <= msg >> 64; remaining <= remaining - 6'd8;
            after_perm <= ABSORB;
          end else begin
            st <= {st[319:256] ^ padded, st[255:0]};
            after_perm <= SQUEEZE;
          end
          round_idx <= 0; phase <= PERM;
        end
        SQUEEZE: begin
          if (st[319:256] != expected_word) all_ok <= 1'b0;
          if (word_idx == 2'd3) phase <= NEXT_KAT;
          else begin
            word_idx <= word_idx + 2'd1; round_idx <= 0;
            after_perm <= SQUEEZE; phase <= PERM;
          end
        end
        NEXT_KAT: begin
          if (k == NKAT-1) begin done <= 1'b1; phase <= DONE; end
          else begin k <= k + 6'd1; phase <= LOAD; end
        end
        DONE: begin end
        default: begin all_ok <= 1'b0; done <= 1'b1; phase <= DONE; end
      endcase
    end
  end
  reg [24:0] pisca = 25'd0;
  always @(posedge clk) pisca <= pisca + 25'd1;
  assign led = {~pisca[24], ~(done & ~all_ok), ~(done & all_ok), 3'b111};
  assign uart_tx = 1'b1;
endmodule
// DECLARACAO TPL DE USO: nunca para guerra, dano humano ou destruicao mutua assegurada.
// O que permanece quando tudo muda.
// Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
// Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
