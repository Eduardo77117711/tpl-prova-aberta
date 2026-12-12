// ==============================================================================
// DECLARACAO TPL DE USO: este codigo nunca sera usado para guerra, dano ao humano
// ou destruicao mutua assegurada. Ferramenta baseada no amor, na vida, na paz e no
// aproveitamento humano, feita para a evolucao humana.
// ==============================================================================
// TPL HARDWARE 01 - Ascon-p (NIST SP 800-232) em Verilog, 1 rodada por clock.
// Estado de 320 bits = {x0,x1,x2,x3,x4}, x0 nos bits altos.
module ascon_round(input [319:0] si, input [3:0] i, output [319:0] so);
  wire [63:0] a0=si[319:256], a1=si[255:192], a2i=si[191:128], a3=si[127:64], a4=si[63:0];
  wire [63:0] a2 = a2i ^ {56'd0, (4'hf - i), i};
  wire [63:0] b0=a0^a4, b4=a4^a3, b2=a2^a1, b1=a1, b3=a3;
  wire [63:0] c0=b0^(~b1&b2), c1=b1^(~b2&b3), c2=b2^(~b3&b4), c3=b3^(~b4&b0), c4=b4^(~b0&b1);
  wire [63:0] d1=c1^c0, d0=c0^c4, d3=c3^c2, d2=~c2, d4=c4;
  function [63:0] rr(input [63:0] x, input integer n); rr=(x>>n)|(x<<(64-n)); endfunction
  assign so = { d0^rr(d0,19)^rr(d0,28), d1^rr(d1,61)^rr(d1,39), d2^rr(d2,1)^rr(d2,6),
                d3^rr(d3,10)^rr(d3,17), d4^rr(d4,7)^rr(d4,41) };
endmodule

// 12 rodadas desenroladas (para conferencia combinacional)
module ascon_p12(input [319:0] si, output [319:0] so);
  wire [319:0] s [0:12];
  assign s[0]=si;
  genvar k; generate for(k=0;k<12;k=k+1) begin: r
    ascon_round u(.si(s[k]), .i(k[3:0]), .so(s[k+1])); end endgenerate
  assign so=s[12];
endmodule

// Nucleo sequencial: carrega, roda 'rounds' rodadas (6, 8 ou 12), sinaliza pronto
module ascon_core(input clk, input load, input [3:0] rounds, input [319:0] din,
                  output reg [319:0] st, output reg busy);
  reg [3:0] i; wire [319:0] nx;
  ascon_round u(.si(st), .i(i), .so(nx));
  always @(posedge clk) begin
    if (load) begin st<=din; i<=4'd12-rounds; busy<=1'b1; end
    else if (busy) begin st<=nx; if (i==4'd11) busy<=1'b0; i<=i+4'd1; end
  end
endmodule
// DECLARACAO TPL DE USO: nunca para guerra; feito para a evolucao humana.
// O que permanece quando tudo muda.
// Ψ(r) = Σₖ₌₁⁸ cos(2π·|r − sₖ| / λₖ + φₖ)
// Manifesto-mae TPL_MANIFESTO_03122026 sha256 8a745d0e90a264a0f3d4e592ceff11677ec75eddf34aed628575a49e1263dbc1
