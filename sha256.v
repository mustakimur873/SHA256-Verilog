//What I used:
// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf
// https://github.com/in3rsha/sha256-animation
// https://www.youtube.com/watch?v=f9EbD6iY9zI
// Googling to find new functions in verilog

`timescale 1ns / 1ns

// Basic Macros
`define ROTR(a,b) ((a >> b) | (a << (32-b)))
`define ROTL(a,b) ((a << b) | (a >> (32-b)))
`define SHR(a,b) (a >> b)

// Macros for W array
`define SIG0(x) (`ROTR(x, 7) ^ `ROTR(x, 18) ^ `SHR(x, 3))
`define SIG1(x) (`ROTR(x, 17) ^ `ROTR(x, 19) ^ `SHR(x, 10))

// Macros for Compression
`define CH(x,y,z) ((x & y) ^ (~x & z))
`define MAJ(x,y,z) ((x & y) ^ (x & z) ^ (y & z))
`define EP0(x) (`ROTR(x, 2) ^ `ROTR(x, 13) ^ `ROTR(x, 22))
`define EP1(x) (`ROTR(x, 6) ^ `ROTR(x, 11) ^ `ROTR(x, 25))

module sha256sum(
    input clk,
    input reset,
    input chunk, // Triggers the hashing process
    input [446:0] msg_chunk, // 447-bit input
    output reg [255:0] digest, // Final hash
    output reg done
);

//For Hashing
integer i;
reg [63:0] bit_count;
reg [511:0] pad_block;
reg [31:0] a, b, c, d, e, f, g, h, T1, T2;
reg ready_to_hash;

// For Message Padding
reg [8:0] zeros;
integer j,k;

// Arrays used
reg [31:0] H [0:7]; // initial H array: 8 constants, each 32 bits. Hash Value Array
reg [31:0] K [0:63]; //k array: 64 constants, each 32 bits. Message Schedule Array 
reg [31:0] W [0:63]; // W array: Based on Message size. Working Variable Array

initial begin
K[0] = 32'h428a2f98; K[1] = 32'h71374491; K[2] = 32'hb5c0fbcf; K[3] = 32'he9b5dba5;
K[4] = 32'h3956c25b; K[5] = 32'h59f111f1; K[6] = 32'h923f82a4; K[7] = 32'hab1c5ed5;
K[8] = 32'hd807aa98; K[9] = 32'h12835b01; K[10] = 32'h243185be; K[11] = 32'h550c7dc3;
K[12] = 32'h72be5d74; K[13] = 32'h80deb1fe; K[14] = 32'h9bdc06a7; K[15] = 32'hc19bf174; 
K[16] = 32'he49b69c1; K[17] = 32'hefbe4786; K[18] = 32'h0fc19dc6; K[19] = 32'h240ca1cc;
K[20] = 32'h2de92c6f; K[21] = 32'h4a7484aa; K[22] = 32'h5cb0a9dc; K[23] = 32'h76f988da;
K[24] = 32'h983e5152; K[25] = 32'ha831c66d; K[26] = 32'hb00327c8; K[27] = 32'hbf597fc7;
K[28] = 32'hc6e00bf3; K[29] = 32'hd5a79147; K[30] = 32'h06ca6351; K[31] = 32'h14292967;
K[32] = 32'h27b70a85; K[33] = 32'h2e1b2138; K[34] = 32'h4d2c6dfc; K[35] = 32'h53380d13;
K[36] = 32'h650a7354; K[37] = 32'h766a0abb; K[38] = 32'h81c2c92e; K[39] = 32'h92722c85;
K[40] = 32'ha2bfe8a1; K[41] = 32'ha81a664b; K[42] = 32'hc24b8b70; K[43] = 32'hc76c51a3;
K[44] = 32'hd192e819; K[45] = 32'hd6990624; K[46] = 32'hf40e3585; K[47] = 32'h106aa070;
K[48] = 32'h19a4c116; K[49] = 32'h1e376c08; K[50] = 32'h2748774c; K[51] = 32'h34b0bcb5;
K[52] = 32'h391c0cb3; K[53] = 32'h4ed8aa4a; K[54] = 32'h5b9cca4f; K[55] = 32'h682e6ff3;
K[56] = 32'h748f82ee; K[57] = 32'h78a5636f; K[58] = 32'h84c87814; K[59] = 32'h8cc70208;
K[60] = 32'h90befffa; K[61] = 32'ha4506ceb; K[62] = 32'hbef9a3f7; K[63] = 32'hc67178f2;

H[0] = 32'h6a09e667; H[1] = 32'hbb67ae85; H[2] = 32'h3c6ef372; H[3] = 32'ha54ff53a;
H[4] = 32'h510e527f; H[5] = 32'h9b05688c; H[6] = 32'h1f83d9ab; H[7] = 32'h5be0cd19;

    bit_count = 64'd0;
    ready_to_hash = 0;
end

always @(posedge clk or posedge reset) begin
    if (reset) begin
        digest <= 256'b0;
        pad_block <= 512'b0;
        bit_count <= 64'b0;
        ready_to_hash <= 0;
        done <= 0;
        H[0] = 32'h6a09e667; H[1] = 32'hbb67ae85;
        H[2] = 32'h3c6ef372; H[3] = 32'ha54ff53a;
        H[4] = 32'h510e527f; H[5] = 32'h9b05688c;
        H[6] = 32'h1f83d9ab; H[7] = 32'h5be0cd19;
    end else if (chunk) begin
        // Padding logic
       // WORKING LOGIC (input always needs to be 447 bits long)
        pad_block = 512'd0;
        pad_block[511 : 65] = msg_chunk;
        pad_block[64] = 1'b1; // Add '1' bit after message
        pad_block[63:0] = 64'd447; // Append message length in bits
        bit_count <= 64'd447;
        ready_to_hash = 1;
    end
    
// *********** THE HASHING PROCESS ********************//
    if (ready_to_hash) begin
    
     //***************** A for loop for each block (REMOVED)******************//


        // Part 2: Initializing the W array(for each block)
        // W[0]–W[15]
        for (i = 0; i < 15; i = i + 1) begin
            W[i] = pad_block[511 - (i * 32) -: 32]; // Load the first 16 words
        end
        W[15] = pad_block[31:0];

        // W[16]–W[63]
        for (i = 16; i < 64; i = i + 1) begin
            // W[i] = sigma1(i-2) + W[i-7]+sigma0(t-15)+W[i-16]
            // sigma0 = ROTR(i,7) ^ RORT(i,18) ^ SHR(i,3)
            // sigma1 = ROTR(i, 17) ^ ROTR(i, 19) ^ SHR(i,10)
            W[i] = `SIG1(W[i-2]) + W[i-7] + `SIG0(W[i-15]) + W[i-16];
        end

        // Initialize working variables
        // 8 working Variables: a, b, c, d, e, f, g, and h
        // two temporary words, T1 and T2
        a = H[0]; b = H[1]; c = H[2]; d = H[3];
        e = H[4]; f = H[5]; g = H[6]; h = H[7];

        // Compression Algorithm
        for (i = 0; i < 64; i = i + 1) begin
            T1 = h + `EP1(e) + `CH(e,f,g) + K[i] + W[i];
            T2 = `EP0(a) + `MAJ(a,b,c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        end
       // The intermediate Hash values (for each block)
       H[0] = H[0] + a;
       H[1] = H[1] + b;
       H[2] = H[2] + c;
       H[3] = H[3] + d;
       H[4] = H[4] + e;
       H[5] = H[5] + f;
       H[6] = H[6] + g;
       H[7] = H[7] + h;
  //**************END OF FOR LOOP for Each Block (REMOVED) ******************************//
        digest = {H[0], H[1], H[2], H[3], H[4], H[5], H[6], H[7]};
        ready_to_hash = 0;
        done = 1;
    end
end

endmodule
