`timescale 1ns / 1ns

module sha256sum_TB;

    reg clk;
    reg reset;
    reg chunk;
    reg [446:0] msg_chunk;
    wire [255:0] digest;

    // Instantiate the SHA-256 module
    sha256sum DUT (
        .clk(clk),
        .reset(reset),
        .chunk(chunk),
        .msg_chunk(msg_chunk),
        .digest(digest),
        .done(done)
    );

    // Clock
    initial begin
        clk = 0;
        forever #5 clk = ~clk; 
    end

    // Test procedure
    initial begin
	$vcdpluson;
        // Initialize
        reset = 1;
        chunk = 0;
        msg_chunk = 447'b0;

        #20;
        reset = 0;

        // Test case 1:
        msg_chunk=447'b110100101011011010001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110;
	  
        #10;
        chunk = 1;

        #10;
        chunk = 0;
        // Wait for hash to complete
         wait(done);

      
        // Display digest        
        $display("Input = %b", msg_chunk);
        //$display("Input Size = %d", $size(msg_chunk));
        $display("SHA-256 Digest = %h \n", digest);
        
        
        
        // Test case 2:
	reset = 1;
	#10
	reset = 0;
msg_chunk=447'b011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101001011010110100101011011010010110101; 
	  
        #10;
        chunk = 1;

        #10;
        chunk = 0;
        // Wait for hash to complete
        wait(done);
         
        // Display digest        
        $display("Input = %b", msg_chunk);
        $display("SHA-256 Digest = %h", digest);
        
        
        
        #10;
        $finish;
    end

endmodule

