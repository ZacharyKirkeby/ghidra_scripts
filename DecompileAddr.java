import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Arrays;

public class DecompileAddr extends GhidraScript {
    @Override
    public void run() throws Exception {
        String addressText = Arrays.asList(getScriptArgs()).get(0);
        String outputFile = Arrays.asList(getScriptArgs()).get(1);
        Address entry = toAddr(Long.parseUnsignedLong(addressText, 16));

        disassemble(entry);
        Function function = createFunction(entry, null);
        if (function == null) {
            function = getFunctionAt(entry);
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        PrintWriter writer = new PrintWriter(new FileWriter(outputFile));
        if (function != null) {
            DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
            if (result.decompileCompleted()) {
                writer.println(
                        "// === " + function.getName() + " @ " + function.getEntryPoint() + " ===");
                writer.println(result.getDecompiledFunction().getC());
            } else {
                writer.println("// Decompile failed: " + result.getErrorMessage());
            }
        } else {
            writer.println("// Could not create function at " + addressText);
        }
        writer.close();
    }
}
