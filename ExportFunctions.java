import com.google.gson.JsonObject;
import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

public class ExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException(
                    "Usage: ExportFunctions.java OUTPUT.jsonl [SELECTOR=*]");
        }
        List<Function> functions =
                AnalysisSupport.functions(
                        currentProgram, args.length == 2 ? args[1] : "*", monitor);
        AnalysisSupport.Normalizer normalizer =
                new AnalysisSupport.Normalizer(currentProgram, monitor);
        long instructionCount = 0;
        int functionsWithCoverageGaps = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportFunctions")) {
            for (Function function : functions) {
                monitor.checkCancelled();
                List<String> normalizedInstructions = normalizer.normalize(function);
                List<String> rawInstructions = new ArrayList<>();
                List<String> instructionHexBytes = new ArrayList<>();
                long definedInstructionBytes = 0;
                AddressSet decoded = new AddressSet();
                for (Instruction instruction :
                        currentProgram.getListing().getInstructions(function.getBody(), true)) {
                    monitor.checkCancelled();
                    String hex = HexFormat.of().formatHex(instruction.getBytes());
                    rawInstructions.add(instruction.getAddress() + ": " + hex + " " + instruction);
                    instructionHexBytes.add(hex);
                    definedInstructionBytes += instruction.getLength();
                    decoded.add(instruction.getMinAddress(), instruction.getMaxAddress());
                }
                if (rawInstructions.size() != normalizedInstructions.size()) {
                    throw new IllegalStateException("Instruction list changed during export");
                }
                JsonObject row = AnalysisSupport.functionInfo(function);
                row.addProperty("kind", "function");
                row.addProperty("count", rawInstructions.size());
                row.addProperty("bodySize", function.getBody().getNumAddresses());
                row.addProperty("definedInstructionBytes", definedInstructionBytes);
                // Keep gap and spill checks separate: equal byte totals can still hide both.
                boolean coverageComplete =
                        AnalysisSupport.coverageComplete(function.getBody(), decoded)
                                && !rawInstructions.isEmpty();
                row.addProperty("coverageComplete", coverageComplete);
                if (!coverageComplete) {
                    functionsWithCoverageGaps++;
                }
                row.add(
                        "uncoveredBodyRanges",
                        AnalysisSupport.ranges(function.getBody().subtract(decoded)));
                row.add(
                        "instructionBytesOutsideBody",
                        AnalysisSupport.ranges(decoded.subtract(function.getBody())));
                row.addProperty(
                        "normalizedSha256",
                        AnalysisSupport.sha256(
                                String.join("\n", normalizedInstructions)
                                        .getBytes(StandardCharsets.UTF_8)));
                row.addProperty(
                        "rawSha256",
                        AnalysisSupport.sha256(
                                String.join("\n", instructionHexBytes)
                                        .getBytes(StandardCharsets.UTF_8)));
                row.add("normalized", AnalysisSupport.JSON.toJsonTree(normalizedInstructions));
                row.add("raw", AnalysisSupport.JSON.toJsonTree(rawInstructions));
                output.row(row);
                instructionCount += rawInstructions.size();
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "functionCount",
                            functions.size(),
                            "instructionCount",
                            instructionCount,
                            "functionsWithCoverageGaps",
                            functionsWithCoverageGaps,
                            "coverageNote",
                            "All selected functions exported"));
        }
    }
}
