import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import java.nio.file.Path;
import java.util.HexFormat;

public class ExportRelocations extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: ExportRelocations.java OUTPUT");
        }
        long relocationCount = 0;
        long readErrorCount = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportRelocations")) {
            var relocations = currentProgram.getRelocationTable().getRelocations();
            while (relocations.hasNext()) {
                monitor.checkCancelled();
                var relocation = relocations.next();
                byte[] originalBytes = relocation.getBytes();
                var row =
                        AnalysisSupport.object(
                                "kind",
                                "relocation",
                                "address",
                                relocation.getAddress().toString(),
                                "type",
                                relocation.getType(),
                                "status",
                                relocation.getStatus().toString(),
                                "values",
                                relocation.getValues(),
                                "symbol",
                                relocation.getSymbolName(),
                                "originalBytes",
                                originalBytes == null
                                        ? null
                                        : HexFormat.of().formatHex(originalBytes),
                                "originalBytesLength",
                                originalBytes == null ? null : originalBytes.length);
                var block = currentProgram.getMemory().getBlock(relocation.getAddress());
                row.addProperty("memoryMapped", block != null);
                row.addProperty("memoryInitialized", block != null && block.isInitialized());
                row.addProperty("loadedBytes", (String) null);
                row.addProperty(
                        "loadedBytesStatus",
                        originalBytes == null
                                ? "unknown-relocation-width"
                                : originalBytes.length == 0
                                        ? "empty-recorded-width"
                                        : "unreadable");
                // Read only the width recorded by the loader
                if (originalBytes != null && originalBytes.length > 0) {
                    byte[] loadedBytes = new byte[originalBytes.length];
                    try {
                        int bytesRead =
                                currentProgram
                                        .getMemory()
                                        .getBytes(relocation.getAddress(), loadedBytes);
                        row.addProperty(
                                "loadedBytes",
                                HexFormat.of()
                                        .formatHex(
                                                java.util.Arrays.copyOf(loadedBytes, bytesRead)));
                        row.addProperty(
                                "loadedBytesStatus",
                                bytesRead == loadedBytes.length ? "read" : "short-read");
                        if (bytesRead != loadedBytes.length) {
                            readErrorCount++;
                            row.addProperty("error", "Short loaded-memory read");
                        }
                    } catch (ghidra.program.model.mem.MemoryAccessException error) {
                        readErrorCount++;
                        row.addProperty("error", error.toString());
                    }
                }
                output.row(row);
                relocationCount++;
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "relocationCount",
                            relocationCount,
                            "readErrorCount",
                            readErrorCount,
                            "complete",
                            readErrorCount == 0,
                            "bytesNote",
                            "originalBytes are relocation-record bytes, loadedBytes are current database memory of that recorded width change"));
        }
    }
}
