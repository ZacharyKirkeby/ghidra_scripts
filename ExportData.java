import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import java.nio.file.Path;

public class ExportData extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException(
                    "Usage: ExportData.java OUTPUT.jsonl [PREVIEW_BYTES=256]");
        }
        int previewBytes = args.length == 2 ? Integer.parseInt(args[1]) : 256;
        if (previewBytes < 0 || previewBytes > 1048576) {
            throw new IllegalArgumentException(
                    "Size must be between 0..1048576");
        }
        int dataCount = 0;
        int stringCount = 0;
        int unreadableCount = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportData")) {
            for (Data data : currentProgram.getListing().getDefinedData(true)) {
                monitor.checkCancelled();
                try {
                    output.row(AnalysisSupport.data(currentProgram, data, previewBytes, monitor));
                } catch (ghidra.program.model.mem.MemoryAccessException error) {
                    unreadableCount++;
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "unreadable-data",
                                    "address",
                                    data.getAddress().toString(),
                                    "length",
                                    data.getLength(),
                                    "error",
                                    error.getMessage()));
                }
                dataCount++;
                if (data.hasStringValue()) {
                    stringCount++;
                }
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "dataCount",
                            dataCount,
                            "stringCount",
                            stringCount,
                            "unreadableCount",
                            unreadableCount,
                            "complete",
                            unreadableCount == 0,
                            "scope",
                            "Defined top-level data only"));
        }
        // The partial file is already published, with each unreadable object recorded.
        if (unreadableCount > 0) {
            throw new IllegalStateException(
                    "Data export contains unreadable objects");
        }
    }
}
