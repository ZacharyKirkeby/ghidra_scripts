import generaldiff.ExportComparison;
import ghidra.app.script.GhidraScript;
import java.nio.file.Path;

public class CompareData extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "Usage: CompareData OLD.jsonl NEW.jsonl OUTPUT.jsonl");
        }
        ExportComparison.compareFiles(
                Path.of(args[0]),
                Path.of(args[1]),
                Path.of(args[2]),
                "ExportData",
                () -> monitor.isCancelled());
        println("Data comparison: " + args[2]);
    }
}
