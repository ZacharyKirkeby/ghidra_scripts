import generaldiff.ExportComparison;
import ghidra.app.script.GhidraScript;
import java.nio.file.Path;

public class CompareInterfaces extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "CompareInterfaces OLD.jsonl NEW.jsonl OUTPUT.jsonl");
        }
        ExportComparison.compareFiles(
                Path.of(args[0]),
                Path.of(args[1]),
                Path.of(args[2]),
                "ExportInterfaces",
                () -> monitor.isCancelled());
        println("Interface/type comparison: " + args[2]);
    }
}
