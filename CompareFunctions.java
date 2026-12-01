import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import generaldiff.FunctionComparison;
import ghidra.app.script.GhidraScript;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

public class CompareFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "Reading Challenge - Usage: CompareFunctions OLD.jsonl NEW.jsonl OUTPUT.jsonl");
        }
        Path oldPath = Paths.get(args[0]).toAbsolutePath().normalize();
        Path newPath = Paths.get(args[1]).toAbsolutePath().normalize();
        Path output = Paths.get(args[2]).toAbsolutePath().normalize();
        if (output.equals(oldPath)
                || output.equals(newPath)
                || (Files.exists(output)
                        && (Files.isSameFile(output, oldPath)
                                || Files.isSameFile(output, newPath)))) {
            throw new IllegalArgumentException("Output must not overwrite an input export");
        }
        monitor.checkCancelled();
        FunctionComparison.Export oldExport = FunctionComparison.read(oldPath, () -> monitor.isCancelled());
        monitor.checkCancelled();
        FunctionComparison.Export newExport = FunctionComparison.read(newPath, () -> monitor.isCancelled());
        monitor.checkCancelled();
        FunctionComparison.Result result = FunctionComparison.compare(oldExport, newExport, () -> monitor.isCancelled());
        result.header.addProperty("oldInput", oldPath.toString());
        result.header.addProperty("newInput", newPath.toString());
        Files.createDirectories(output.getParent());
        Path temporary =
                Files.createTempFile(output.getParent(), ".function-comparison-", ".jsonl.tmp");
        try {
            Gson gson = new GsonBuilder().disableHtmlEscaping().create();
            try (BufferedWriter writer =
                    Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
                writer.write(gson.toJson(result.header));
                writer.newLine();
                for (JsonObject row : result.records) {
                    monitor.checkCancelled();
                    writer.write(gson.toJson(row));
                    writer.newLine();
                }
                monitor.checkCancelled();
                writer.write(gson.toJson(result.summary));
                writer.newLine();
            }
            monitor.checkCancelled();
            Files.move(
                    temporary, output,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
        println(
                "Compared " + oldExport.functions.size() + " old and "
                + newExport.functions.size() + " new functions: " + output);        
        }
}
