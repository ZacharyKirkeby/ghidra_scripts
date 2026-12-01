import generaldiff.AnalysisSupport;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.nio.file.Path;

public class DecompileFunctions extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 4) {
            throw new IllegalArgumentException(
                    "DecompileFunctions OUTPUT SELECTOR [TIMEOUT_SECONDS=60] [--allow-failures]");
        }
        int timeout = 60;
        boolean allowFailures = false, timeoutSet = false;
        for (int argumentIndex = 2; argumentIndex < args.length; argumentIndex++) {
            if (args[argumentIndex].equals("--allow-failures")) {
                allowFailures = true;
            } else {
                if (timeoutSet) {
                    throw new IllegalArgumentException("Duplicate timeout");
                }
                timeout = Integer.parseInt(args[argumentIndex]);
                timeoutSet = true;
            }
        }
        if (timeout <= 0) {
            throw new IllegalArgumentException("Timeout must be positive");
        }
        java.util.List<Function> selected =
                AnalysisSupport.functions(currentProgram, args[1], monitor);
        DecompInterface decompiler = new DecompInterface();
        long succeeded = 0, failed = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(
                        Path.of(args[0]), currentProgram, "DecompileFunctions")) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            for (Function function : selected) {
                monitor.checkCancelled();
                DecompileResults result = decompiler.decompileFunction(function, timeout, monitor);
                monitor.checkCancelled();
                boolean complete =
                        result != null
                                && result.decompileCompleted()
                                && result.getDecompiledFunction() != null;
                if (complete) {
                    succeeded++;
                } else {
                    failed++;
                }
                output.row(
                        AnalysisSupport.object(
                                "kind",
                                "decompilation",
                                "function",
                                AnalysisSupport.functionInfo(function),
                                "complete",
                                complete,
                                "c",
                                complete ? result.getDecompiledFunction().getC() : null,
                                "error",
                                result == null
                                        ? "Decompiler returned no result"
                                        : result.getErrorMessage()));
            }
            if (failed > 0 && !allowFailures) {
                throw new IllegalStateException(
                        "Incomplete decompilation: " + failed + " failures; output not published");
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "selected",
                            selected.size(),
                            "succeeded",
                            succeeded,
                            "failed",
                            failed,
                            "complete",
                            failed == 0));
        } finally {
            decompiler.dispose();
        }
    }
}
