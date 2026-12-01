import generaldiff.AnalysisSupport;
import generaldiff.DecompilerSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Record matching call inputs from decompiler p-code. */
public class InspectCallArguments extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Usage: InspectCallArguments OUTPUT [SELECTOR=*] [TARGET_REGEX=.*] [TIMEOUT_SECONDS=60]");
        }
        String selector = args.length > 1 ? args[1] : "*";
        Pattern targetFilter = Pattern.compile(args.length > 2 ? args[2] : ".*");
        int timeout = args.length > 3 ? Integer.parseInt(args[3]) : 60;
        List<Function> functions = AnalysisSupport.functions(currentProgram, selector, monitor);
        long calls = 0;
        try (DecompilerSupport decompiler = new DecompilerSupport(currentProgram, monitor);
                AnalysisSupport.Output out =
                        new AnalysisSupport.Output(
                                Path.of(args[0]), currentProgram, "InspectCallArguments")) {
            for (Function function : functions) {
                DecompilerSupport.Model model = decompiler.decompile(function, timeout);
                long functionCalls = 0;
                for (PcodeOpAST operation : model.operations) {
                    monitor.checkCancelled();
                    if (operation.getOpcode() != PcodeOp.CALL
                            && operation.getOpcode() != PcodeOp.CALLIND) {
                        continue;
                    }
                    Varnode target = operation.getInput(0);
                    Function callee =
                            operation.getOpcode() == PcodeOp.CALL
                                    ? currentProgram
                                            .getFunctionManager()
                                            .getFunctionAt(target.getAddress())
                                    : null;
                    String targetText =
                            callee == null
                                    ? target.getAddress().toString()
                                    : callee.getName(true) + " " + callee.getEntryPoint();
                    if (!targetFilter.matcher(targetText).find()) {
                        continue;
                    }
                    List<com.google.gson.JsonObject> arguments = new ArrayList<>();
                    for (int inputIndex = 1; inputIndex < operation.getNumInputs(); inputIndex++) {
                        arguments.add(
                                AnalysisSupport.object(
                                        "pcodeInputIndex",
                                        inputIndex,
                                        "expression",
                                        model.expression(operation.getInput(inputIndex), 3)));
                    }
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "call-arguments",
                                    "function",
                                    AnalysisSupport.functionInfo(function),
                                    "operation",
                                    model.operation(operation),
                                    "machine",
                                    model.machine(operation),
                                    "targetText",
                                    targetText,
                                    "targetStatus",
                                    callee == null
                                            ? "unresolved-function-identity"
                                            : "known-function-at-direct-target",
                                    "callee",
                                    callee == null ? null : AnalysisSupport.functionInfo(callee),
                                    "arguments",
                                    arguments,
                                    "argumentModel",
                                    "decompiler CALL inputs after target",
                                    "expressionDepthScope",
                                    3,
                                    "expressionFanoutScope",
                                    16,
                                    "effects",
                                    "callee and memory effects unresolved"));
                    functionCalls++;
                    calls++;
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "function-scope",
                                "function",
                                AnalysisSupport.functionInfo(function),
                                "matchedCalls",
                                functionCalls,
                                "decompilationComplete",
                                true));
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "selected",
                            functions.size(),
                            "calls",
                            calls,
                            "selector",
                            selector,
                            "targetRegex",
                            targetFilter.pattern(),
                            "complete",
                            true));
        }
    }
}
