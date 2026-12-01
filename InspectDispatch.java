import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import generaldiff.AnalysisSupport;
import generaldiff.DecompilerSupport;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Record recovered dispatch expressions and switch metadata without inferring guards. */
public class InspectDispatch extends GhidraScript {
    private static final int EXPRESSION_NODES = 1000;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Usage: InspectDispatch OUTPUT SELECTOR [TIMEOUT_SECONDS=60] [EXPRESSION_DEPTH=6]");
        }
        int timeout = args.length > 2 ? Integer.parseInt(args[2]) : 60;
        int depth = args.length > 3 ? Integer.parseInt(args[3]) : 6;
        if (timeout <= 0 || depth < 0 || depth > 12) {
            throw new IllegalArgumentException(
                    "Positive timeout and expression depth 0-12 required");
        }
        List<Function> functions = AnalysisSupport.functions(currentProgram, args[1], monitor);
        long roots = 0;
        long switches = 0;
        long machineTransfers = 0;
        DecompInterface decompiler = new DecompInterface();
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "InspectDispatch")) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(
                        "Cannot open decompiler: " + decompiler.getLastMessage());
            }
            if (!decompiler.toggleJumpLoads(true)) {
                throw new IllegalStateException(
                        "Cannot enable decompiler jump-table load metadata: "
                                + decompiler.getLastMessage());
            }
            for (Function function : functions) {
                monitor.checkCancelled();
                DecompileResults result = decompiler.decompileFunction(function, timeout, monitor);
                monitor.checkCancelled();
                if (result == null
                        || !result.decompileCompleted()
                        || result.getHighFunction() == null) {
                    throw new IllegalStateException(
                            "Decompilation failed at "
                                    + function.getEntryPoint()
                                    + ": "
                                    + (result == null ? "no result" : result.getErrorMessage()));
                }
                HighFunction highFunction = result.getHighFunction();
                DecompilerSupport.Model model =
                        new DecompilerSupport.Model(
                                currentProgram, function, highFunction, monitor);
                JumpTable[] tables = highFunction.getJumpTables();
                Map<Address, Integer> rootCounts = new HashMap<>();
                long functionRoots = 0;
                long functionMachineTransfers = 0;
                long functionSwitches = 0;
                for (PcodeOpAST operation : model.operations) {
                    monitor.checkCancelled();
                    if (operation.getOpcode() != PcodeOp.BRANCHIND
                            && operation.getOpcode() != PcodeOp.CALLIND) {
                        continue;
                    }
                    Address site = operation.getSeqnum().getTarget();
                    rootCounts.merge(site, 1, Integer::sum);
                    Varnode target = operation.getNumInputs() > 0 ? operation.getInput(0) : null;
                    boolean recovered = false;
                    if (tables != null) {
                        for (JumpTable table : tables) {
                            if (site.equals(table.getSwitchAddress())) {
                                recovered = true;
                            }
                        }
                    }
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "dispatch-expression",
                                    "function",
                                    AnalysisSupport.functionInfo(function),
                                    "transfer",
                                    operation.getOpcode() == PcodeOp.CALLIND
                                            ? "indirect-call"
                                            : "indirect-jump",
                                    "operation",
                                    model.operation(operation),
                                    "machine",
                                    model.machine(operation),
                                    "targetExpression",
                                    expression(model, target, depth, new int[] {EXPRESSION_NODES}),
                                    "sourceExpression",
                                    model.expression(target, Math.min(depth, 3)),
                                    "resolution",
                                    recovered
                                            ? "associated-recovered-switch; runtime-target-set-unproven"
                                            : "unresolved-indirect-target",
                                    "expressionDepth",
                                    depth,
                                    "expressionNodeScope",
                                    EXPRESSION_NODES,
                                    "expressionFanoutScope",
                                    16,
                                    "interpretation",
                                    "SSA calculations"));
                    roots++;
                    functionRoots++;
                }
                // Keep machine transfers that high p-code optimization removed.
                for (Instruction instruction :
                        currentProgram.getListing().getInstructions(function.getBody(), true)) {
                    monitor.checkCancelled();
                    List<String> rawRoots = new ArrayList<>();
                    for (PcodeOp operation : instruction.getPcode()) {
                        if (operation.getOpcode() == PcodeOp.CALLIND
                                || operation.getOpcode() == PcodeOp.BRANCHIND) {
                            rawRoots.add(operation.toString());
                        }
                    }
                    if (rawRoots.isEmpty()
                            && !(instruction.getFlowType().isComputed()
                                    && (instruction.getFlowType().isCall()
                                            || instruction.getFlowType().isJump()))) {
                        continue;
                    }
                    int associated = rootCounts.getOrDefault(instruction.getAddress(), 0);
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "dispatch-instruction",
                                    "function",
                                    AnalysisSupport.functionInfo(function),
                                    "facts",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "rawIndirectPcode",
                                    rawRoots,
                                    "highPcodeRootsAtAddress",
                                    associated,
                                    "resolution",
                                    associated == 0
                                            ? "unresolved-no-high-pcode-root-at-instruction"
                                            : "see-dispatch-expression; target-set-unproven"));
                    machineTransfers++;
                    functionMachineTransfers++;
                }
                if (tables != null) {
                    for (JumpTable table : tables) {
                        monitor.checkCancelled();
                        // Ghidra 12 getters can throw when empty or override tables have null
                        // arrays.
                        Address[] cases;
                        Integer[] labels;
                        JumpTable.LoadTable[] loadTables;
                        try {
                            cases = table.getCases();
                        } catch (NullPointerException emptyBackingArray) {
                            cases = null;
                        }
                        try {
                            labels = table.getLabelValues();
                        } catch (NullPointerException emptyBackingArray) {
                            labels = null;
                        }
                        try {
                            loadTables = table.getLoadTables();
                        } catch (NullPointerException emptyBackingArray) {
                            loadTables = null;
                        }
                        JsonArray entries = new JsonArray();
                        int caseCount = cases == null ? 0 : cases.length;
                        int labelCount = labels == null ? 0 : labels.length;
                        for (int index = 0; index < caseCount; index++) {
                            monitor.checkCancelled();
                            Integer label = caseCount == labelCount ? labels[index] : null;
                            entries.add(
                                    AnalysisSupport.object(
                                            "index",
                                            index,
                                            "target",
                                            cases[index] != null ? cases[index].toString() : null,
                                            "labelValue",
                                            label,
                                            "labelBitsHex",
                                            label == null
                                                    ? null
                                                    : Integer.toUnsignedString(label, 16),
                                            "association",
                                            label != null
                                                    ? "decompiler-array-position"
                                                    : "missing-or-mismatched-label-array",
                                            "role",
                                            "recovered-destination; default-role-not-independently-established"));
                        }
                        JsonArray loads = new JsonArray();
                        if (loadTables != null) {
                            for (JumpTable.LoadTable load : loadTables) {
                                monitor.checkCancelled();
                                loads.add(
                                        AnalysisSupport.object(
                                                "address",
                                                load.getAddress() == null
                                                        ? null
                                                        : load.getAddress().toString(),
                                                "entryBytes",
                                                load.getSize(),
                                                "entryCount",
                                                load.getNum(),
                                                "source",
                                                "decompiler-recovered-load-table"));
                            }
                        }
                        out.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "recovered-switch",
                                        "function",
                                        AnalysisSupport.functionInfo(function),
                                        "switchAddress",
                                        table.getSwitchAddress() == null
                                                ? null
                                                : table.getSwitchAddress().toString(),
                                        "cases",
                                        entries,
                                        "rawLabelValues",
                                        labels,
                                        "labelRepresentation",
                                        "Ghidra API 32-bit integer labels",
                                        "caseTargetCount",
                                        caseCount,
                                        "labelCount",
                                        labelCount,
                                        "loadTables",
                                        loads,
                                        "loadTableStatus",
                                        loads.isEmpty()
                                                ? "none-reported"
                                                : "decompiler-metadata; validate bytes separately",
                                        "defaultTarget",
                                        null,
                                        "defaultStatus",
                                        "unknown-no-independent-default-role-or-guard-analysis",
                                        "coverage",
                                        "recovered-cases"));
                        switches++;
                        functionSwitches++;
                    }
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "function-scope",
                                "function",
                                AnalysisSupport.functionInfo(function),
                                "dispatchExpressions",
                                functionRoots,
                                "indirectInstructions",
                                functionMachineTransfers,
                                "recoveredSwitches",
                                functionSwitches,
                                "decompilationComplete",
                                true,
                                "decompilerMessage",
                                result.getErrorMessage()));
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "selected",
                            functions.size(),
                            "selector",
                            args[1],
                            "dispatchExpressions",
                            roots,
                            "indirectInstructions",
                            machineTransfers,
                            "recoveredSwitches",
                            switches,
                            "expressionDepth",
                            depth,
                            "complete",
                            true,
                            "completenessMeaning",
                            "Not exhaustive runtime behavior"));
        } finally {
            decompiler.dispose();
        }
    }

    private JsonObject expression(
            DecompilerSupport.Model model, Varnode node, int depth, int[] remainingNodes)
            throws Exception {
        monitor.checkCancelled();
        if (remainingNodes[0]-- <= 0) {
            return AnalysisSupport.object(
                    "valueId", model.id(node), "status", "expression-node-scope");
        }
        JsonObject row = AnalysisSupport.object("value", model.value(node));
        if (node == null) {
            row.addProperty("status", "missing-value");
            return row;
        }
        if (node.isConstant()) {
            row.addProperty("status", "constant-bit-pattern");
            return row;
        }
        PcodeOp definition = node.getDef();
        if (definition == null) {
            row.addProperty("status", "unresolved-no-ssa-definition");
            return row;
        }
        row.add("definition", model.operation(definition));
        row.addProperty("calculation", calculation(definition));
        if (depth == 0) {
            row.addProperty("status", "expression-depth-scope");
            return row;
        }
        int opcode = definition.getOpcode();
        if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND || opcode == PcodeOp.CALLOTHER) {
            row.addProperty("status", "opaque-call-result");
            return row;
        }
        if (definition.getNumInputs() > 16) {
            row.addProperty("status", "expression-fanout-scope");
            return row;
        }
        JsonArray inputs = new JsonArray();
        for (int index = 0; index < definition.getNumInputs(); index++) {
            inputs.add(expression(model, definition.getInput(index), depth - 1, remainingNodes));
        }
        row.add("inputs", inputs);
        row.addProperty(
                "status",
                opcode == PcodeOp.LOAD
                        ? "load-address-expression; loaded-value-unresolved"
                        : "ssa-expression-evidence");
        return row;
    }

    private String calculation(PcodeOp operation) {
        return switch (operation.getOpcode()) {
            case PcodeOp.PTRADD -> "input[0] + input[1] * input[2] (p-code pointer stride)";
            case PcodeOp.PTRSUB -> "input[0] + input[1] (p-code component offset)";
            case PcodeOp.INT_ADD -> "input[0] + input[1], modulo output bit width";
            case PcodeOp.INT_SUB -> "input[0] - input[1], modulo output bit width";
            case PcodeOp.INT_MULT -> "input[0] * input[1], modulo output bit width";
            case PcodeOp.INT_LEFT -> "input[0] << input[1], p-code bit-vector semantics";
            case PcodeOp.INT_SEXT -> "sign-extend input[0] to output width";
            case PcodeOp.INT_ZEXT -> "zero-extend input[0] to output width";
            case PcodeOp.LOAD ->
                    "read output-size bytes in address-space input[0] at offset input[1]; memory value unresolved";
            case PcodeOp.MULTIEQUAL -> "SSA merge of inputs; path selection unresolved";
            case PcodeOp.SUBPIECE ->
                    "extract output-size bytes from input[0] starting at least-significant byte offset input[1]";
            default -> "see opcode and sized input/output bit-vectors";
        };
    }
}
