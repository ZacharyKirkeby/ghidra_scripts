// @category General Diff
import generaldiff.AnalysisSupport;
import generaldiff.DecompilerSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;

import java.nio.file.Path;
import java.util.List;

/** Collect operations relevant to bounds review without inferring a bounds check. */
public class InspectBounds extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 3) {
            throw new IllegalArgumentException(
                    "Usage: InspectBounds OUTPUT [SELECTOR=*] [TIMEOUT_SECONDS=60]");
        }
        String selector = args.length > 1 ? args[1] : "*";
        int timeout = args.length > 2 ? Integer.parseInt(args[2]) : 60;
        List<Function> functions = AnalysisSupport.functions(currentProgram, selector, monitor);
        long evidenceCount = 0;
        try (DecompilerSupport decompiler = new DecompilerSupport(currentProgram, monitor);
                AnalysisSupport.Output out =
                        new AnalysisSupport.Output(
                                Path.of(args[0]), currentProgram, "InspectBounds")) {
            for (Function function : functions) {
                DecompilerSupport.Model model = decompiler.decompile(function, timeout);
                long functionEvidenceCount = 0;
                for (PcodeOpAST operation : model.operations) {
                    monitor.checkCancelled();
                    int opcode = operation.getOpcode();
                    String category;
                    if (DecompilerSupport.comparison(opcode)) {
                        category = "comparison";
                    } else if (opcode == PcodeOp.INT_ZEXT || opcode == PcodeOp.INT_SEXT) {
                        category = "extension";
                    } else if (opcode == PcodeOp.SUBPIECE || opcode == PcodeOp.PIECE) {
                        category = "extraction-or-concatenation";
                    } else if (opcode == PcodeOp.CAST) {
                        category = "cast-check-input-output-widths";
                    } else if (opcode == PcodeOp.PTRADD || opcode == PcodeOp.PTRSUB) {
                        category = "pointer-arithmetic";
                    } else if (opcode == PcodeOp.INT_ADD
                            || opcode == PcodeOp.INT_SUB
                            || opcode == PcodeOp.INT_MULT) {
                        category = "integer-arithmetic-possible-address-calculation";
                    } else if (opcode == PcodeOp.CBRANCH) {
                        category = "conditional-branch";
                    } else {
                        continue;
                    }
                    PcodeOp condition =
                            opcode == PcodeOp.CBRANCH && operation.getNumInputs() > 1
                                    ? operation.getInput(1).getDef()
                                    : null;
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "bounds-evidence",
                                    "function",
                                    AnalysisSupport.functionInfo(function),
                                    "category",
                                    category,
                                    "signedness",
                                    DecompilerSupport.comparison(opcode)
                                            ? DecompilerSupport.signedness(opcode)
                                            : null,
                                    "operation",
                                    model.operation(operation),
                                    "machine",
                                    model.machine(operation),
                                    "conditionDefinition",
                                    condition == null ? null : model.operation(condition),
                                    "conditionAssociation",
                                    opcode != PcodeOp.CBRANCH
                                            ? "not-a-branch"
                                            : condition == null
                                                    ? "unresolved-no-ssa-definition"
                                                    : DecompilerSupport.comparison(
                                                                    condition.getOpcode())
                                                            ? "direct-ssa-comparison"
                                                            : "direct-definition-is-not-comparison",
                                    "interpretation",
                                    "todo: reachability analusis"));
                    evidenceCount++;
                    functionEvidenceCount++;
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "function-scope",
                                "function",
                                AnalysisSupport.functionInfo(function),
                                "evidenceOperations",
                                functionEvidenceCount,
                                "decompilationComplete",
                                true));
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "selected",
                            functions.size(),
                            "evidenceOperations",
                            evidenceCount,
                            "selector",
                            selector,
                            "complete",
                            true));
        }
    }
}
