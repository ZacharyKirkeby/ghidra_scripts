package generaldiff;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * Read-only high-pcode evidence.
 */
public final class DecompilerSupport implements AutoCloseable {
    private final DecompInterface decompiler = new DecompInterface();
    private final Program program;
    private final TaskMonitor monitor;

    public DecompilerSupport(Program program, TaskMonitor monitor) {
        this.program = program;
        this.monitor = monitor;
        if (!decompiler.openProgram(program)) {
            String message = decompiler.getLastMessage();
            decompiler.dispose();
            throw new IllegalStateException("Cannot open decompiler: " + message);
        }
    }

    public Model decompile(Function function, int timeout) throws Exception {
        if (timeout <= 0) {
            throw new IllegalArgumentException("Timeout must be positive");
        }
        monitor.checkCancelled();
        DecompileResults result = decompiler.decompileFunction(function, timeout, monitor);
        monitor.checkCancelled();
        if (result == null || !result.decompileCompleted() || result.getHighFunction() == null) {
            throw new IllegalStateException(
                    "Decompilation failed at "
                            + function.getEntryPoint()
                            + ": "
                            + (result == null ? "no result" : result.getErrorMessage()));
        }
        return new Model(program, function, result.getHighFunction(), monitor);
    }

    @Override
    public void close() {
        decompiler.dispose();
    }

    public static boolean comparison(int opcode) {
        return opcode == PcodeOp.INT_EQUAL
                || opcode == PcodeOp.INT_NOTEQUAL
                || opcode == PcodeOp.INT_LESS
                || opcode == PcodeOp.INT_LESSEQUAL
                || opcode == PcodeOp.INT_SLESS
                || opcode == PcodeOp.INT_SLESSEQUAL
                || opcode == PcodeOp.FLOAT_EQUAL
                || opcode == PcodeOp.FLOAT_NOTEQUAL
                || opcode == PcodeOp.FLOAT_LESS
                || opcode == PcodeOp.FLOAT_LESSEQUAL;
    }

    public static String signedness(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_SLESS, PcodeOp.INT_SLESSEQUAL -> "signed";
            case PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL -> "unsigned";
            case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL -> "equality-no-signedness";
            default -> "floating-point";
        };
    }

    public static final class Model {
        public final Function function;
        public final List<PcodeOpAST> operations = new ArrayList<>();
        private final Map<PcodeOp, String> operationIds = new IdentityHashMap<>();
        private final Map<Varnode, String> valueIds = new IdentityHashMap<>();
        private final Program program;

        public Model(
                Program program, Function function, HighFunction highFunction, TaskMonitor monitor)
                throws Exception {
            this.program = program;
            this.function = function;
            Iterator<PcodeOpAST> iterator = highFunction.getPcodeOps();
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                PcodeOpAST operation = iterator.next();
                operations.add(operation);
                operationIds.put(operation, scope() + "/op" + operations.size());
                for (int inputIndex = 0; inputIndex < operation.getNumInputs(); inputIndex++) {
                    register(operation.getInput(inputIndex));
                }
                register(operation.getOutput());
            }
        }

        private String scope() {
            return function.getEntryPoint().toString();
        }

        private void register(Varnode node) {
            if (node != null && !valueIds.containsKey(node)) {
                valueIds.put(node, scope() + "/v" + (valueIds.size() + 1));
            }
        }

        public String id(Varnode node) {
            if (node == null) {
                return null;
            }
            register(node);
            return valueIds.get(node);
        }

        public String id(PcodeOp operation) {
            return operation == null ? null : operationIds.get(operation);
        }

        public JsonObject value(Varnode node) {
            if (node == null) {
                return null;
            }
            PcodeOp definition = node.getDef();
            String status =
                    node.isConstant()
                            ? "constant"
                            : definition != null ? "ssa-definition" : "no-ssa-definition";
            return AnalysisSupport.object(
                    "id",
                    id(node),
                    "space",
                    node.getAddress().getAddressSpace().getName(),
                    "offsetHex",
                    Long.toUnsignedString(node.getOffset(), 16),
                    "sizeBytes",
                    node.getSize(),
                    "constant",
                    node.isConstant(),
                    "input",
                    node.isInput(),
                    "addressTied",
                    node.isAddrTied(),
                    "definition",
                    id(definition),
                    "status",
                    status);
        }

        public JsonObject operation(PcodeOp operation) {
            List<JsonObject> inputs = new ArrayList<>();
            for (int inputIndex = 0; inputIndex < operation.getNumInputs(); inputIndex++) {
                inputs.add(value(operation.getInput(inputIndex)));
            }
            int opcode = operation.getOpcode();
            return AnalysisSupport.object(
                    "id",
                    id(operation),
                    "opcode",
                    operation.getMnemonic(),
                    "address",
                    operation.getSeqnum().getTarget().toString(),
                    "sequence",
                    operation.getSeqnum().getTime(),
                    "inputs",
                    inputs,
                    "output",
                    value(operation.getOutput()),
                    "effects",
                    opcode == PcodeOp.CALL
                                    || opcode == PcodeOp.CALLIND
                                    || opcode == PcodeOp.CALLOTHER
                            ? "opaque-call-effects; no interprocedural or memory propagation"
                            : opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE
                                    ? "memory-alias-effects-unresolved"
                                    : "high-pcode-only");
        }

        public JsonObject machine(PcodeOp operation) throws Exception {
            Instruction instruction =
                    program.getListing().getInstructionAt(operation.getSeqnum().getTarget());
            return instruction == null
                    ? AnalysisSupport.object("status", "no-instruction-at-pcode-address")
                    : AnalysisSupport.object(
                            "status",
                            "instruction-at-pcode-address",
                            "facts",
                            AnalysisSupport.instruction(program, instruction, true));
        }

        public JsonObject expression(Varnode node, int depth) {
            JsonObject result = AnalysisSupport.object("value", value(node));
            if (node == null) {
                result.addProperty("status", "missing-value");
                return result;
            }
            if (node.isConstant()) {
                result.addProperty("status", "constant");
                return result;
            }
            PcodeOp definition = node.getDef();
            if (definition == null) {
                result.addProperty("status", "unresolved-no-ssa-definition");
                return result;
            }
            result.add("definition", operation(definition));
            if (depth == 0) {
                result.addProperty("status", "expression-depth-scope");
                return result;
            }
            if (definition.getOpcode() == PcodeOp.CALL
                    || definition.getOpcode() == PcodeOp.CALLIND
                    || definition.getOpcode() == PcodeOp.CALLOTHER
                    || definition.getOpcode() == PcodeOp.LOAD) {
                result.addProperty("status", "opaque-call-or-memory-result");
                return result;
            }
            JsonArray inputs = new JsonArray();
            // Fixed expression depth and fanout prevent exponential expansion. Full definitions
            // remain in operation facts.
            if (definition.getNumInputs() > 16) {
                result.addProperty("status", "fanout-exceeds-expression-scope");
                return result;
            }
            for (int inputIndex = 0; inputIndex < definition.getNumInputs(); inputIndex++) {
                inputs.add(expression(definition.getInput(inputIndex), depth - 1));
            }
            result.add("inputs", inputs);
            result.addProperty("status", "ssa-expression-evidence");
            return result;
        }
    }
}
