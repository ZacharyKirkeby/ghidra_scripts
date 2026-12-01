import generaldiff.AnalysisSupport;
import generaldiff.DecompilerSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

/** Trace SSA definitions and uses from the operations at one instruction address. */
public class TraceValue extends GhidraScript {
    private record Visit(Object node, int depth) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 6) {
            throw new IllegalArgumentException(
                    "Usage: TraceValue OUTPUT INSTRUCTION_ADDRESS [DIRECTION=both] [DEPTH=6] [MAX_NODES=1000] [TIMEOUT_SECONDS=60]");
        }
        Address address = AnalysisSupport.address(currentProgram, args[1]);
        String direction = args.length > 2 ? args[2] : "both";
        if (!Set.of("backward", "forward", "both").contains(direction)) {
            throw new IllegalArgumentException("Direction must be backward, forward, or both");
        }
        int depth = args.length > 3 ? Integer.parseInt(args[3]) : 6;
        int maxNodes = args.length > 4 ? Integer.parseInt(args[4]) : 1000;
        int timeout = args.length > 5 ? Integer.parseInt(args[5]) : 60;
        if (depth < 0 || depth > 40 || maxNodes < 1 || maxNodes > 1000000) {
            throw new IllegalArgumentException("Depth must be 0-40; max nodes 1-1000000");
        }
        Function function = currentProgram.getFunctionManager().getFunctionContaining(address);
        if (function == null || currentProgram.getListing().getInstructionAt(address) == null) {
            throw new IllegalArgumentException(
                    "Address must identify an instruction in an internal function");
        }
        try (DecompilerSupport decompiler = new DecompilerSupport(currentProgram, monitor);
                AnalysisSupport.Output out =
                        new AnalysisSupport.Output(
                                Path.of(args[0]), currentProgram, "TraceValue")) {
            DecompilerSupport.Model model = decompiler.decompile(function, timeout);
            List<PcodeOpAST> roots = new ArrayList<>();
            for (PcodeOpAST operation : model.operations) {
                if (operation.getSeqnum().getTarget().equals(address)) {
                    roots.add(operation);
                }
            }
            if (roots.isEmpty()) {
                throw new IllegalArgumentException(
                        "No high-pcode operations at instruction; optimization may have removed it");
            }
            List<String> rootOperationIds = new ArrayList<>();
            List<String> rootValueIds = new ArrayList<>();
            List<Object> rootNodes = new ArrayList<>();
            Set<Varnode> rootValues = Collections.newSetFromMap(new IdentityHashMap<>());
            for (PcodeOpAST operation : roots) {
                rootOperationIds.add(model.id(operation));
                rootNodes.add(operation);
                for (int inputIndex = 0; inputIndex < operation.getNumInputs(); inputIndex++) {
                    rootValues.add(operation.getInput(inputIndex));
                }
                if (operation.getOutput() != null) {
                    rootValues.add(operation.getOutput());
                }
            }
            // Visit roots in operation and input order so output stays deterministic.
            for (PcodeOpAST operation : roots) {
                for (int inputIndex = 0; inputIndex < operation.getNumInputs(); inputIndex++) {
                    if (rootValues.remove(operation.getInput(inputIndex))) {
                        rootNodes.add(operation.getInput(inputIndex));
                        rootValueIds.add(model.id(operation.getInput(inputIndex)));
                    }
                }
                if (operation.getOutput() != null && rootValues.remove(operation.getOutput())) {
                    rootNodes.add(operation.getOutput());
                    rootValueIds.add(model.id(operation.getOutput()));
                }
            }
            out.row(
                    AnalysisSupport.object(
                            "kind",
                            "trace-scope",
                            "function",
                            AnalysisSupport.functionInfo(function),
                            "instruction",
                            address.toString(),
                            "rootOperationIds",
                            rootOperationIds,
                            "rootValueIds",
                            rootValueIds,
                            "rootPolicy",
                            "all high-pcode operations at exact instruction address and their input/output values, each at depth zero",
                            "direction",
                            direction,
                            "depthScope",
                            depth,
                            "depthUnit",
                            "one operation-to-value or value-to-operation edge",
                            "maxNodes",
                            maxNodes,
                            "semantics",
                            "SSA def/use evidence only; calls opaque, memory aliasing and runtime reachability unresolved"));
            Deque<Visit> queue = new ArrayDeque<>();
            Set<Object> seen = Collections.newSetFromMap(new IdentityHashMap<>());
            boolean complete = true;
            int depthBoundaryNodes = 0;
            for (Object root : rootNodes) {
                if (seen.size() == maxNodes) {
                    complete = false;
                    break;
                }
                seen.add(root);
                queue.add(new Visit(root, 0));
            }
            while (!queue.isEmpty()) {
                monitor.checkCancelled();
                Visit visit = queue.remove();
                Object node = visit.node();
                List<Object> neighbors = new ArrayList<>();
                String id =
                        node instanceof Varnode
                                ? model.id((Varnode) node)
                                : model.id((PcodeOp) node);
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "trace-node",
                                "id",
                                id,
                                "depth",
                                visit.depth(),
                                "nodeType",
                                node instanceof Varnode ? "value" : "operation",
                                "facts",
                                node instanceof Varnode
                                        ? model.value((Varnode) node)
                                        : model.operation((PcodeOp) node),
                                "machine",
                                node instanceof Varnode ? null : model.machine((PcodeOp) node)));
                if (visit.depth() == depth) {
                    depthBoundaryNodes++;
                    continue;
                }
                if (node instanceof Varnode value) {
                    if (!direction.equals("forward") && value.getDef() != null) {
                        neighbors.add(value.getDef());
                    }
                    if (!direction.equals("backward")) {
                        Iterator<PcodeOp> uses = value.getDescendants();
                        while (uses.hasNext()) {
                            monitor.checkCancelled();
                            neighbors.add(uses.next());
                        }
                    }
                } else {
                    PcodeOp operation = (PcodeOp) node;
                    if (!direction.equals("forward")) {
                        for (int inputIndex = 0;
                                inputIndex < operation.getNumInputs();
                                inputIndex++) {
                            neighbors.add(operation.getInput(inputIndex));
                        }
                    }
                    if (!direction.equals("backward") && operation.getOutput() != null) {
                        neighbors.add(operation.getOutput());
                    }
                }
                for (Object target : neighbors) {
                    monitor.checkCancelled();
                    if (!seen.contains(target)) {
                        if (seen.size() == maxNodes) {
                            complete = false;
                            continue;
                        }
                        seen.add(target);
                        queue.add(new Visit(target, visit.depth() + 1));
                    }
                    String targetId =
                            target instanceof Varnode
                                    ? model.id((Varnode) target)
                                    : model.id((PcodeOp) target);
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "trace-edge",
                                    "from",
                                    id,
                                    "to",
                                    targetId,
                                    "relation",
                                    node instanceof Varnode
                                            ? (((Varnode) node).getDef() == target
                                                    ? "definition"
                                                    : "consumer")
                                            : (((PcodeOp) node).getOutput() == target
                                                    ? "output"
                                                    : "input")));
                }
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "complete",
                            complete,
                            "nodes",
                            seen.size(),
                            "rootOperations",
                            roots.size(),
                            "depthBoundaryNodes",
                            depthBoundaryNodes,
                            "nodeCapReached",
                            !complete,
                            "depthScope",
                            depth,
                            "direction",
                            direction));
        }
    }
}
