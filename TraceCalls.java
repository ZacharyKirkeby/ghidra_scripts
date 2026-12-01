import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * OUTPUT in|out|both DEPTH(0..20) SELECTOR [MAX_NODES=10000]. Reports reference-backed edge
 */
public class TraceCalls extends GhidraScript {
    private final LinkedHashMap<Address, Integer> depths = new LinkedHashMap<>();
    private final ArrayDeque<Function> pending = new ArrayDeque<>();
    private final Set<String> emitted = new HashSet<>();
    private int depthLimit, nodeLimit;
    private boolean truncated;
    private long edgeCount, unresolvedCount;
    private AnalysisSupport.Output out;
    private final Map<Address, List<JsonObject>> paths = new HashMap<>();
    private final Map<Address, Address> rootOf = new HashMap<>();
    private boolean impactMode;
    private long exportedPaths;
    private JsonObject impactSource;
    private final Map<Address, JsonObject> impactRoots = new LinkedHashMap<>();

    private void enqueue(Function function, int depth) throws Exception {
        enqueue(function, depth, null, null);
    }

    private void enqueue(Function function, int depth, Function parent, JsonObject edge)
            throws Exception {
        monitor.checkCancelled();
        if (function == null
                || (function.isExternal() && depth != 0)
                || depths.containsKey(function.getEntryPoint())
                || depth > depthLimit) {
            return;
        }
        if (depths.size() >= nodeLimit) {
            truncated = true;
            return;
        }
        depths.put(function.getEntryPoint(), depth);
        pending.add(function);
        List<JsonObject> path =
                new ArrayList<>(
                        parent == null
                                ? List.of()
                                : paths.getOrDefault(parent.getEntryPoint(), List.of()));
        if (edge != null) {
            path.add(edge);
        }
        paths.put(function.getEntryPoint(), path);
        rootOf.put(
                function.getEntryPoint(),
                parent == null ? function.getEntryPoint() : rootOf.get(parent.getEntryPoint()));
    }

    private void reference(Reference reference, int depth, boolean incoming) throws Exception {
        monitor.checkCancelled();
        Instruction sourceInstruction =
                currentProgram.getListing().getInstructionAt(reference.getFromAddress());
        Function source =
                currentProgram
                        .getFunctionManager()
                        .getFunctionContaining(reference.getFromAddress());
        Function target =
                currentProgram.getFunctionManager().getFunctionContaining(reference.getToAddress());
        if (target == null) {
            target = currentProgram.getFunctionManager().getFunctionAt(reference.getToAddress());
        }
        boolean call = sourceInstruction != null && reference.getReferenceType().isCall();
        boolean jump = sourceInstruction != null && reference.getReferenceType().isJump();
        if (jump && source != null && source.equals(target)) {
            return;
        }
        String classification = call ? "CALL" : jump ? "TAIL_JUMP" : "DATA_REFERENCE";
        if (!call && !jump && target == null) {
            return;
        }
        String identity =
                reference.getFromAddress()
                        + "|"
                        + reference.getToAddress()
                        + "|"
                        + reference.getOperandIndex()
                        + "|"
                        + reference.getReferenceType();
        if (emitted.add(identity)) {
            edgeCount++;
            out.row(
                    AnalysisSupport.object(
                            "kind",
                            "edge",
                            "classification",
                            classification,
                            "reference",
                            AnalysisSupport.reference(currentProgram, reference),
                            "sourceFunction",
                            source == null ? null : AnalysisSupport.functionInfo(source),
                            "targetFunction",
                            target == null ? null : AnalysisSupport.functionInfo(target),
                            "callsite",
                            reference.getFromAddress().toString(),
                            "text",
                            sourceInstruction == null ? null : sourceInstruction.toString(),
                            "targetIsFunctionEntry",
                            target != null
                                    && target.getEntryPoint().equals(reference.getToAddress()),
                            "callable",
                            call || jump,
                            "classificationBasis",
                            "reference type and instruction source; jump classification does not prove ABI tail-call semantics"));
        }
        if (call || jump) {
            enqueue(
                    incoming ? source : target,
                    depth + 1,
                    incoming ? target : source,
                    AnalysisSupport.object(
                            "caller",
                            source == null ? null : source.getEntryPoint().toString(),
                            "callee",
                            target == null ? null : target.getEntryPoint().toString(),
                            "callsite",
                            reference.getFromAddress().toString(),
                            "classification",
                            classification));
        }
    }

    private void outgoing(Function function, int depth) throws Exception {
        for (Instruction instruction :
                currentProgram.getListing().getInstructions(function.getBody(), true)) {
            monitor.checkCancelled();
            boolean flowResolved = false;
            for (Reference reference : instruction.getReferencesFrom()) {
                boolean flow =
                        reference.getReferenceType().isCall()
                                || reference.getReferenceType().isJump();
                if (flow && reference.getToAddress().isMemoryAddress()) {
                    flowResolved = true;
                }
                reference(reference, depth, false);
            }
            if ((instruction.getFlowType().isCall() || instruction.getFlowType().isJump())
                    && !flowResolved) {
                String id = "unresolved|" + instruction.getAddress();
                if (emitted.add(id)) {
                    unresolvedCount++;
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "unresolvedFlow",
                                    "classification",
                                    instruction.getFlowType().isCall() ? "CALL" : "JUMP",
                                    "callsite",
                                    instruction.getAddress().toString(),
                                    "text",
                                    instruction.toString(),
                                    "computed",
                                    instruction.getFlowType().isComputed(),
                                    "sourceFunction",
                                    AnalysisSupport.functionInfo(function),
                                    "facts",
                                    AnalysisSupport.instruction(
                                            currentProgram, instruction, true)));
                }
            }
        }
        if (function.isThunk()) {
            Function target = function.getThunkedFunction(false);
            out.row(
                    AnalysisSupport.object(
                            "kind",
                            "thunkLink",
                            "sourceFunction",
                            AnalysisSupport.functionInfo(function),
                            "targetFunction",
                            target == null ? null : AnalysisSupport.functionInfo(target),
                            "basis",
                            "Ghidra thunk metadata"));
            enqueue(target, depth + 1);
        }
    }

    private void incoming(Function function, int depth) throws Exception {
        ReferenceManager manager = currentProgram.getReferenceManager();
        AddressSet destinations = new AddressSet(function.getBody());
        destinations.add(function.getEntryPoint());
        AddressIterator addresses = manager.getReferenceDestinationIterator(destinations, true);
        while (addresses.hasNext()) {
            monitor.checkCancelled();
            Address address = addresses.next();
            ReferenceIterator references = manager.getReferencesTo(address);
            while (references.hasNext()) {
                monitor.checkCancelled();
                reference(references.next(), depth, true);
            }
        }
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4 || args.length > 5) {
            throw new IllegalArgumentException(
                    "Usage: TraceCalls OUTPUT in|out|both|impact DEPTH(0..20) SELECTOR_OR_COMPARISON [MAX_NODES=10000]");
        }
        String direction = args[1];
        if (!Arrays.asList("in", "out", "both", "impact").contains(direction)) {
            throw new IllegalArgumentException("Direction must be in, out, both, or impact");
        }
        impactMode = direction.equals("impact");
        exportedPaths = 0;
        paths.clear();
        rootOf.clear();
        impactRoots.clear();
        impactSource = null;
        depthLimit = Integer.parseInt(args[2]);
        nodeLimit = args.length == 5 ? Integer.parseInt(args[4]) : 10000;
        if (depthLimit < 0 || depthLimit > 20 || nodeLimit < 1) {
            throw new IllegalArgumentException(
                    "DEPTH must be 0..20 and MAX_NODES must be positive");
        }
        depths.clear();
        pending.clear();
        emitted.clear();
        truncated = false;
        edgeCount = 0;
        unresolvedCount = 0;
        List<Function> roots;
        if (impactMode) {
            roots = changedRoots(Path.of(args[3]), Path.of(args[0]));
        } else if (args[3].startsWith("name:")) {
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(args[3].substring(5));
            LinkedHashMap<Address, Function> matches = new LinkedHashMap<>();
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (pattern.matcher(function.getName(true)).find()) {
                    matches.put(function.getEntryPoint(), function);
                }
            }
            for (Function function : currentProgram.getFunctionManager().getExternalFunctions()) {
                monitor.checkCancelled();
                if (pattern.matcher(function.getName(true)).find()) {
                    matches.put(function.getEntryPoint(), function);
                }
            }
            if (matches.isEmpty()) {
                throw new IllegalArgumentException("No functions match selector: " + args[3]);
            }
            roots = new ArrayList<>(matches.values());
        } else {
            roots = AnalysisSupport.functions(currentProgram, args[3], monitor);
        }
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "TraceCalls")) {
            out = output;
            Map<Address, List<Address>> exportedAddresses = new HashMap<>();
            if (impactMode) {
                out.row(impactSource);
                for (JsonObject root : impactRoots.values()) {
                    out.row(root);
                }
                var exports = currentProgram.getSymbolTable().getExternalEntryPointIterator();
                while (exports.hasNext()) {
                    monitor.checkCancelled();
                    Address entryAddress = exports.next();
                    Function owner =
                            currentProgram.getFunctionManager().getFunctionContaining(entryAddress);
                    if (owner != null) {
                        exportedAddresses
                                .computeIfAbsent(owner.getEntryPoint(), key -> new ArrayList<>())
                                .add(entryAddress);
                    }
                }
            }
            for (Function function : roots) {
                enqueue(function, 0);
            }
            while (!pending.isEmpty()) {
                monitor.checkCancelled();
                Function function = pending.remove();
                int depth = depths.get(function.getEntryPoint());
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "node",
                                "depth",
                                depth,
                                "function",
                                AnalysisSupport.functionInfo(function)));
                for (Address exported :
                        exportedAddresses.getOrDefault(function.getEntryPoint(), List.of())) {
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "impactPath",
                                    "entryFunction",
                                    AnalysisSupport.functionInfo(function),
                                    "exportAddress",
                                    exported.toString(),
                                    "exportSymbol",
                                    String.valueOf(
                                            currentProgram
                                                    .getSymbolTable()
                                                    .getPrimarySymbol(exported)),
                                    "exportAtFunctionEntry",
                                    exported.equals(function.getEntryPoint()),
                                    "changedRoot",
                                    rootOf.get(function.getEntryPoint()).toString(),
                                    "steps",
                                    paths.get(function.getEntryPoint()),
                                    "stepOrder",
                                    "changed-root outward to caller; each step records actual caller-to-callee direction",
                                    "claim",
                                    "One shortest recorded reference path; not proof of runtime reachability or exhaustive paths"));
                    exportedPaths++;
                }
                if (!direction.equals("out")) {
                    incoming(function, depth);
                }
                if (!direction.equals("in") && !impactMode) {
                    outgoing(function, depth);
                }
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "direction",
                            direction,
                            "depthLimit",
                            depthLimit,
                            "maxNodes",
                            nodeLimit,
                            "selectedRoots",
                            roots.size(),
                            "visitedNodes",
                            depths.size(),
                            "edges",
                            edgeCount,
                            "unresolvedFlows",
                            unresolvedCount,
                            "exportedEntryPaths",
                            exportedPaths,
                            "impactRootsInclude",
                            "changed accepted new-side pairs and new-only functions; removed old-side code cannot be traversed in the new program",
                            "nodeCapReached",
                            truncated,
                            "complete",
                            !truncated,
                            "reachabilityCaveat",
                            "Data and import-slot references are review facts, not callable edges; dynamic and virtual targets are not inferred",
                            "scope",
                            "references of visited nodes; edges at depth bound are emitted but their other endpoints are not visited"));
        }
    }

    /** Comparison provenance and selected current bytes are checked before traversing its roots. */
    private List<Function> changedRoots(Path input, Path output) throws Exception {
        if (input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize())
                || (Files.exists(output) && Files.isSameFile(input, output))) {
            throw new IllegalArgumentException("Output must not overwrite the comparison input");
        }
        JsonObject header = null, summary = null;
        List<JsonObject> selected = new ArrayList<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String key :
                List.of(
                        "pairCount",
                        "candidateCount",
                        "oldOnlyCount",
                        "newOnlyCount",
                        "unchangedEvidenceCount")) {
            counts.put(key, 0);
        }
        Set<String> newIdentities = new HashSet<>();
        Set<String> statuses =
                Set.of(
                        "unchanged-evidence",
                        "incomplete-coverage",
                        "unresolved-reference-only-change",
                        "reference-only-change",
                        "normalized-operand-or-data-change",
                        "raw-only-change",
                        "analysis-signature-change");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (var reader =
                new BufferedReader(
                        new InputStreamReader(
                                new DigestInputStream(Files.newInputStream(input), digest),
                                StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                monitor.checkCancelled();
                if (summary != null) {
                    throw new IllegalArgumentException("Trailing records after comparison summary");
                }
                JsonObject row = JsonParser.parseString(line).getAsJsonObject();
                String kind = row.get("kind").getAsString();
                if (header == null) {
                    if (!kind.equals("header")
                            || !row.get("tool").getAsString().equals("CompareFunctions")
                            || !row.get("schema").getAsString().equals("generaldiff/1")) {
                        throw new IllegalArgumentException("Expected CompareFunctions export");
                    }
                    header = row;
                } else if (kind.equals("summary")) {
                    summary = row;
                } else if (kind.equals("pair")) {
                    counts.merge("pairCount", 1, Integer::sum);
                    String status = row.get("status").getAsString();
                    if (!statuses.contains(status)) {
                        throw new IllegalArgumentException("Unknown pair status");
                    }
                    if (!newIdentities.add(
                            row.getAsJsonObject("new").get("address").getAsString())) {
                        throw new IllegalArgumentException("Duplicate new-side function identity");
                    }
                    if (status.equals("unchanged-evidence")) {
                        counts.merge("unchangedEvidenceCount", 1, Integer::sum);
                    } else {
                        selected.add(row.getAsJsonObject("new"));
                        impactRoots.put(
                                AnalysisSupport.address(
                                        currentProgram,
                                        row.getAsJsonObject("new").get("address").getAsString()),
                                AnalysisSupport.object(
                                        "kind",
                                        "impact-root",
                                        "comparisonKind",
                                        kind,
                                        "status",
                                        status,
                                        "old",
                                        row.get("old"),
                                        "new",
                                        row.get("new")));
                    }
                } else if (kind.equals("new-only")) {
                    counts.merge("newOnlyCount", 1, Integer::sum);
                    JsonObject function = row.getAsJsonObject("function");
                    if (!newIdentities.add(function.get("address").getAsString())) {
                        throw new IllegalArgumentException("Duplicate new-side function identity");
                    }
                    selected.add(function);
                    impactRoots.put(
                            AnalysisSupport.address(
                                    currentProgram, function.get("address").getAsString()),
                            AnalysisSupport.object(
                                    "kind",
                                    "impact-root",
                                    "comparisonKind",
                                    kind,
                                    "status",
                                    "new-only",
                                    "old",
                                    null,
                                    "new",
                                    function));
                } else if (kind.equals("candidate")) {
                    counts.merge("candidateCount", 1, Integer::sum);
                } else if (kind.equals("old-only")) {
                    counts.merge("oldOnlyCount", 1, Integer::sum);
                } else {
                    throw new IllegalArgumentException("Unexpected comparison record");
                }
            }
        }
        if (header == null || summary == null || !summary.get("complete").getAsBoolean()) {
            throw new IllegalArgumentException("Incomplete comparison");
        }
        for (var count : counts.entrySet()) {
            if (!summary.has(count.getKey())
                    || summary.get(count.getKey()).getAsBigDecimal().intValueExact()
                            != count.getValue()) {
                throw new IllegalArgumentException(
                        "Comparison summary count mismatch: " + count.getKey());
            }
        }
        impactSource =
                AnalysisSupport.object(
                        "kind",
                        "impact-source",
                        "comparisonPath",
                        input.toAbsolutePath().normalize().toString(),
                        "comparisonSha256",
                        HexFormat.of().formatHex(digest.digest()),
                        "comparisonHeader",
                        header,
                        "comparisonSummary",
                        summary);
        JsonObject program = header.getAsJsonObject("newSource").getAsJsonObject("program");
        if (!Objects.equals(
                        currentProgram.getExecutableSHA256(), program.get("sha256").getAsString())
                || !currentProgram
                        .getLanguageID()
                        .toString()
                        .equals(program.get("language").getAsString())
                || !currentProgram
                        .getCompilerSpec()
                        .getCompilerSpecID()
                        .toString()
                        .equals(program.get("compiler").getAsString())
                || !currentProgram
                        .getImageBase()
                        .toString()
                        .equals(program.get("imageBase").getAsString())) {
            throw new IllegalArgumentException(
                    "Comparison new-side provenance does not match current program");
        }
        LinkedHashSet<Function> roots = new LinkedHashSet<>();
        for (JsonObject row : selected) {
            monitor.checkCancelled();
            Function function =
                    currentProgram
                            .getFunctionManager()
                            .getFunctionAt(
                                    AnalysisSupport.address(
                                            currentProgram, row.get("address").getAsString()));
            if (function == null) {
                throw new IllegalArgumentException(
                        "Changed function is absent from current analysis");
            }
            List<String> instructionHex = new ArrayList<>();
            for (Instruction instruction :
                    currentProgram.getListing().getInstructions(function.getBody(), true)) {
                monitor.checkCancelled();
                instructionHex.add(HexFormat.of().formatHex(instruction.getBytes()));
            }
            if (!AnalysisSupport.sha256(
                            String.join("\n", instructionHex).getBytes(StandardCharsets.UTF_8))
                    .equals(row.get("rawSha256").getAsString())) {
                throw new IllegalArgumentException(
                        "Changed function bytes do not match comparison: "
                                + function.getEntryPoint());
            }
            roots.add(function);
        }
        return new ArrayList<>(roots);
    }
}
