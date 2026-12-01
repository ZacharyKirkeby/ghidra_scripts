import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import generaldiff.AnalysisSupport;
import generaldiff.ThunkSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Follow thunk metadata and retain the instructions in each wrapper. */
public class InspectThunks extends GhidraScript {
    private int maxHops;
    private int maxInstructions;
    private boolean truncated;
    private long unresolved, cycles, instructionCaps, hopCaps, coverageGaps;

    private void select(String selector, Map<Address, Function> selected) throws Exception {
        if (selector.startsWith("@")) {
            for (String raw :
                    Files.readAllLines(Path.of(selector.substring(1)), StandardCharsets.UTF_8)) {
                monitor.checkCancelled();
                String line = raw.replaceFirst("^\\ufeff", "").strip();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                if (line.startsWith("@")) {
                    throw new IllegalArgumentException("Nested selector files are unsupported");
                }
                select(line, selected);
            }
        } else if (selector.equals("*") || selector.startsWith("name:")) {
            Pattern pattern = selector.equals("*") ? null : Pattern.compile(selector.substring(5));
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (pattern == null || pattern.matcher(function.getName(true)).find()) {
                    selected.put(function.getEntryPoint(), function);
                }
            }
            for (Function function : currentProgram.getFunctionManager().getExternalFunctions()) {
                monitor.checkCancelled();
                if (pattern == null || pattern.matcher(function.getName(true)).find()) {
                    selected.put(function.getEntryPoint(), function);
                }
            }
        } else {
            Address at = AnalysisSupport.address(currentProgram, selector);
            Function function = currentProgram.getFunctionManager().getFunctionAt(at);
            if (function == null) {
                function = currentProgram.getFunctionManager().getFunctionContaining(at);
            }
            if (function != null) {
                selected.put(function.getEntryPoint(), function);
            }
        }
    }

    private List<Instruction> instructions(Function function, int instructionLimit)
            throws Exception {
        List<Instruction> rows = new ArrayList<>();
        for (Instruction instruction :
                currentProgram.getListing().getInstructions(function.getBody(), true)) {
            monitor.checkCancelled();
            rows.add(instruction);
            if (rows.size() > instructionLimit) {
                break;
            }
        }
        return rows;
    }

    private JsonArray facts(List<Instruction> instructions, int instructionLimit) throws Exception {
        JsonArray facts = new JsonArray();
        for (int index = 0; index < Math.min(instructions.size(), instructionLimit); index++) {
            monitor.checkCancelled();
            facts.add(AnalysisSupport.instruction(currentProgram, instructions.get(index), true));
        }
        return facts;
    }

    private JsonArray transfers(Instruction lastInstruction) throws Exception {
        JsonArray references = new JsonArray();
        for (Reference reference : lastInstruction.getReferencesFrom()) {
            monitor.checkCancelled();
            JsonArray slotReferences = new JsonArray();
            // Keep import-slot references as recorded
            for (Reference slotReference :
                    currentProgram
                            .getReferenceManager()
                            .getReferencesFrom(reference.getToAddress())) {
                monitor.checkCancelled();
                slotReferences.add(
                        AnalysisSupport.object(
                                "reference",
                                AnalysisSupport.reference(currentProgram, slotReference),
                                "destination",
                                ThunkSupport.entry(
                                        currentProgram, slotReference.getToAddress(), monitor)));
            }
            references.add(
                    AnalysisSupport.object(
                            "reference",
                            AnalysisSupport.reference(currentProgram, reference),
                            "destination",
                            ThunkSupport.entry(currentProgram, reference.getToAddress(), monitor),
                            "destinationReferences",
                            slotReferences));
        }
        return references;
    }

    private JsonObject wrapper(Function function, List<Instruction> body) throws Exception {
        boolean instructionCapReached = body.size() > maxInstructions;
        if (instructionCapReached) {
            truncated = true;
            instructionCaps++;
        }
        AddressSet decoded = new AddressSet();
        for (int index = 0; index < Math.min(body.size(), maxInstructions); index++) {
            decoded.add(body.get(index).getMinAddress(), body.get(index).getMaxAddress());
        }
        Instruction lastInstruction =
                body.isEmpty() || instructionCapReached ? null : body.get(body.size() - 1);
        boolean coverageComplete = AnalysisSupport.coverageComplete(function.getBody(), decoded);
        if (!coverageComplete) {
            truncated = true;
            coverageGaps++;
        }
        return AnalysisSupport.object(
                "entry",
                ThunkSupport.entry(currentProgram, function.getEntryPoint(), monitor),
                "instructions",
                facts(body, maxInstructions),
                "instructionCapReached",
                instructionCapReached,
                "decodedBodyCoverageComplete",
                coverageComplete,
                "terminalSelection",
                "Highest-address captured instruction; not a proof of a unique control-flow terminal",
                "terminalInstruction",
                lastInstruction == null ? null : lastInstruction.getAddress().toString(),
                "terminalJump",
                lastInstruction != null && lastInstruction.getFlowType().isJump(),
                "terminalComputed",
                lastInstruction != null && lastInstruction.getFlowType().isComputed(),
                "terminalReferences",
                lastInstruction == null ? new JsonArray() : transfers(lastInstruction),
                "preservation",
                "All captured pre-transfer instructions and p-code retained; no this/return/stack adjustment is collapsed");
    }

    private JsonObject chain(Function root) throws Exception {
        JsonArray links = new JsonArray();
        JsonArray wrappers = new JsonArray();
        Set<Address> visited = new HashSet<>();
        Function function = root;
        int hops = 0;
        String status;
        while (true) {
            monitor.checkCancelled();
            if (!visited.add(function.getEntryPoint())) {
                status = "cycle";
                cycles++;
                truncated = true;
                break;
            }
            if (!function.isThunk()) {
                status = function.isExternal() ? "external-terminal" : "non-thunk-terminal";
                break;
            }
            if (hops >= maxHops) {
                status = "hop-limit";
                truncated = true;
                hopCaps++;
                break;
            }
            wrappers.add(wrapper(function, instructions(function, maxInstructions)));
            Function next = function.getThunkedFunction(false);
            links.add(
                    AnalysisSupport.object(
                            "source",
                            ThunkSupport.entry(currentProgram, function.getEntryPoint(), monitor),
                            "target",
                            next == null
                                    ? null
                                    : ThunkSupport.entry(
                                            currentProgram, next.getEntryPoint(), monitor),
                            "basis",
                            "Function.getThunkedFunction(false)"));
            hops++;
            if (next == null) {
                status = "unresolved-thunk-metadata";
                unresolved++;
                truncated = true;
                break;
            }
            function = next;
        }
        return AnalysisSupport.object(
                "kind",
                "thunk",
                "root",
                ThunkSupport.entry(currentProgram, root.getEntryPoint(), monitor),
                "basis",
                "Ghidra thunk metadata",
                "links",
                links,
                "wrappers",
                wrappers,
                "hops",
                hops,
                "status",
                status,
                "terminal",
                ThunkSupport.entry(currentProgram, function.getEntryPoint(), monitor));
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Usage: InspectThunks OUTPUT [SELECTOR=*] [MAX_HOPS=16] [MAX_INSTRUCTIONS=256]");
        }
        maxHops = args.length > 2 ? Integer.parseInt(args[2]) : 16;
        maxInstructions = args.length > 3 ? Integer.parseInt(args[3]) : 256;
        if (maxHops < 1 || maxHops > 10000 || maxInstructions < 1 || maxInstructions > 1000000) {
            throw new IllegalArgumentException("MAX_HOPS 1..10000; MAX_INSTRUCTIONS 1..1000000");
        }
        truncated = false;
        unresolved = cycles = instructionCaps = hopCaps = coverageGaps = 0;
        Map<Address, Function> selected = new LinkedHashMap<>();
        select(args.length > 1 ? args[1] : "*", selected);
        if (selected.isEmpty()) {
            throw new IllegalArgumentException("No functions match selector");
        }
        long recognized = 0;
        long candidates = 0;
        long skipped = 0;
        long beyondCandidateScope = 0;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "InspectThunks")) {
            for (Function function : selected.values()) {
                monitor.checkCancelled();
                if (function.isThunk()) {
                    out.row(chain(function));
                    recognized++;
                    continue;
                }
                List<Instruction> body = instructions(function, 32);
                if (body.size() > 32) {
                    beyondCandidateScope++;
                    skipped++;
                    continue;
                }
                Instruction lastInstruction = body.isEmpty() ? null : body.get(body.size() - 1);
                if (lastInstruction == null
                        || !lastInstruction.getFlowType().isJump()
                        || lastInstruction.getFlowType().isConditional()
                        || lastInstruction.getFallThrough() != null) {
                    skipped++;
                    continue;
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "wrapper-candidate",
                                "basis",
                                "heuristic: <=32 listing instructions ending in unconditional direct/computed jump with no fallthrough",
                                "recognizedThunk",
                                false,
                                "wrapper",
                                wrapper(function, body),
                                "caveat",
                                "Possible candidate of interest"));
                candidates++;
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "scannedFunctions",
                            selected.size(),
                            "recognizedThunks",
                            recognized,
                            "heuristicCandidates",
                            candidates,
                            "skippedFunctions",
                            skipped,
                            "functionsBeyondCandidateInstructionScope",
                            beyondCandidateScope,
                            "candidateInstructionScope",
                            32,
                            "maxHops",
                            maxHops,
                            "maxInstructions",
                            maxInstructions,
                            "hopCaps",
                            hopCaps,
                            "instructionCaps",
                            instructionCaps,
                            "cycles",
                            cycles,
                            "unresolvedChains",
                            unresolved,
                            "wrappersWithCoverageGaps",
                            coverageGaps,
                            "complete",
                            !truncated,
                            "scope",
                            "not discovery of all thunks"));
        }
    }
}
