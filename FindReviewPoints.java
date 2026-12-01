import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import generaldiff.AnalysisSupport;
import generaldiff.ReviewRules;
import generaldiff.ThunkSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class FindReviewPoints extends GhidraScript {
    private final Map<Address, List<JsonObject>> aliases = new LinkedHashMap<>();
    private final Map<Address, List<JsonObject>> targets = new LinkedHashMap<>();
    private final Set<Address> slots = new HashSet<>();
    private List<ReviewRules.Rule> rules;
    private long calls;
    private long references;
    private long transfers;
    private long indirect;
    private long cycles;
    private long caps;
    private long unresolved;
    private boolean annotate;

    private void alias(Address address, String raw, String basis) throws Exception {
        if (raw == null) {
            return;
        }
        for (ReviewRules.Match match : ReviewRules.match(rules, raw)) {
            monitor.checkCancelled();
            ReviewRules.Rule rule = match.rule();
            JsonObject row =
                    AnalysisSupport.object(
                            "ruleId",
                            rule.id(),
                            "priority",
                            rule.priority(),
                            "category",
                            rule.category(),
                            "hint",
                            rule.hint(),
                            "rawAlias",
                            raw,
                            "matchedName",
                            match.matchedName(),
                            "matchingBasis",
                            basis,
                            "normalization",
                            match.normalization(),
                            "matchedEntry",
                            address.toString());
            List<JsonObject> found = aliases.computeIfAbsent(address, key -> new ArrayList<>());
            if (!found.contains(row)) {
                found.add(row);
            }
        }
    }

    private List<Function> index() throws Exception {
        SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
        while (symbols.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = symbols.next();
            alias(symbol.getAddress(), symbol.getName(), "symbol-name");
            alias(symbol.getAddress(), symbol.getName(true), "qualified-symbol-name");
            ExternalLocation location =
                    currentProgram.getExternalManager().getExternalLocation(symbol);
            if (location != null) {
                alias(
                        symbol.getAddress(),
                        location.getOriginalImportedName(),
                        "original-imported-name");
                // That location's other address belongs to the external library. It can
                // overlap this image, so it must not become a local target or import slot
                // probably, i think
            }
        }
        Map<Address, Function> functions = new LinkedHashMap<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            functions.put(function.getEntryPoint(), function);
        }
        for (Function function : currentProgram.getFunctionManager().getExternalFunctions()) {
            monitor.checkCancelled();
            functions.put(function.getEntryPoint(), function);
        }
        for (Function function : functions.values()) {
            alias(function.getEntryPoint(), function.getName(), "function-name");
            alias(function.getEntryPoint(), function.getName(true), "qualified-function-name");
        }
        for (Map.Entry<Address, List<JsonObject>> entry : aliases.entrySet()) {
            List<JsonObject> matches = new ArrayList<>();
            for (JsonObject original : entry.getValue()) {
                JsonObject match = original.deepCopy();
                match.add("thunkChain", new JsonArray());
                match.addProperty("chainStatus", "exact-entry");
                matches.add(match);
            }
            targets.put(entry.getKey(), matches);
        }
        for (Function function : functions.values()) {
            monitor.checkCancelled();
            if (!function.isThunk()) {
                continue;
            }
            Address root = function.getEntryPoint();
            Function at = function;
            Set<Address> visited = new HashSet<>();
            JsonArray links = new JsonArray();
            List<JsonObject> matches = new ArrayList<>(targets.getOrDefault(root, List.of()));
            String status;
            int hops = 0;
            while (true) {
                monitor.checkCancelled();
                if (!visited.add(at.getEntryPoint())) {
                    status = "cycle";
                    cycles++;
                    break;
                }
                if (!at.isThunk()) {
                    status = "terminal";
                    break;
                }
                if (hops == 16) {
                    status = "hop-limit";
                    caps++;
                    break;
                }
                Function next = at.getThunkedFunction(false);
                links.add(
                        AnalysisSupport.object(
                                "from",
                                at.getEntryPoint().toString(),
                                "to",
                                next == null ? null : next.getEntryPoint().toString(),
                                "basis",
                                "Function.getThunkedFunction(false)"));
                hops++;
                if (next == null) {
                    status = "unresolved-thunk-metadata";
                    unresolved++;
                    break;
                }
                at = next;
                for (JsonObject alias : aliases.getOrDefault(at.getEntryPoint(), List.of())) {
                    JsonObject match = alias.deepCopy();
                    match.add("thunkChain", links.deepCopy());
                    matches.add(match);
                }
            }
            for (JsonObject match : matches) {
                match.addProperty("chainStatus", status);
                match.addProperty("chainComplete", status.equals("terminal"));
                match.add("recognizedChain", links.deepCopy());
            }
            if (!matches.isEmpty()) {
                targets.put(root, matches);
            }
        }
        // Import-slot identity comes from an external reference recorded at the slot.
        Map<Address, List<JsonObject>> imports = new LinkedHashMap<>();
        for (Address target : new ArrayList<>(targets.keySet())) {
            if (!target.isExternalAddress()) {
                continue;
            }
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target);
            while (refs.hasNext()) {
                monitor.checkCancelled();
                Reference ref = refs.next();
                Address slot = ref.getFromAddress();
                if (!slot.isMemoryAddress()
                        || currentProgram.getListing().getInstructionContaining(slot) != null
                        || !ref.isExternalReference()) {
                    continue;
                }
                List<JsonObject> matches = imports.computeIfAbsent(slot, key -> new ArrayList<>());
                for (JsonObject original : targets.get(target)) {
                    JsonObject match = original.deepCopy();
                    match.add(
                            "importSlotReference", AnalysisSupport.reference(currentProgram, ref));
                    matches.add(match);
                }
                slots.add(slot);
            }
        }
        for (Map.Entry<Address, List<JsonObject>> entry : imports.entrySet()) {
            targets.computeIfAbsent(entry.getKey(), key -> new ArrayList<>())
                    .addAll(entry.getValue());
        }
        return new ArrayList<>(functions.values());
    }

    private JsonObject caller(Address address) {
        Function function = currentProgram.getFunctionManager().getFunctionContaining(address);
        return function == null
                ? null
                : AnalysisSupport.object(
                        "entry",
                        function.getEntryPoint().toString(),
                        "name",
                        function.getName(true),
                        "recognizedThunk",
                        function.isThunk(),
                        "external",
                        function.isExternal());
    }

    private JsonArray matches(Reference reference) {
        JsonArray result = new JsonArray();
        for (JsonObject match : targets.getOrDefault(reference.getToAddress(), List.of())) {
            JsonObject copy = match.deepCopy();
            copy.addProperty("referencedTarget", reference.getToAddress().toString());
            copy.add("reference", AnalysisSupport.reference(currentProgram, reference));
            copy.addProperty("importSlotCandidate", slots.contains(reference.getToAddress()));
            result.add(copy);
        }
        return result;
    }

    private void mark(Instruction instruction, JsonArray matches) throws Exception {
        CodeUnit unit = instruction;
        Set<String> ids = new TreeSet<>();
        for (var match : matches) {
            ids.add(match.getAsJsonObject().get("ruleId").getAsString());
        }
        String comment = unit.getComment(CommentType.PRE);
        monitor.checkCancelled();
        unit.setComment(CommentType.PRE, ReviewRules.appendTags(comment, ids));
        String text = "Configured API review: " + String.join(", ", ids);
        Bookmark existing =
                currentProgram
                        .getBookmarkManager()
                        .getBookmark(
                                instruction.getAddress(), BookmarkType.NOTE, "General Diff Review");
        if (existing != null && existing.getComment() != null && !existing.getComment().isEmpty()) {
            List<String> notes = List.of(existing.getComment().split("\\R", -1));
            if (notes.contains(text)) {
                return;
            }
            text = existing.getComment() + "\n" + text;
        }
        currentProgram
                .getBookmarkManager()
                .setBookmark(
                        instruction.getAddress(), BookmarkType.NOTE, "General Diff Review", text);
    }

    private static boolean same(Path a, Path b) throws Exception {
        return a.toAbsolutePath().normalize().equals(b.toAbsolutePath().normalize())
                || (Files.exists(a) && Files.exists(b) && Files.isSameFile(a, b));
    }

    @Override
    public void run() throws Exception {
        aliases.clear();
        targets.clear();
        slots.clear();
        calls = references = transfers = indirect = cycles = caps = unresolved = 0;
        annotate = false;
        String[] args = getScriptArgs();
        if (args.length == 0) {
            throw new IllegalArgumentException(
                    "Usage: FindReviewPoints OUTPUT [SELECTOR=*] [RULES=defaults|FILE] [--annotate]");
        }
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].equals("--annotate")) {
                if (annotate) {
                    throw new IllegalArgumentException("Duplicate --annotate");
                }
                annotate = true;
            } else if (args[i].startsWith("--")) {
                throw new IllegalArgumentException("Unknown flag: " + args[i]);
            } else {
                positional.add(args[i]);
            }
        }
        if (positional.size() > 2) {
            throw new IllegalArgumentException("Too many positional arguments");
        }
        String selector = positional.isEmpty() ? "*" : positional.get(0);
        String ruleSpec = positional.size() < 2 ? "defaults" : positional.get(1);
        Path output = Path.of(args[0]);
        Path rulePath = ruleSpec.equals("defaults") ? null : Path.of(ruleSpec);
        if (rulePath != null && same(output, rulePath)) {
            throw new IllegalArgumentException("Output would replace rules input");
        }
        if (selector.startsWith("@") && same(output, Path.of(selector.substring(1)))) {
            throw new IllegalArgumentException("Output would replace selector input");
        }
        rules = rulePath == null ? ReviewRules.defaults() : ReviewRules.load(rulePath);
        JsonArray effectiveRules = new JsonArray();
        for (ReviewRules.Rule rule : rules) {
            effectiveRules.add(
                    AnalysisSupport.object(
                            "id",
                            rule.id(),
                            "priority",
                            rule.priority(),
                            "category",
                            rule.category(),
                            "hint",
                            rule.hint(),
                            "names",
                            rule.names(),
                            "pattern",
                            rule.pattern()));
        }
        String effectiveHash =
                AnalysisSupport.sha256(
                        AnalysisSupport.JSON
                                .toJson(effectiveRules)
                                .getBytes(StandardCharsets.UTF_8));
        String ruleHash =
                rulePath == null ? null : AnalysisSupport.sha256(Files.readAllBytes(rulePath));
        AddressSet scope = new AddressSet();
        if (selector.equals("*")) {
            scope.add(currentProgram.getMemory());
        } else {
            for (Function function : AnalysisSupport.functions(currentProgram, selector, monitor)) {
                scope.add(function.getBody());
            }
        }
        List<Function> functions = index();
        int transaction =
                annotate ? currentProgram.startTransaction("General Diff review annotations") : -1;
        boolean commit = false;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(output, currentProgram, "FindReviewPoints")) {
            out.row(
                    AnalysisSupport.object(
                            "kind",
                            "review-configuration",
                            "selector",
                            selector,
                            "rulesSource",
                            rulePath == null
                                    ? "defaults"
                                    : rulePath.toAbsolutePath().normalize().toString(),
                            "rulesSha256",
                            ruleHash,
                            "effectiveRulesSha256",
                            effectiveHash,
                            "effectiveRules",
                            effectiveRules,
                            "ruleCount",
                            rules.size(),
                            "annotate",
                            annotate,
                            "thunkHopLimit",
                            16,
                            "scope",
                            "Decoded instructions in selected function bodies; * includes unowned memory instructions",
                            "interpretation",
                            "Review candidates, not vulnerability findings. Recorded import-slot identity does not prove the runtime pointer value."));
            for (Map.Entry<Address, List<JsonObject>> entry : targets.entrySet()) {
                monitor.checkCancelled();
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "review-target",
                                "target",
                                ThunkSupport.entry(currentProgram, entry.getKey(), monitor),
                                "matches",
                                entry.getValue(),
                                "importSlotCandidate",
                                slots.contains(entry.getKey())));
            }
            for (Instruction instruction :
                    currentProgram.getListing().getInstructions(scope, true)) {
                monitor.checkCancelled();
                JsonArray callMatches = new JsonArray();
                JsonArray refMatches = new JsonArray();
                JsonArray transferMatches = new JsonArray();
                boolean provenCallTarget = false;
                for (Reference reference : instruction.getReferencesFrom()) {
                    monitor.checkCancelled();
                    boolean actualCallRef =
                            instruction.getFlowType().isCall()
                                    && reference.getReferenceType().isCall();
                    if (actualCallRef && !reference.getReferenceType().isComputed()) {
                        provenCallTarget = true;
                    }
                    if (!targets.containsKey(reference.getToAddress())) {
                        continue;
                    }
                    JsonArray matched = matches(reference);
                    if (instruction.getFlowType().isCall()
                            && (actualCallRef || slots.contains(reference.getToAddress()))) {
                        callMatches.addAll(matched);
                    } else if (instruction.getFlowType().isJump()
                            && (reference.getReferenceType().isJump()
                                    || slots.contains(reference.getToAddress()))) {
                        transferMatches.addAll(matched);
                    } else {
                        refMatches.addAll(matched);
                    }
                }
                if (!callMatches.isEmpty()) {
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "review-call",
                                    "callsite",
                                    instruction.getAddress().toString(),
                                    "caller",
                                    caller(instruction.getAddress()),
                                    "instruction",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "matches",
                                    callMatches,
                                    "runtimeTargetProven",
                                    false));
                    calls++;
                    if (annotate) {
                        mark(instruction, callMatches);
                    }
                }
                if (!refMatches.isEmpty()) {
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "review-reference",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "caller",
                                    caller(instruction.getAddress()),
                                    "instruction",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "matches",
                                    refMatches));
                    references++;
                }
                if (!transferMatches.isEmpty()) {
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "review-transfer",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "caller",
                                    caller(instruction.getAddress()),
                                    "instruction",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "relation",
                                    "Recorded jump to a review target; not a call or proven tail call",
                                    "matches",
                                    transferMatches));
                    transfers++;
                }
                if (instruction.getFlowType().isComputed()
                        && (instruction.getFlowType().isCall()
                                || instruction.getFlowType().isJump())
                        && !provenCallTarget) {
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "unresolved-indirect-transfer",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "caller",
                                    caller(instruction.getAddress()),
                                    "instruction",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "candidateMatches",
                                    callMatches,
                                    "reason",
                                    "Computed transfer target is not established by this scan"));
                    indirect++;
                }
            }
            for (Address target : targets.keySet()) {
                ReferenceIterator refs =
                        currentProgram.getReferenceManager().getReferencesTo(target);
                while (refs.hasNext()) {
                    monitor.checkCancelled();
                    Reference ref = refs.next();
                    if (!scope.contains(ref.getFromAddress())
                            || currentProgram
                                            .getListing()
                                            .getInstructionContaining(ref.getFromAddress())
                                    != null) {
                        continue;
                    }
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "review-reference",
                                    "address",
                                    ref.getFromAddress().toString(),
                                    "caller",
                                    caller(ref.getFromAddress()),
                                    "matches",
                                    matches(ref),
                                    "reference",
                                    AnalysisSupport.reference(currentProgram, ref)));
                    references++;
                }
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "scannedFunctions",
                            functions.size(),
                            "detectedTargets",
                            targets.size(),
                            "reviewCalls",
                            calls,
                            "reviewReferences",
                            references,
                            "reviewTransfers",
                            transfers,
                            "annotationsEnabled",
                            annotate,
                            "annotatedCallsites",
                            annotate ? calls : 0,
                            "unresolvedIndirectTransfers",
                            indirect,
                            "recognizedThunkCycles",
                            cycles,
                            "thunkHopCaps",
                            caps,
                            "unresolvedThunkChains",
                            unresolved,
                            "complete",
                            cycles == 0 && caps == 0 && unresolved == 0,
                            "coverage",
                            "Names and recognized thunk data"));
            
            commit = true;
        } finally {
            if (transaction != -1) {
                currentProgram.endTransaction(transaction, commit);
            }
        }
    }
}
