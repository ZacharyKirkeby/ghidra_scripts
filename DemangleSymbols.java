import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import generaldiff.AnalysisSupport;
import generaldiff.ThunkSupport;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.demangler.DemangledException;
import ghidra.app.util.demangler.DemangledFunction;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemangledThunk;
import ghidra.app.util.demangler.Demangler;
import ghidra.app.util.demangler.DemanglerOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.classfinder.ClassSearcher;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Identify demangler candidates */
public class DemangleSymbols extends GhidraScript {
    private long candidateCount, failures;

    private JsonObject candidate(
            String rawName, String nameBasis, Address contextAddress, Demangler demangler)
            throws Exception {
        monitor.checkCancelled();
        DemanglerOptions options = demangler.createDefaultOptions();
        options.setApplySignature(false);
        options.setApplyCallingConvention(false);
        options.setDoDisassembly(false);
        options.setDemangleOnlyKnownPatterns(true);
        JsonObject result =
                AnalysisSupport.object(
                        "rawName",
                        rawName,
                        "nameBasis",
                        nameBasis,
                        "demangler",
                        demangler.getClass().getName(),
                        "options",
                        options.toString(),
                        "programApplicable",
                        demangler.canDemangle(currentProgram));
        try {
            // Try every parser for foreign and imported aliases
            DemangledObject decoded =
                    demangler.demangle(
                            demangler.createMangledContext(
                                    rawName, options, currentProgram, contextAddress));
            if (decoded == null) {
                result.addProperty("status", "not-recognized");
            } else {
                candidateCount++;
                String signature = decoded.getSignature();
                boolean signatureContainsThunk =
                        signature != null && signature.toLowerCase(Locale.ROOT).contains("thunk");
                result.addProperty("status", "candidate");
                result.addProperty("resultClass", decoded.getClass().getName());
                result.addProperty("signature", signature);
                result.addProperty("rawDemangled", decoded.getRawDemangled());
                result.addProperty("originalDemangled", decoded.getOriginalDemangled());
                result.addProperty("name", decoded.getName());
                result.addProperty("namespace", decoded.getNamespaceString());
                result.addProperty("specialPrefix", decoded.getSpecialPrefix());
                result.addProperty("demanglerThunkFlag", decoded.isThunk());
                result.addProperty("demangledThunkObject", decoded instanceof DemangledThunk);
                result.addProperty("signatureContainsThunkLabel", signatureContainsThunk);
                result.addProperty("errorMessage", decoded.getErrorMessage());
                result.addProperty(
                        "thunkClassificationBasis",
                        decoded.isThunk() || decoded instanceof DemangledThunk
                                ? "demangler result metadata"
                                : signatureContainsThunk
                                        ? "demangled signature label only"
                                        : "none - could still be thunk");
                if (decoded.getErrorMessage() != null && !decoded.getErrorMessage().isBlank()) {
                    failures++;
                }
                if (decoded instanceof DemangledFunction function) {
                    result.add(
                            "functionComponents",
                            AnalysisSupport.object(
                                    "callingConvention",
                                    function.getCallingConvention(),
                                    "returnType",
                                    String.valueOf(function.getReturnType()),
                                    "parameters",
                                    function.getParameterString()));
                }
            }
        } catch (DemangledException | RuntimeException error) {
            failures++;
            result.addProperty("status", "demangler-error");
            result.addProperty("error", error.toString());
        }
        return result;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 3) {
            throw new IllegalArgumentException(
                    "Usage: DemangleSymbols OUTPUT [REGEX=.*] [MAX_SYMBOLS=100000] | OUTPUT --name RAW_MANGLED_NAME");
        }
        boolean providedName = args.length > 1 && args[1].equals("--name");
        if (providedName && (args.length != 3 || args[2].isBlank())) {
            throw new IllegalArgumentException(
                    "Usage: DemangleSymbols OUTPUT --name RAW_MANGLED_NAME");
        }
        Pattern regex = Pattern.compile(!providedName && args.length > 1 ? args[1] : ".*");
        int maxSymbols = !providedName && args.length > 2 ? Integer.parseInt(args[2]) : 100000;
        if (maxSymbols < 1) {
            throw new IllegalArgumentException("MAX_SYMBOLS must be positive");
        }
        List<Demangler> demanglers = ClassSearcher.getInstances(Demangler.class);
        if (demanglers.isEmpty()) {
            throw new IllegalStateException("No Ghidra demangler extensions available");
        }
        long scanned = 0;
        long selected = 0;
        candidateCount = failures = 0;
        boolean capped = false;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "DemangleSymbols")) {
            if (providedName) {
                JsonArray results = new JsonArray();
                for (Demangler demangler : demanglers) {
                    results.add(
                            candidate(
                                    args[2],
                                    "provided-name",
                                    currentProgram.getImageBase(),
                                    demangler));
                }
                monitor.checkCancelled();
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "provided-name",
                                "rawName",
                                args[2],
                                "candidates",
                                results,
                                "contextAddress",
                                currentProgram.getImageBase().toString(),
                                "contextBasis",
                                "Artificial parser context at program image base; no symbol or code location is claimed"));
                out.finish(
                        AnalysisSupport.object(
                                "mode",
                                "provided-name",
                                "providedNames",
                                1,
                                "candidateCount",
                                candidateCount,
                                "demanglerFailures",
                                failures,
                                "demanglerCount",
                                demanglers.size(),
                                "complete",
                                failures == 0,
                                "applied",
                                false,
                                "scope",
                                "Provided raw name only; parser candidates do not establish a symbol, address or ABI behavior"));
                return;
            }
            SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
            while (symbols.hasNext()) {
                monitor.checkCancelled();
                Symbol symbol = symbols.next();
                scanned++;
                ExternalLocation externalLocation =
                        currentProgram.getExternalManager().getExternalLocation(symbol);
                String importedName =
                        externalLocation == null
                                ? null
                                : externalLocation.getOriginalImportedName();
                if (!regex.matcher(symbol.getName(true)).find()
                        && (importedName == null || !regex.matcher(importedName).find())) {
                    continue;
                }
                if (selected >= maxSymbols) {
                    capped = true;
                    break;
                }
                selected++;
                JsonArray results = new JsonArray();
                Map<String, String> names = new LinkedHashMap<>();
                names.put(symbol.getName(), "symbol-name");
                if (importedName != null && !importedName.isBlank()) {
                    names.putIfAbsent(importedName, "original-imported-name");
                }
                for (var name : names.entrySet()) {
                    for (Demangler demangler : demanglers) {
                        results.add(
                                candidate(
                                        name.getKey(),
                                        name.getValue(),
                                        symbol.getAddress(),
                                        demangler));
                    }
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "symbol",
                                "original",
                                ThunkSupport.symbol(currentProgram, symbol),
                                "candidates",
                                results));
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "regex",
                            regex.pattern(),
                            "scannedSymbols",
                            scanned,
                            "selectedSymbols",
                            selected,
                            "candidateCount",
                            candidateCount,
                            "demanglerFailures",
                            failures,
                            "maxSymbols",
                            maxSymbols,
                            "symbolCapReached",
                            capped,
                            "complete",
                            !capped && failures == 0,
                            "applied",
                            false,
                            "demanglerCount",
                            demanglers.size(),
                            "scope",
                            "Current symbol table including dynamic/external symbols and original imported names. Parser candidates are evidence, not proven ABI semantics; no numeric adjustor decoding is invented"));
        }
    }
}
