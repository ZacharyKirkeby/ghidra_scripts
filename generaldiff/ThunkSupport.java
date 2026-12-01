package generaldiff;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** Look up aliases at the exact entry. Thunk chains are followed one hop at a time elsewhere.
 * You haven't lived till youve gangstalked thunks across way too many files
 */
public final class ThunkSupport {
    private ThunkSupport() {}

    public static JsonObject external(ExternalLocation location) {
        if (location == null) {
            return null;
        }
        return AnalysisSupport.object(
                "library",
                location.getLibraryName(),
                "label",
                location.getLabel(),
                "originalImportedName",
                location.getOriginalImportedName(),
                "externalAddress",
                String.valueOf(location.getExternalSpaceAddress()),
                "loadedAddress",
                location.getAddress() == null ? null : location.getAddress().toString(),
                "source",
                location.getSource().toString());
    }

    public static JsonObject symbol(Program program, Symbol symbol) {
        return AnalysisSupport.object(
                "id",
                symbol.getID(),
                "name",
                symbol.getName(),
                "qualifiedName",
                symbol.getName(true),
                "address",
                symbol.getAddress().toString(),
                "source",
                symbol.getSource().toString(),
                "type",
                symbol.getSymbolType().toString(),
                "primary",
                symbol.isPrimary(),
                "external",
                symbol.isExternal(),
                "externalLocation",
                external(program.getExternalManager().getExternalLocation(symbol)));
    }

    public static JsonObject entry(Program program, Address address, TaskMonitor monitor)
            throws Exception {
        JsonArray aliases = new JsonArray();
        for (Symbol symbol : program.getSymbolTable().getSymbols(address)) {
            monitor.checkCancelled();
            aliases.add(symbol(program, symbol));
        }
        Function function = program.getFunctionManager().getFunctionAt(address);
        return AnalysisSupport.object(
                "address",
                address.toString(),
                "aliases",
                aliases,
                "function",
                function == null
                        ? null
                        : AnalysisSupport.object(
                                "name",
                                function.getName(true),
                                "entry",
                                function.getEntryPoint().toString(),
                                "external",
                                function.isExternal(),
                                "recognizedThunk",
                                function.isThunk(),
                                "signature",
                                function.getPrototypeString(true, true),
                                "body",
                                AnalysisSupport.ranges(function.getBody())));
    }
}
