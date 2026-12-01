import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.nio.file.Path;
import java.util.regex.Pattern;

public class SearchProgram extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3 || args.length > 4) {
            throw new IllegalArgumentException(
                    "Usage: SearchProgram OUTPUT string|symbol|bytes|instruction|pcode QUERY [SELECTOR=*]");
        }
        String mode = args[1];
        String query = args[2];
        String selector = args.length == 4 ? args[3] : "*";
        if (!java.util.Arrays.asList("string", "symbol", "bytes", "instruction", "pcode")
                .contains(mode)) {
            throw new IllegalArgumentException("Unknown search mode: " + mode);
        }
        AddressSet selected = new AddressSet();
        if (selector.equals("*")) {
            selected.add(currentProgram.getMemory());
        } else {
            for (Function function : AnalysisSupport.functions(currentProgram, selector, monitor)) {
                selected.add(function.getBody());
            }
        }
        long matches = 0;
        long examined = 0;
        Pattern regex = mode.equals("bytes") ? null : Pattern.compile(query);
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "SearchProgram")) {
            if (mode.equals("bytes")) {
                String[] tokens = query.trim().split("\\s+");
                byte[] bytes = new byte[tokens.length];
                byte[] mask = new byte[tokens.length];
                for (int index = 0; index < tokens.length; index++) {
                    if (!tokens[index].matches("(?i)[0-9a-f?]{2}")) {
                        throw new IllegalArgumentException(
                                "Byte query requires hexadecimal byte pairs or ? wildcards");
                    }
                    for (int nibbleIndex = 0; nibbleIndex < 2; nibbleIndex++) {
                        if (tokens[index].charAt(nibbleIndex) != '?') {
                            int shift = (1 - nibbleIndex) * 4;
                            bytes[index] |=
                                    (byte)
                                            (Character.digit(tokens[index].charAt(nibbleIndex), 16)
                                                    << shift);
                            mask[index] |= (byte) (15 << shift);
                        }
                    }
                }
                for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                    monitor.checkCancelled();
                    if (!block.isInitialized()) {
                        continue;
                    }
                    AddressSet within =
                            selected.intersect(new AddressSet(block.getStart(), block.getEnd()));
                    for (AddressRange range : within) {
                        Address cursor = range.getMinAddress();
                        Address end = range.getMaxAddress();
                        examined += range.getLength();
                        while (cursor != null && end.subtract(cursor) + 1 >= bytes.length) {
                            monitor.checkCancelled();
                            Address found =
                                    currentProgram
                                            .getMemory()
                                            .findBytes(cursor, end, bytes, mask, true, monitor);
                            if (found == null) {
                                break;
                            }
                            if (end.subtract(found) + 1 < bytes.length) {
                                break;
                            }
                            byte[] actual = new byte[bytes.length];
                            if (currentProgram.getMemory().getBytes(found, actual)
                                    != actual.length) {
                                throw new IllegalStateException("Unreadable match at " + found);
                            }
                            StringBuilder matchedHex = new StringBuilder();
                            for (byte value : actual) {
                                matchedHex.append(String.format("%02x", value & 255));
                            }
                            out.row(
                                    AnalysisSupport.object(
                                            "kind",
                                            "match",
                                            "mode",
                                            mode,
                                            "address",
                                            found.toString(),
                                            "length",
                                            bytes.length,
                                            "bytes",
                                            matchedHex.toString()));
                            matches++;
                            cursor = found.next();
                        }
                    }
                }
            } else if (mode.equals("symbol")) {
                SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
                while (symbols.hasNext()) {
                    monitor.checkCancelled();
                    Symbol symbol = symbols.next();
                    if (!selector.equals("*") && !selected.contains(symbol.getAddress())) {
                        continue;
                    }
                    examined++;
                    if (regex.matcher(symbol.getName(true)).find()) {
                        matches++;
                        out.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "match",
                                        "mode",
                                        mode,
                                        "address",
                                        symbol.getAddress().toString(),
                                        "name",
                                        symbol.getName(true),
                                        "symbolType",
                                        symbol.getSymbolType().toString()));
                    }
                }
            } else if (mode.equals("string")) {
                DataIterator data = currentProgram.getListing().getDefinedData(selected, true);
                while (data.hasNext()) {
                    monitor.checkCancelled();
                    Data datum = data.next();
                    examined++;
                    if (!(datum.getValue() instanceof String)) {
                        continue;
                    }
                    String value = (String) datum.getValue();
                    if (regex.matcher(value).find()) {
                        matches++;
                        out.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "match",
                                        "mode",
                                        mode,
                                        "address",
                                        datum.getAddress().toString(),
                                        "value",
                                        value,
                                        "length",
                                        datum.getLength()));
                    }
                }
            } else {
                InstructionIterator instructions =
                        currentProgram.getListing().getInstructions(selected, true);
                while (instructions.hasNext()) {
                    monitor.checkCancelled();
                    Instruction instruction = instructions.next();
                    examined++;
                    if (mode.equals("instruction")) {
                        if (regex.matcher(instruction.toString()).find()) {
                            matches++;
                            out.row(
                                    AnalysisSupport.object(
                                            "kind",
                                            "match",
                                            "mode",
                                            mode,
                                            "facts",
                                            AnalysisSupport.instruction(
                                                    currentProgram, instruction, false)));
                        }
                    } else {
                        PcodeOp[] operations = instruction.getPcode();
                        for (int index = 0; index < operations.length; index++) {
                            if (regex.matcher(operations[index].toString()).find()) {
                                monitor.checkCancelled();
                                matches++;
                                out.row(
                                        AnalysisSupport.object(
                                                "kind",
                                                "match",
                                                "mode",
                                                mode,
                                                "address",
                                                instruction.getAddress().toString(),
                                                "opIndex",
                                                index,
                                                "pcode",
                                                operations[index].toString()));
                            }
                        }
                    }
                }
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "mode",
                            mode,
                            "query",
                            query,
                            "selector",
                            selector,
                            "matches",
                            matches,
                            "examined",
                            examined,
                            "examinedUnit",
                            mode.equals("bytes")
                                    ? "initialized-selected-bytes"
                                    : mode.equals("symbol")
                                            ? "symbols"
                                            : mode.equals("string")
                                                    ? "defined-data-units"
                                                    : "instructions",
                            "scope",
                            AnalysisSupport.ranges(selected),
                            "externalSymbolsIncluded",
                            mode.equals("symbol") && selector.equals("*"),
                            "stringScope",
                            mode.equals("string") ? "defined string data only" : null));
        }
    }
}
