import com.google.gson.JsonObject;
import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

import java.nio.file.Path;

public class ExportInventory extends GhidraScript {
    @Override
    public void run() throws Exception {
        if (getScriptArgs().length != 1) {
            throw new IllegalArgumentException("Usage: ExportInventory.java OUTPUT.jsonl");
        }
        int blockCount = 0;
        int symbolCount = 0;
        int functionCount = 0;
        int thunkCount = 0;
        int errorBookmarkCount = 0;
        long initializedBytes = 0;
        long executableBytes = 0;
        long definedExecutableInstructionBytes = 0;
        long instructionsWithoutFunction = 0;
        long instructionsOutsideBody = 0;
        long unresolvedTransfers = 0;
        long overlappingInstructions = 0;
        AddressSet executableAddresses = new AddressSet();
        AddressSet decodedAddresses = new AddressSet();
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(
                        Path.of(getScriptArgs()[0]), currentProgram, "ExportInventory")) {
            var options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
            for (String name : options.getOptionNames()) {
                monitor.checkCancelled();
                output.row(
                        AnalysisSupport.object(
                                "kind",
                                "analysis-option",
                                "name",
                                name,
                                "value",
                                options.getValueAsString(name)));
            }
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                monitor.checkCancelled();
                JsonObject row =
                        AnalysisSupport.object(
                                "kind",
                                "memory-block",
                                "name",
                                block.getName(),
                                "start",
                                block.getStart().toString(),
                                "end",
                                block.getEnd().toString(),
                                "length",
                                block.getSize(),
                                "initialized",
                                block.isInitialized(),
                                "read",
                                block.isRead(),
                                "write",
                                block.isWrite(),
                                "execute",
                                block.isExecute(),
                                "overlay",
                                block.isOverlay(),
                                "type",
                                block.getType().toString(),
                                "source",
                                block.getSourceName(),
                                "sha256",
                                block.isInitialized()
                                        ? AnalysisSupport.hashRange(
                                                currentProgram,
                                                block.getStart(),
                                                block.getSize(),
                                                monitor)
                                        : null);
                output.row(row);
                blockCount++;
                if (block.isInitialized()) {
                    initializedBytes += block.getSize();
                    if (block.isExecute()) {
                        executableBytes += block.getSize();
                        executableAddresses.add(block.getStart(), block.getEnd());
                    }
                }
            }
            for (Symbol symbol : currentProgram.getSymbolTable().getAllSymbols(true)) {
                monitor.checkCancelled();
                if (symbol.isExternal() || symbol.isExternalEntryPoint()) {
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    symbol.isExternal() ? "external-symbol" : "export-symbol",
                                    "name",
                                    symbol.getName(true),
                                    "address",
                                    symbol.getAddress().toString(),
                                    "type",
                                    symbol.getSymbolType().toString(),
                                    "source",
                                    symbol.getSource().toString()));
                    symbolCount++;
                }
            }
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (!function.isExternal()) {
                    functionCount++;
                    if (function.isThunk()) {
                        thunkCount++;
                    }
                }
            }
            for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                MemoryBlock block = currentProgram.getMemory().getBlock(instruction.getAddress());
                if (block != null && block.isExecute() && block.isInitialized()) {
                    definedExecutableInstructionBytes += instruction.getLength();
                }
                AddressSet instructionBytes =
                        new AddressSet(instruction.getMinAddress(), instruction.getMaxAddress());
                AddressSet overlapAddresses = decodedAddresses.intersect(instructionBytes);
                if (!overlapAddresses.isEmpty()) {
                    overlappingInstructions++;
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "overlapping-instruction-definition",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "overlapRanges",
                                    AnalysisSupport.ranges(overlapAddresses)));
                }
                decodedAddresses.add(instructionBytes);
                Function owner =
                        currentProgram
                                .getFunctionManager()
                                .getFunctionContaining(instruction.getAddress());
                if (owner == null) {
                    instructionsWithoutFunction++;
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "instruction-without-function",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "length",
                                    instruction.getLength()));
                } else {
                    AddressSet outsideBody = instructionBytes.subtract(owner.getBody());
                    if (!outsideBody.isEmpty()) {
                        instructionsOutsideBody++;
                        output.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "instruction-outside-function-body",
                                        "address",
                                        instruction.getAddress().toString(),
                                        "function",
                                        owner.getEntryPoint().toString(),
                                        "outsideRanges",
                                        AnalysisSupport.ranges(outsideBody)));
                    }
                }
                var flowType = instruction.getFlowType();
                if ((flowType.isCall() || flowType.isJump())
                        && instruction.getFlows().length == 0) {
                    unresolvedTransfers++;
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "unresolved-transfer",
                                    "address",
                                    instruction.getAddress().toString(),
                                    "flowType",
                                    flowType.toString(),
                                    "computed",
                                    flowType.isComputed(),
                                    "function",
                                    owner == null ? null : owner.getEntryPoint().toString(),
                                    "meaning",
                                    "No concrete flow destination recorded by Ghidra; not proof of unreachable code"));
                }
            }
            AddressSet uncoveredAddresses = executableAddresses.subtract(decodedAddresses);
            long uncoveredRangeCount = 0;
            for (AddressRange range : uncoveredAddresses.getAddressRanges()) {
                monitor.checkCancelled();
                uncoveredRangeCount++;
                output.row(
                        AnalysisSupport.object(
                                "kind",
                                "executable-uncovered-range",
                                "start",
                                range.getMinAddress().toString(),
                                "end",
                                range.getMaxAddress().toString(),
                                "length",
                                range.getLength()));
            }
            var bookmarks =
                    currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
            while (bookmarks.hasNext()) {
                monitor.checkCancelled();
                Bookmark bookmark = bookmarks.next();
                errorBookmarkCount++;
                output.row(
                        AnalysisSupport.object(
                                "kind",
                                "analysis-error-bookmark",
                                "address",
                                bookmark.getAddress().toString(),
                                "category",
                                bookmark.getCategory(),
                                "comment",
                                bookmark.getComment()));
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "blockCount",
                            blockCount,
                            "symbolCount",
                            symbolCount,
                            "functionCount",
                            functionCount,
                            "thunkCount",
                            thunkCount,
                            "initializedBytes",
                            initializedBytes,
                            "executableInitializedBytes",
                            executableBytes,
                            "definedExecutableInstructionBytes",
                            definedExecutableInstructionBytes,
                            "decodedExecutableBytes",
                            executableAddresses.intersect(decodedAddresses).getNumAddresses(),
                            "uncoveredExecutableBytes",
                            uncoveredAddresses.getNumAddresses(),
                            "uncoveredExecutableRangeCount",
                            uncoveredRangeCount,
                            "instructionsWithoutFunction",
                            instructionsWithoutFunction,
                            "instructionsExtendingOutsideFunctionBody",
                            instructionsOutsideBody,
                            "unresolvedTransferCount",
                            unresolvedTransfers,
                            "overlappingInstructionDefinitionCount",
                            overlappingInstructions,
                            "overlapNote",
                            "Checks byte range overlap among instructions",
                            "errorBookmarkCount",
                            errorBookmarkCount,
                            "coverageNote",
                            "Executable sections can be fucky, do your job"));
        }
    }
}
