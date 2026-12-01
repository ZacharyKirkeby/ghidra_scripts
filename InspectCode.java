import generaldiff.AnalysisSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

import java.nio.file.Path;

public class InspectCode extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                    "Usage: InspectCode OUTPUT START END [--pcode] [--strict]");
        }
        boolean includePcode = false;
        boolean strict = false;
        for (int index = 3; index < args.length; index++) {
            if (args[index].equals("--pcode")) {
                includePcode = true;
            } else if (args[index].equals("--strict")) {
                strict = true;
            } else {
                throw new IllegalArgumentException("Unknown option: " + args[index]);
            }
        }
        Address start = AnalysisSupport.address(currentProgram, args[1]);
        Address end = AnalysisSupport.address(currentProgram, args[2]);
        if (!start.getAddressSpace().equals(end.getAddressSpace()) || start.compareTo(end) > 0) {
            throw new IllegalArgumentException("Range must be ordered within one address space");
        }
        long instructions = 0;
        long completeBytes = 0;
        long partialBytes = 0;
        long uncoveredBytes = 0;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "InspectCode")) {
            Address cursor = start;
            while (cursor != null && cursor.compareTo(end) <= 0) {
                monitor.checkCancelled();
                Instruction instruction =
                        currentProgram.getListing().getInstructionContaining(cursor);
                Address stop;
                String classification;
                if (instruction != null) {
                    stop =
                            instruction.getMaxAddress().compareTo(end) > 0
                                    ? end
                                    : instruction.getMaxAddress();
                    boolean completeInstruction =
                            cursor.equals(instruction.getMinAddress())
                                    && stop.equals(instruction.getMaxAddress());
                    classification =
                            completeInstruction ? "complete-instruction" : "partial-instruction";
                    long size = stop.subtract(cursor) + 1;
                    if (completeInstruction) {
                        completeBytes += size;
                    } else {
                        partialBytes += size;
                    }
                    instructions++;
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "instruction",
                                    "coverage",
                                    classification,
                                    "coveredStart",
                                    cursor.toString(),
                                    "coveredEnd",
                                    stop.toString(),
                                    "facts",
                                    AnalysisSupport.instruction(
                                            currentProgram, instruction, includePcode)));
                } else {
                    Instruction next = currentProgram.getListing().getInstructionAfter(cursor);
                    stop =
                            next != null
                                            && next.getMinAddress()
                                                    .getAddressSpace()
                                                    .equals(cursor.getAddressSpace())
                                            && next.getMinAddress().compareTo(end) <= 0
                                    ? next.getMinAddress().previous()
                                    : end;
                    classification = "uncovered";
                    uncoveredBytes += stop.subtract(cursor) + 1;
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "coverage",
                                    "coverage",
                                    classification,
                                    "start",
                                    cursor.toString(),
                                    "end",
                                    stop.toString()));
                }
                cursor = stop.equals(end) ? null : stop.next();
            }
            if (strict && (partialBytes > 0 || uncoveredBytes > 0)) {
                throw new IllegalStateException(
                        "Strict inspection rejected partial instructions or uncovered bytes");
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "instructions",
                            instructions,
                            "completeInstructionBytes",
                            completeBytes,
                            "partialInstructionBytes",
                            partialBytes,
                            "uncoveredBytes",
                            uncoveredBytes,
                            "coverageComplete",
                            partialBytes == 0 && uncoveredBytes == 0,
                            "start",
                            start.toString(),
                            "end",
                            end.toString()));
        }
    }
}
