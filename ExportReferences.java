import generaldiff.AnalysisSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.Reference;

import java.nio.file.Path;

public class ExportReferences extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException(
                    "Usage: ExportReferences.java OUTPUT.jsonl [SELECTOR=*]");
        }
        AddressSet sources = new AddressSet();
        if (args.length == 1 || args[1].equals("*")) {
            sources.add(currentProgram.getMemory());
        } else {
            for (var function : AnalysisSupport.functions(currentProgram, args[1], monitor)) {
                sources.add(function.getBody());
            }
        }
        long referenceCount = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportReferences")) {
            for (Address source :
                    currentProgram
                            .getReferenceManager()
                            .getReferenceSourceIterator(sources, true)) {
                monitor.checkCancelled();
                for (Reference reference :
                        currentProgram.getReferenceManager().getReferencesFrom(source)) {
                    output.row(AnalysisSupport.reference(currentProgram, reference));
                    referenceCount++;
                }
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "referenceCount",
                            referenceCount,
                            "scope",
                            "Logged references"));
        }
    }
}
