import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockReference;
import java.nio.file.Path;

public class ExportControlFlow extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException(
                    "Usage: ExportControlFlow.java OUTPUT.jsonl [SELECTOR=*]");
        }
        BasicBlockModel blockModel = new BasicBlockModel(currentProgram);
        long blockCount = 0;
        long edgeCount = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportControlFlow")) {
            for (var function :
                    AnalysisSupport.functions(
                            currentProgram, args.length == 2 ? args[1] : "*", monitor)) {
                var blocks = blockModel.getCodeBlocksContaining(function.getBody(), monitor);
                while (blocks.hasNext()) {
                    monitor.checkCancelled();
                    CodeBlock block = blocks.next();
                    output.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "block",
                                    "function",
                                    function.getEntryPoint().toString(),
                                    "address",
                                    block.getFirstStartAddress().toString(),
                                    "body",
                                    AnalysisSupport.ranges(block),
                                    "flowType",
                                    block.getFlowType().toString()));
                    blockCount++;
                    var destinations = block.getDestinations(monitor);
                    while (destinations.hasNext()) {
                        CodeBlockReference edge = destinations.next();
                        output.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "edge",
                                        "function",
                                        function.getEntryPoint().toString(),
                                        "fromBlock",
                                        block.getFirstStartAddress().toString(),
                                        "to",
                                        edge.getDestinationAddress().toString(),
                                        "type",
                                        edge.getFlowType().toString()));
                        edgeCount++;
                    }
                }
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "blockCount",
                            blockCount,
                            "edgeCount",
                            edgeCount,
                            "scope",
                            "Blocks intersecting selected function bodies; shared blocks may repeat, unresolved indirect targets remain unknown"));
        }
    }
}
