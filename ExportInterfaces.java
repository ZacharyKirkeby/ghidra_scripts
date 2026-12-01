import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class ExportInterfaces extends GhidraScript {
    private com.google.gson.JsonObject storage(VariableStorage storage) {
        List<Object> pieces = new ArrayList<>();
        for (var piece : storage.getVarnodes()) {
            pieces.add(
                    AnalysisSupport.object(
                            "space",
                            piece.getAddress().getAddressSpace().getName(),
                            "offsetHex",
                            Long.toUnsignedString(piece.getOffset(), 16),
                            "size",
                            piece.getSize()));
        }
        return AnalysisSupport.object("text", storage.toString(), "varnodes", pieces);
    }

    private com.google.gson.JsonObject interfaceRow(Symbol symbol, String category)
            throws Exception {
        Function function = currentProgram.getFunctionManager().getFunctionAt(symbol.getAddress());
        List<Object> parameters = new ArrayList<>();
        if (function != null) {
            for (Parameter parameter : function.getParameters()) {
                monitor.checkCancelled();
                parameters.add(
                        AnalysisSupport.object(
                                "ordinal",
                                parameter.getOrdinal(),
                                "name",
                                parameter.getName(),
                                "type",
                                parameter.getDataType().getPathName(),
                                "length",
                                parameter.getLength(),
                                "storage",
                                storage(parameter.getVariableStorage())));
            }
        }
        return AnalysisSupport.object(
                "kind",
                "interface",
                "category",
                category,
                "identity",
                symbol.getName(true),
                "name",
                symbol.getName(true),
                "stableName",
                symbol.getSource() != SourceType.DEFAULT,
                "address",
                symbol.getAddress().toString(),
                "symbolType",
                symbol.getSymbolType().toString(),
                "symbolSource",
                symbol.getSource().toString(),
                "function",
                function != null,
                "signature",
                function == null ? null : function.getPrototypeString(true, true),
                "signatureSource",
                function == null ? null : function.getSignatureSource().toString(),
                "callingConvention",
                function == null ? null : function.getCallingConventionName(),
                "parameters",
                parameters,
                "returnType",
                function == null ? null : function.getReturnType().getPathName(),
                "varArgs",
                function != null && function.hasVarArgs(),
                "customStorage",
                function != null && function.hasCustomVariableStorage(),
                "returnStorage",
                function == null ? null : storage(function.getReturn().getVariableStorage()));
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: ExportInterfaces.java OUTPUT");
        }
        long interfaceCount = 0;
        long typeCount = 0;
        try (AnalysisSupport.Output output =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "ExportInterfaces")) {
            for (Symbol symbol : currentProgram.getSymbolTable().getAllSymbols(true)) {
                monitor.checkCancelled();
                if (symbol.isExternal()) {
                    output.row(interfaceRow(symbol, "import"));
                    interfaceCount++;
                }
                if (symbol.isExternalEntryPoint()) {
                    output.row(interfaceRow(symbol, "export"));
                    interfaceCount++;
                }
            }
            var iterator = currentProgram.getDataTypeManager().getAllDataTypes();
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                DataType type = iterator.next();
                if (!(type instanceof Composite
                        || type instanceof ghidra.program.model.data.Enum
                        || type instanceof TypeDef
                        || type instanceof FunctionDefinition)) {
                    continue;
                }
                String category =
                        type instanceof Structure
                                ? "structure"
                                : type instanceof Union
                                        ? "union"
                                        : type instanceof TypeDef
                                                ? "typedef"
                                                : type instanceof FunctionDefinition
                                                        ? "function-definition"
                                                        : "enum";
                List<Object> fields = new ArrayList<>();
                List<Object> values = new ArrayList<>();
                if (type instanceof Composite composite) {
                    for (DataTypeComponent component : composite.getDefinedComponents()) {
                        monitor.checkCancelled();
                        DataType memberType = component.getDataType();
                        BitFieldDataType bitField =
                                memberType instanceof BitFieldDataType
                                        ? (BitFieldDataType) memberType
                                        : null;
                        fields.add(
                                AnalysisSupport.object(
                                        "ordinal",
                                        component.getOrdinal(),
                                        "name",
                                        component.getFieldName(),
                                        "offset",
                                        component.getOffset(),
                                        "length",
                                        component.getLength(),
                                        "type",
                                        memberType.getPathName(),
                                        "bitField",
                                        component.isBitFieldComponent(),
                                        "bitOffset",
                                        bitField == null ? null : bitField.getBitOffset(),
                                        "bitSize",
                                        bitField == null ? null : bitField.getBitSize()));
                    }
                }
                if (type instanceof ghidra.program.model.data.Enum enumeration) {
                    for (String name : enumeration.getNames()) {
                        monitor.checkCancelled();
                        values.add(
                                AnalysisSupport.object(
                                        "name", name, "value", enumeration.getValue(name)));
                    }
                }
                var row =
                        AnalysisSupport.object(
                                "kind",
                                "type",
                                "path",
                                type.getPathName(),
                                "name",
                                type.getName(),
                                "stableName",
                                true,
                                "category",
                                category,
                                "length",
                                type.getLength(),
                                "alignment",
                                type.getAlignment(),
                                "fields",
                                fields,
                                "values",
                                values,
                                "baseType",
                                type instanceof TypeDef
                                        ? ((TypeDef) type).getBaseDataType().getPathName()
                                        : null,
                                "bitOffsetNote",
                                "Ghidra bit-field offsets depend on processor endianness and compiler data organization"); //idk pretty self explanatory
                if (type instanceof FunctionDefinition definition) {
                    List<Object> parameters = new ArrayList<>();
                    for (ParameterDefinition parameter : definition.getArguments()) {
                        monitor.checkCancelled();
                        parameters.add(
                                AnalysisSupport.object(
                                        "ordinal",
                                        parameter.getOrdinal(),
                                        "name",
                                        parameter.getName(),
                                        "type",
                                        parameter.getDataType().getPathName(),
                                        "length",
                                        parameter.getDataType().getLength()));
                    }
                    row.addProperty("signature", definition.getPrototypeString(true));
                    row.addProperty("callingConvention", definition.getCallingConventionName());
                    row.addProperty("returnType", definition.getReturnType().getPathName());
                    row.addProperty("varArgs", definition.hasVarArgs());
                    row.add("parameters", AnalysisSupport.JSON.toJsonTree(parameters));
                }
                output.row(row);
                typeCount++;
            }
            monitor.checkCancelled();
            output.finish(
                    AnalysisSupport.object(
                            "interfaceCount",
                            interfaceCount,
                            "typeCount",
                            typeCount,
                            "scopeNote",
                            "Recorded database symbols/signature"));
        }
    }
}
