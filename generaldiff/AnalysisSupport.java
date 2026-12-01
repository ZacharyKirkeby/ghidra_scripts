package generaldiff;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Common output, selection, and instruction helpers */
// this is an unholy slapping together of repeat logic and whatnot into one horrible package
public final class AnalysisSupport {
    private AnalysisSupport() {}

    public static final Gson JSON =
            new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
    public static final String POLICY = "operand-references-v1";

    /** Equal byte counts can hide a missing range and an instruction spilling out of the body. */
    public static boolean coverageComplete(AddressSetView body, AddressSetView decoded) {
        return !body.isEmpty()
                && body.subtract(decoded).isEmpty()
                && decoded.subtract(body).isEmpty();
    }

    public static JsonObject object(Object... values) {
        if (values.length % 2 != 0) {
            throw new IllegalArgumentException("Expected key/value pairs");
        }
        JsonObject result = new JsonObject();
        for (int pairIndex = 0; pairIndex < values.length; pairIndex += 2) {
            result.add((String) values[pairIndex], JSON.toJsonTree(values[pairIndex + 1]));
        }
        return result;
    }

    public static JsonObject metadata(Program program, String tool) {
        return object(
                "kind",
                "header",
                "schema",
                "generaldiff/1",
                "normalization",
                POLICY,
                "tool",
                tool,
                "ghidraVersion",
                Application.getApplicationVersion(),
                "program",
                object(
                        "name",
                        program.getName(),
                        "sha256",
                        program.getExecutableSHA256(),
                        "sourcePath",
                        program.getExecutablePath(),
                        "format",
                        program.getExecutableFormat(),
                        "language",
                        program.getLanguageID().toString(),
                        "compiler",
                        program.getCompilerSpec().getCompilerSpecID().toString(),
                        "imageBase",
                        program.getImageBase().toString(),
                        "analysis",
                        "current Ghidra database state"));
    }

    public static final class Output implements AutoCloseable {
        private final Path target;
        private final Path temporary;
        private final BufferedWriter writer;
        private boolean finished;

        public Output(Path target, Program program, String tool) throws Exception {
            this.target = target.toAbsolutePath();
            Files.createDirectories(this.target.getParent());
            temporary = Files.createTempFile(this.target.getParent(), "generaldiff-", ".tmp");
            writer = Files.newBufferedWriter(temporary, StandardCharsets.UTF_8);
            row(metadata(program, tool));
        }

        public void row(JsonObject value) throws IOException {
            if (finished) {
                throw new IllegalStateException("Output already finished");
            }
            writer.write(JSON.toJson(value));
            writer.newLine();
        }

        public void finish(JsonObject summary) throws Exception {
            summary.addProperty("kind", "summary");
            if (!summary.has("complete")) {
                summary.addProperty("complete", true);
            }
            row(summary);
            writer.close();
            Files.move(
                    temporary,
                    target,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            finished = true;
        }

        @Override
        public void close() throws IOException {
            try {
                writer.close();
            } finally {
                if (!finished) {
                    Files.deleteIfExists(temporary);
                }
            }
        }
    }

    public static Address address(Program program, String value) {
        if (value.startsWith("rva:")) {
            String text = value.substring(4).replaceFirst("^0[xX]", "");
            long offset = Long.parseUnsignedLong(text, 16);
            if (offset < 0) {
                throw new IllegalArgumentException("RVA exceeds signed displacement range");
            }
            try {
                return program.getImageBase().addNoWrap(offset);
            } catch (AddressOverflowException error) {
                throw new IllegalArgumentException("RVA overflows image address space", error);
            }
        }
        String text = value.startsWith("addr:") ? value.substring(5) : value;
        Address result = program.getAddressFactory().getAddress(text.replaceFirst("^0[xX]", ""));
        if (result == null) {
            throw new IllegalArgumentException("Invalid Ghidra address: " + value);
        }
        return result;
    }

    public static List<Function> functions(Program program, String selector, TaskMonitor monitor)
            throws Exception {
        LinkedHashSet<Function> result = new LinkedHashSet<>();
        if (selector.startsWith("@")) {
            for (String raw :
                    Files.readAllLines(Path.of(selector.substring(1)), StandardCharsets.UTF_8)) {
                monitor.checkCancelled();
                String line = raw.replaceFirst("^\ufeff", "").strip();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                if (line.startsWith("@")) {
                    throw new IllegalArgumentException("Nested selector files are unsupported");
                }
                result.addAll(functions(program, line, monitor));
            }
        } else if (selector.equals("*") || selector.startsWith("name:")) {
            Pattern pattern = selector.equals("*") ? null : Pattern.compile(selector.substring(5));
            for (Function function : program.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (!function.isExternal()
                        && (pattern == null || pattern.matcher(function.getName(true)).find())) {
                    result.add(function);
                }
            }
        } else {
            Address address = address(program, selector);
            Function function = program.getFunctionManager().getFunctionContaining(address);
            if (function != null && !function.isExternal()) {
                result.add(function);
            }
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException("No internal functions match selector: " + selector);
        }
        return new ArrayList<>(result);
    }

    public static JsonArray ranges(AddressSetView body) {
        JsonArray result = new JsonArray();
        for (AddressRange range : body.getAddressRanges()) {
            result.add(
                    object(
                            "start",
                            range.getMinAddress().toString(),
                            "end",
                            range.getMaxAddress().toString(),
                            "length",
                            range.getLength()));
        }
        return result;
    }

    public static boolean stableName(Function function) {
        return function.getSymbol().getSource() != SourceType.DEFAULT
                && !function.getName().matches("(?:thunk_)?(?:FUN|LAB|SUB)_[0-9a-fA-F]+.*");
    }

    public static JsonObject functionInfo(Function function) {
        Function target = function.isThunk() ? function.getThunkedFunction(true) : null;
        return object(
                "name",
                function.getName(true),
                "address",
                function.getEntryPoint().toString(),
                "signature",
                function.getPrototypeString(true, true),
                "stableName",
                stableName(function),
                "symbolSource",
                function.getSymbol().getSource().toString(),
                "thunk",
                function.isThunk(),
                "thunkTarget",
                target == null ? null : target.getEntryPoint().toString(),
                "external",
                function.isExternal(),
                "body",
                ranges(function.getBody()));
    }

    private static List<String> objects(Object[] values) {
        List<String> result = new ArrayList<>();
        for (Object value : values) {
            result.add(String.valueOf(value));
        }
        return result;
    }

    public static JsonObject instruction(
            Program program, Instruction instruction, boolean includePcode) throws Exception {
        List<String> operations = new ArrayList<>();
        if (includePcode) {
            for (PcodeOp operation : instruction.getPcode()) {
                operations.add(operation.toString());
            }
        }
        List<JsonObject> references = new ArrayList<>();
        for (Reference reference : instruction.getReferencesFrom()) {
            references.add(reference(program, reference));
        }
        Address fallthrough = instruction.getFallThrough();
        return object(
                "kind",
                "instruction",
                "address",
                instruction.getAddress().toString(),
                "length",
                instruction.getLength(),
                "bytes",
                HexFormat.of().formatHex(instruction.getBytes()),
                "text",
                instruction.toString(),
                "flowType",
                instruction.getFlowType().toString(),
                "flowOverride",
                instruction.getFlowOverride().toString(),
                "fallthrough",
                fallthrough == null ? null : fallthrough.toString(),
                "inputs",
                objects(instruction.getInputObjects()),
                "results",
                objects(instruction.getResultObjects()),
                "references",
                references,
                "pcode",
                operations);
    }

    public static JsonObject reference(Program program, Reference reference) {
        Function source =
                program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
        Function target = program.getFunctionManager().getFunctionAt(reference.getToAddress());
        Symbol symbol = program.getSymbolTable().getPrimarySymbol(reference.getToAddress());
        return object(
                "kind",
                "reference",
                "from",
                reference.getFromAddress().toString(),
                "to",
                reference.getToAddress().toString(),
                "operand",
                reference.getOperandIndex(),
                "type",
                reference.getReferenceType().toString(),
                "sourceFunction",
                source == null ? null : source.getEntryPoint().toString(),
                "targetFunction",
                target == null ? null : target.getEntryPoint().toString(),
                "targetSymbol",
                symbol == null ? null : symbol.getName(true),
                "external",
                reference.isExternalReference());
    }

    public static String sha256(byte[] value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
        } catch (Exception impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    public static String hashRange(Program program, Address start, long size, TaskMonitor monitor)
            throws Exception {
        if (size < 0) {
            throw new IllegalArgumentException("Negative byte count");
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] chunk = new byte[65536];
        long bytesProcessed = 0;
        while (bytesProcessed < size) {
            monitor.checkCancelled();
            int count = (int) Math.min(chunk.length, size - bytesProcessed);
            int bytesRead =
                    program.getMemory().getBytes(start.addNoWrap(bytesProcessed), chunk, 0, count);
            if (bytesRead != count) {
                throw new IOException("Short memory read at " + start.addNoWrap(bytesProcessed));
            }
            digest.update(chunk, 0, count);
            bytesProcessed += count;
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    public static JsonObject data(Program program, Data data, int previewLimit, TaskMonitor monitor)
            throws Exception {
        if (previewLimit < 0) {
            throw new IllegalArgumentException("Negative preview length");
        }
        int count = Math.min(previewLimit, data.getLength());
        byte[] preview = new byte[count];
        int bytesRead = program.getMemory().getBytes(data.getAddress(), preview);
        if (bytesRead != count) {
            throw new IOException("Short data preview read at " + data.getAddress());
        }
        Object value = data.getValue();
        Symbol symbol = program.getSymbolTable().getPrimarySymbol(data.getAddress());
        boolean stable =
                symbol != null
                        && symbol.getSource() != SourceType.DEFAULT
                        && !symbol.getName().matches("(?:DAT|PTR|LAB|s|u)_[0-9a-fA-F]+.*");
        Address base = program.getImageBase();
        return object(
                "kind",
                "data",
                "address",
                data.getAddress().toString(),
                "length",
                data.getLength(),
                "symbol",
                symbol == null ? null : symbol.getName(true),
                "stableName",
                stable,
                "rva",
                data.getAddress().getAddressSpace().equals(base.getAddressSpace())
                        ? Long.toUnsignedString(data.getAddress().subtract(base), 16)
                        : null,
                "type",
                data.getDataType().getPathName(),
                "string",
                data.hasStringValue(),
                "value",
                data.hasStringValue() && value != null
                        ? value.toString()
                        : data.getDefaultValueRepresentation(),
                "bytesSha256",
                hashRange(program, data.getAddress(), data.getLength(), monitor),
                "previewHex",
                HexFormat.of().formatHex(preview),
                "previewTruncated",
                count < data.getLength());
    }

    public static final class Normalizer {
        private final Program program;
        private final TaskMonitor monitor;
        private final Map<String, Integer> nameCounts = new HashMap<>();
        private final Map<Address, String> targetCache = new HashMap<>();

        public Normalizer(Program program, TaskMonitor monitor) throws Exception {
            this.program = program;
            this.monitor = monitor;
            for (Function function : program.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                nameCounts.merge(function.getName(true), 1, Integer::sum);
            }
            for (Function function : program.getFunctionManager().getExternalFunctions()) {
                nameCounts.merge(function.getName(true), 1, Integer::sum);
            }
        }

        private String external(Address address) {
            Function function = program.getFunctionManager().getFunctionAt(address);
            if (function != null && function.isThunk()) {
                function = function.getThunkedFunction(true);
            }
            if (function != null && function.isExternal()) {
                return function.getName(true);
            }
            Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
            if (symbol != null && symbol.isExternal()) {
                return symbol.getName(true);
            }
            return null;
        }

        private String target(Address address) throws Exception {
            String cached = targetCache.get(address);
            if (cached != null) {
                return cached;
            }
            String name = external(address);
            if (name == null) {
                for (Reference reference :
                        program.getReferenceManager().getReferencesFrom(address)) {
                    if (reference.isExternalReference()) {
                        name = external(reference.getToAddress());
                        if (name != null) {
                            break;
                        }
                    }
                }
            }
            String result;
            Function callee = program.getFunctionManager().getFunctionAt(address);
            Data data = program.getListing().getDefinedDataAt(address);
            if (name != null) {
                result = "import[" + name + "]";
            } else if (callee != null
                    && stableName(callee)
                    && nameCounts.getOrDefault(callee.getName(true), 0) == 1) {
                result = "function[" + callee.getName(true) + "]";
            } else if (data != null && data.hasStringValue()) {
                result =
                        "string["
                                + data.getDataType().getName()
                                + ":"
                                + hashRange(program, address, data.getLength(), monitor)
                                + "]";
            } else {
                Address base = program.getImageBase();
                result =
                        address.getAddressSpace().equals(base.getAddressSpace())
                                        && program.getMemory().contains(address)
                                ? "image[0x"
                                        + Long.toUnsignedString(address.subtract(base), 16)
                                        + "]"
                                : "address[" + address.toString(true) + "]";
                Object value = data == null ? null : data.getValue();
                if (value instanceof Scalar || value instanceof Float || value instanceof Double) {
                    result +=
                            " data["
                                    + data.getDataType().getName()
                                    + ":"
                                    + data.getLength()
                                    + ":"
                                    + HexFormat.of().formatHex(data.getBytes())
                                    + "]";
                }
            }
            targetCache.put(address, result);
            return result;
        }

        public List<String> normalize(Function function) throws Exception {
            List<Instruction> instructions = new ArrayList<>();
            Map<Address, Integer> positions = new HashMap<>();
            for (Instruction instruction :
                    program.getListing().getInstructions(function.getBody(), true)) {
                monitor.checkCancelled();
                positions.put(instruction.getAddress(), instructions.size() + 1);
                instructions.add(instruction);
            }
            List<String> lines = new ArrayList<>();
            for (Instruction instruction : instructions) {
                monitor.checkCancelled();
                StringBuilder line = new StringBuilder(instruction.getMnemonicString());
                for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
                    line.append(operand == 0 ? " " : ", ");
                    List<Object> parts = instruction.getDefaultOperandRepresentationList(operand);
                    if (parts == null || parts.isEmpty()) {
                        line.append(instruction.getDefaultOperandRepresentation(operand));
                        continue;
                    }
                    for (Object part : parts) {
                        Address referenceAddress = part instanceof Address ? (Address) part : null;
                        // Mask a scalar only when this operand has a matching memory reference.
                        if (part instanceof Scalar scalar) {
                            for (Reference reference : instruction.getOperandReferences(operand)) {
                                Address destination = reference.getToAddress();
                                if (destination.isMemoryAddress()
                                        && scalar.getUnsignedValue() == destination.getOffset()) {
                                    referenceAddress = destination;
                                    break;
                                }
                            }
                        }
                        if (referenceAddress == null) {
                            line.append(part);
                        } else if (positions.containsKey(referenceAddress)) {
                            line.append("insn[")
                                    .append(positions.get(referenceAddress))
                                    .append("]");
                        } else {
                            line.append(target(referenceAddress));
                        }
                    }
                }
                if (instruction.getFlowOverride() != FlowOverride.NONE) {
                    line.append(" [flow:").append(instruction.getFlowOverride()).append("]");
                }
                {
                    Address fallthrough = instruction.getFallThrough();
                    line.append(
                                    instruction.isFallThroughOverridden()
                                            ? " [overridden-fallthrough:"
                                            : " [fallthrough:")
                            .append(
                                    fallthrough == null
                                            ? "none"
                                            : positions.containsKey(fallthrough)
                                                    ? "insn[" + positions.get(fallthrough) + "]"
                                                    : target(fallthrough))
                            .append("]");
                }
                lines.add(line.toString());
            }
            return lines;
        }
    }
}
