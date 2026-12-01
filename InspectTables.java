import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import generaldiff.AnalysisSupport;
import generaldiff.TableMath;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

public class InspectTables extends GhidraScript {
    private static final Set<String> LAYOUT =
            Set.of("start", "count", "entryBytes", "stride", "fieldOffset", "signed");

    private void keys(JsonObject object, Set<String> allowed) {
        for (String key : object.keySet()) {
            if (!allowed.contains(key)) {
                throw new IllegalArgumentException("Unknown table option: " + key);
            }
        }
    }

    private String text(JsonObject object, String key, String fallback) {
        return object.has(key) ? object.get(key).getAsString() : fallback;
    }

    private BigInteger number(JsonObject object, String key, String fallback) {
        return TableMath.integer(text(object, key, fallback));
    }

    private boolean flag(JsonObject object, String key, boolean fallback) {
        if (!object.has(key)) {
            return fallback;
        }
        JsonElement value = object.get(key);
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean()) {
            throw new IllegalArgumentException("Boolean required: " + key);
        }
        return value.getAsBoolean();
    }

    private class Layout {
        Address start;
        int count;
        int width;
        long stride;
        long fieldOffset;
        boolean signed;

        Layout(JsonObject specification, boolean signedDefault) throws Exception {
            start = AnalysisSupport.address(currentProgram, text(specification, "start", null));
            if (start.getAddressSpace().getAddressableUnitSize() != 1) {
                throw new IllegalArgumentException(
                        "Table calculations require byte-addressed memory");
            }
            count = number(specification, "count", "0").intValueExact();
            width =
                    number(
                                    specification,
                                    "entryBytes",
                                    Integer.toString(currentProgram.getDefaultPointerSize()))
                            .intValueExact();
            stride = number(specification, "stride", Integer.toString(width)).longValueExact();
            fieldOffset = number(specification, "fieldOffset", "0").longValueExact();
            signed = flag(specification, "signed", signedDefault);
            if (count < 1
                    || count > 100000
                    || width < 1
                    || width > 8
                    || stride < width
                    || fieldOffset < 0
                    || fieldOffset > stride - width) {
                throw new IllegalArgumentException(
                        "Count 1..100000, width 1..8, stride >= width, fieldOffset + width <= stride required");
            }
            start.addNoWrap(
                    Math.addExact(
                            TableMath.entryOffset(count - 1, stride, fieldOffset), width - 1));
        }

        Address entryAddress(int index) throws Exception {
            return start.addNoWrap(TableMath.entryOffset(index, stride, fieldOffset));
        }
    }

    private byte[] bytes(Address address, int width) throws Exception {
        byte[] bytes = new byte[width];
        if (currentProgram.getMemory().getBytes(address, bytes) != width) {
            throw new java.io.IOException("Short entry read at " + address);
        }
        return bytes;
    }

    private void references(JsonObject row, Address address) throws Exception {
        List<JsonObject> outgoing = new ArrayList<>();
        List<JsonObject> incoming = new ArrayList<>();
        for (Reference reference :
                currentProgram.getReferenceManager().getReferencesFrom(address)) {
            monitor.checkCancelled();
            outgoing.add(AnalysisSupport.reference(currentProgram, reference));
        }
        var iterator = currentProgram.getReferenceManager().getReferencesTo(address);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            incoming.add(AnalysisSupport.reference(currentProgram, iterator.next()));
        }
        row.add("references", AnalysisSupport.JSON.toJsonTree(outgoing));
        row.add("referencesToEntry", AnalysisSupport.JSON.toJsonTree(incoming));
    }

    private void targetFacts(JsonObject row, Address target) {
        Function entryFunction = currentProgram.getFunctionManager().getFunctionAt(target);
        Function containingFunction =
                currentProgram.getFunctionManager().getFunctionContaining(target);
        Data data = currentProgram.getListing().getDefinedDataContaining(target);
        row.addProperty("target", target.toString());
        row.addProperty(
                "targetClassification",
                entryFunction != null
                        ? "function-entry"
                        : containingFunction != null
                                ? "function-interior"
                                : data != null
                                        ? "defined-data"
                                        : currentProgram.getMemory().contains(target)
                                                ? "mapped-other"
                                                : "unmapped");
        row.addProperty(
                "functionEntry",
                entryFunction != null
                        ? entryFunction.getEntryPoint().toString()
                        : containingFunction == null
                                ? null
                                : containingFunction.getEntryPoint().toString());
        row.addProperty("dataAddress", data == null ? null : data.getAddress().toString());
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException(
                    "Usage: InspectTables OUTPUT START COUNT [ENTRY_BYTES] [absolute|relative] OR OUTPUT --spec SPEC.json");
        }
        JsonObject spec;
        Path source = null;
        if (args[1].equals("--spec")) {
            if (args.length != 3) {
                throw new IllegalArgumentException(
                        "Specification mode requires exactly OUTPUT --spec SPEC.json");
            }
            source = Path.of(args[2]).toAbsolutePath().normalize();
            Path output = Path.of(args[0]).toAbsolutePath().normalize();
            if (output.equals(source)
                    || (Files.exists(output) && Files.isSameFile(output, source))) {
                throw new IllegalArgumentException("Output must not overwrite specification");
            }
            spec =
                    JsonParser.parseString(Files.readString(source, StandardCharsets.UTF_8))
                            .getAsJsonObject();
        } else {
            if (args.length > 5) {
                throw new IllegalArgumentException("Too many positional arguments");
            }
            String mode = args.length > 4 ? args[4] : "absolute";
            if (!Set.of("absolute", "relative").contains(mode)) {
                throw new IllegalArgumentException(
                        "Legacy mode must be absolute or relative; use --spec for other bases");
            }
            spec =
                    AnalysisSupport.object(
                            "start",
                            args[1],
                            "count",
                            args[2],
                            "entryBytes",
                            args.length > 3
                                    ? args[3]
                                    : Integer.toString(currentProgram.getDefaultPointerSize()),
                            "mode",
                            mode);
            if (mode.equals("relative")) {
                spec.addProperty("base", "entry");
            }
        }
        Set<String> options = new HashSet<>(LAYOUT);
        options.addAll(
                Set.of(
                        "mode",
                        "base",
                        "scale",
                        "addend",
                        "firstCase",
                        "indexTable",
                        "sha256",
                        "language"));
        keys(spec, options);
        if (spec.has("sha256")
                && !text(spec, "sha256", "")
                        .equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
            throw new IllegalArgumentException("Source SHA256 mismatch");
        }
        if (spec.has("language")
                && !text(spec, "language", "").equals(currentProgram.getLanguageID().toString())) {
            throw new IllegalArgumentException("Language mismatch");
        }
        String mode = text(spec, "mode", "absolute");
        if (!Set.of("absolute", "relative", "rva").contains(mode)) {
            throw new IllegalArgumentException("Mode must be absolute, relative or rva");
        }
        if (!mode.equals("relative") && spec.has("base")) {
            throw new IllegalArgumentException("Explicit base applies only to relative mode");
        }
        Layout table = new Layout(spec, mode.equals("relative"));
        String baseRule = text(spec, "base", "table");
        BigInteger scale = number(spec, "scale", "1");
        BigInteger addend = number(spec, "addend", "0");
        BigInteger firstCase = number(spec, "firstCase", "0");
        Layout index = null;
        if (spec.has("indexTable")) {
            JsonObject definition = spec.getAsJsonObject("indexTable");
            keys(definition, LAYOUT);
            index = new Layout(definition, false);
        }
        boolean bigEndian = currentProgram.getLanguage().isBigEndian();
        long errors = 0;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "InspectTables")) {
            out.row(
                    AnalysisSupport.object(
                            "kind",
                            "table-request",
                            "start",
                            table.start.toString(),
                            "count",
                            table.count,
                            "entryBytes",
                            table.width,
                            "mode",
                            mode,
                            "endian",
                            bigEndian ? "big" : "little",
                            "specification",
                            spec,
                            "specificationPath",
                            source == null ? null : source.toString(),
                            "formula",
                            "target = base + decodedEntry * scale + addend; case = firstCase + logicalIndex",
                            "interpretation",
                            "Caller-supplied layout/arithmetic; calculated entries do not prove a recovered switch, table bound or reachable case"));
            JsonObject[] entries = new JsonObject[table.count];
            for (int entryIndex = 0; entryIndex < table.count; entryIndex++) {
                monitor.checkCancelled();
                Address entryAddress = table.entryAddress(entryIndex);
                JsonObject row =
                        AnalysisSupport.object(
                                "kind",
                                "table-entry",
                                "index",
                                entryIndex,
                                "address",
                                entryAddress.toString());
                entries[entryIndex] = row;
                if (index == null) {
                    row.addProperty(
                            "caseValue", firstCase.add(BigInteger.valueOf(entryIndex)).toString());
                }
                references(row, entryAddress);
                boolean entryRead = false;
                try {
                    byte[] raw = bytes(entryAddress, table.width);
                    entryRead = true;
                    BigInteger unsignedValue = TableMath.decode(raw, bigEndian, false);
                    BigInteger signed = TableMath.decode(raw, bigEndian, true);
                    BigInteger decoded = table.signed ? signed : unsignedValue;
                    row.addProperty("rawHex", HexFormat.of().formatHex(raw));
                    row.addProperty("unsignedValue", unsignedValue.toString());
                    row.addProperty("signedValue", signed.toString());
                    Address base = null;
                    if (mode.equals("rva")) {
                        base = currentProgram.getImageBase();
                    } else if (mode.equals("relative")) {
                        base =
                                switch (baseRule) {
                                    case "entry" -> entryAddress;
                                    case "next-entry" -> entryAddress.addNoWrap(table.stride);
                                    case "field-end" -> entryAddress.addNoWrap(table.width);
                                    case "table" -> table.start;
                                    case "image" -> currentProgram.getImageBase();
                                    default -> AnalysisSupport.address(currentProgram, baseRule);
                                };
                    }
                    AddressSpace space =
                            base == null ? entryAddress.getAddressSpace() : base.getAddressSpace();
                    if (space.getAddressableUnitSize() != 1) {
                        throw new IllegalArgumentException(
                                "Target calculation requires byte-addressed memory");
                    }
                    BigInteger baseValue =
                            base == null
                                    ? BigInteger.ZERO
                                    : new BigInteger(Long.toUnsignedString(base.getOffset()));
                    BigInteger calculated =
                            TableMath.resolve(baseValue, decoded, scale, addend, space.getSize());
                    row.add(
                            "calculation",
                            AnalysisSupport.object(
                                    "base",
                                    base == null ? "0" : base.toString(),
                                    "decoded",
                                    decoded.toString(),
                                    "signed",
                                    table.signed,
                                    "scale",
                                    scale.toString(),
                                    "addend",
                                    addend.toString(),
                                    "targetHex",
                                    calculated.toString(16),
                                    "addressBits",
                                    space.getSize(),
                                    "overflowPolicy",
                                    "reject; never wrap"));
                    targetFacts(row, space.getAddress(calculated.longValue()));
                    row.addProperty("readable", true);
                } catch (ghidra.program.model.mem.MemoryAccessException
                        | java.io.IOException
                        | AddressOverflowException
                        | AddressOutOfBoundsException
                        | IllegalArgumentException
                        | ArithmeticException error) {
                    row.addProperty("readable", entryRead);
                    row.addProperty("error", error.toString());
                    row.addProperty(
                            "targetClassification",
                            entryRead ? "invalid-calculation" : "unreadable");
                    errors++;
                }
                out.row(row);
            }
            if (index != null) {
                for (int entryIndex = 0; entryIndex < index.count; entryIndex++) {
                    monitor.checkCancelled();
                    Address entryAddress = index.entryAddress(entryIndex);
                    JsonObject row =
                            AnalysisSupport.object(
                                    "kind",
                                    "index-mapping",
                                    "index",
                                    entryIndex,
                                    "caseValue",
                                    firstCase.add(BigInteger.valueOf(entryIndex)).toString(),
                                    "address",
                                    entryAddress.toString());
                    try {
                        byte[] raw = bytes(entryAddress, index.width);
                        BigInteger value = TableMath.decode(raw, bigEndian, index.signed);
                        row.addProperty("rawHex", HexFormat.of().formatHex(raw));
                        row.addProperty("indexValue", value.toString());
                        int selectedIndex = TableMath.index(value, table.count);
                        JsonObject entry = entries[selectedIndex];
                        row.addProperty("targetEntryIndex", selectedIndex);
                        row.addProperty(
                                "targetEntryAddress", table.entryAddress(selectedIndex).toString());
                        if (entry.has("error")) {
                            throw new IllegalArgumentException(
                                    "Selected target entry has an error");
                        }
                        row.add("target", entry.get("target"));
                        row.addProperty("resolved", true);
                    } catch (ghidra.program.model.mem.MemoryAccessException
                            | java.io.IOException
                            | IllegalArgumentException
                            | ArithmeticException error) {
                        row.addProperty("resolved", false);
                        row.addProperty("error", error.toString());
                        errors++;
                    }
                    out.row(row);
                }
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "entryCount",
                            table.count,
                            "indexMappingCount",
                            index == null ? 0 : index.count,
                            "errorCount",
                            errors,
                            "complete",
                            errors == 0));
        }
    }
}
