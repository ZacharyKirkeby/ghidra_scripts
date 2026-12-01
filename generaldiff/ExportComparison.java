package generaldiff;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Compare data and interfaces */
public final class ExportComparison {
    private ExportComparison() {}

    private static final Gson JSON =
            new GsonBuilder().serializeNulls().disableHtmlEscaping().create();

    public static final class Export {
        public final JsonObject header, summary;
        public final List<JsonObject> records;

        private Export(
                JsonObject sourceHeader, List<JsonObject> sourceRecords, JsonObject sourceSummary) {
            header = sourceHeader.deepCopy();
            summary = sourceSummary.deepCopy();
            List<JsonObject> copy = new ArrayList<>();
            for (JsonObject record : sourceRecords) {
                copy.add(record.deepCopy());
            }
            records = Collections.unmodifiableList(copy);
        }
    }

    public static final class Result {
        public final JsonObject header, summary;
        public final List<JsonObject> records;

        private Result(
                JsonObject sourceHeader, List<JsonObject> sourceRecords, JsonObject sourceSummary) {
            header = sourceHeader;
            records = Collections.unmodifiableList(sourceRecords);
            summary = sourceSummary;
        }
    }

    public static Export read(Path path, String tool, BooleanSupplier cancelled)
            throws IOException {
        JsonObject sourceHeader = null, sourceSummary = null;
        List<JsonObject> rows = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            int lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                check(cancelled);
                lineNumber++;
                require(sourceSummary == null, "Trailing record after summary");
                JsonObject row;
                try {
                    row = JsonParser.parseString(line).getAsJsonObject();
                } catch (RuntimeException e) {
                    throw new IOException("Invalid JSON object at line " + lineNumber, e);
                }
                String kind = string(row, "kind");
                if (sourceHeader == null) {
                    require(kind.equals("header"), "First record must be header");
                    sourceHeader = row;
                } else if (kind.equals("summary")) {
                    sourceSummary = row;
                } else {
                    rows.add(row);
                }
            }
        }
        return validate(sourceHeader, rows, sourceSummary, tool);
    }

    public static Export validate(
            JsonObject sourceHeader, List<JsonObject> rows, JsonObject sourceSummary, String tool)
            throws IOException {
        require(sourceHeader != null && sourceSummary != null, "Missing header or summary");
        require(
                tool.equals("ExportData") || tool.equals("ExportInterfaces"),
                "Unsupported input tool");
        require(
                string(sourceHeader, "kind").equals("header")
                        && string(sourceHeader, "schema").equals("generaldiff/1")
                        && string(sourceHeader, "tool").equals(tool),
                "Wrong input provenance/schema/tool");
        require(
                string(sourceHeader, "normalization").equals("operand-references-v1"),
                "Unsupported normalization");
        JsonObject program = object(sourceHeader, "program");
        string(program, "language");
        string(program, "compiler");
        string(program, "imageBase");
        require(
                string(program, "sha256").matches("[0-9a-fA-F]{64}"),
                "Missing source executable SHA256");
        require(
                string(sourceSummary, "kind").equals("summary") && bool(sourceSummary, "complete"),
                "Incomplete export");
        int data = 0, interfaces = 0, types = 0;
        Set<String> addresses = new HashSet<>();
        for (JsonObject row : rows) {
            String kind = string(row, "kind");
            if (tool.equals("ExportData")) {
                require(kind.equals("data"), "Unexpected data record kind");
                data++;
                require(addresses.add(string(row, "address")), "Duplicate data address");
                long length = number(row, "length");
                require(length >= 0, "Negative data length");
                string(row, "type");
                string(row, "value");
                bool(row, "string");
                String hash = string(row, "bytesSha256"), preview = string(row, "previewHex");
                require(
                        hash.matches("[0-9a-f]{64}") && preview.matches("(?:[0-9a-f]{2})*"),
                        "Invalid data hash/preview");
                require(preview.length() / 2 <= length, "Preview exceeds length");
                require(
                        bool(row, "previewTruncated") == (preview.length() / 2 < length),
                        "Preview truncation mismatch");
                if (!bool(row, "previewTruncated")) {
                    require(
                            hash.equals(hexDigest(HexFormat.of().parseHex(preview))),
                            "Full preview hash mismatch");
                }
                // Older data exports without symbol metadata remain usable as unmatched evidence.
                if (row.has("stableName")) {
                    bool(row, "stableName");
                    if (bool(row, "stableName")) {
                        string(row, "symbol");
                    }
                }
                if (row.has("rva") && !row.get("rva").isJsonNull()) {
                    require(string(row, "rva").matches("[0-9a-fA-F]+"), "Invalid data RVA");
                }
            } else if (kind.equals("interface")) {
                interfaces++;
                string(row, "category");
                string(row, "name");
                string(row, "identity");
                bool(row, "stableName");
                string(row, "address");
                require(
                        Arrays.asList("import", "export").contains(string(row, "category")),
                        "Invalid interface category");
                bool(row, "function");
                if (bool(row, "function")) {
                    signature(row, true);
                    bool(row, "customStorage");
                    storage(object(row, "returnStorage"));
                }
            } else if (kind.equals("type")) {
                types++;
                string(row, "path");
                String category = string(row, "category");
                bool(row, "stableName");
                require(number(row, "length") >= -1, "Invalid type length");
                require(
                        Arrays.asList(
                                        "structure",
                                        "union",
                                        "enum",
                                        "typedef",
                                        "function-definition")
                                .contains(category),
                        "Invalid type category");
                require(number(row, "alignment") >= 1, "Invalid type alignment");
                if (category.equals("typedef")) {
                    string(row, "baseType");
                }
                if (category.equals("function-definition")) {
                    signature(row, false);
                }
                JsonArray fields = array(row, "fields");
                array(row, "values");
                for (JsonElement f : fields) {
                    require(f.isJsonObject(), "Invalid type field");
                    JsonObject field = f.getAsJsonObject();
                    require(number(field, "ordinal") >= 0, "Invalid field ordinal");
                    string(field, "type");
                    require(
                            number(field, "offset") >= 0 && number(field, "length") >= 0,
                            "Invalid field offset/length");
                    if (bool(field, "bitField")) {
                        require(
                                number(field, "bitOffset") >= 0 && number(field, "bitSize") >= 0,
                                "Invalid bit-field offset/size");
                    } else {
                        require(
                                field.has("bitOffset")
                                        && field.get("bitOffset").isJsonNull()
                                        && field.has("bitSize")
                                        && field.get("bitSize").isJsonNull(),
                                "Non-bit-field requires null bit metadata");
                    }
                }
                for (JsonElement v : array(row, "values")) {
                    require(v.isJsonObject(), "Invalid enum value");
                    string(v.getAsJsonObject(), "name");
                    number(v.getAsJsonObject(), "value");
                }
            } else {
                throw new IOException("Unexpected interface record kind: " + kind);
            }
        }
        if (tool.equals("ExportData")) {
            require(number(sourceSummary, "dataCount") == data, "dataCount mismatch");
            require(number(sourceSummary, "unreadableCount") == 0, "Unreadable data objects");
        } else {
            require(
                    number(sourceSummary, "interfaceCount") == interfaces
                            && number(sourceSummary, "typeCount") == types,
                    "Interface/type count mismatch");
        }
        return new Export(sourceHeader, rows, sourceSummary);
    }

    private static void signature(JsonObject row, boolean withStorage) throws IOException {
        string(row, "signature");
        string(row, "callingConvention");
        string(row, "returnType");
        bool(row, "varArgs");
        Set<Long> ordinals = new HashSet<>();
        for (JsonElement entry : array(row, "parameters")) {
            require(entry.isJsonObject(), "Invalid interface parameter");
            JsonObject parameter = entry.getAsJsonObject();
            long ordinal = number(parameter, "ordinal");
            require(
                    ordinal >= 0 && ordinals.add(ordinal) && number(parameter, "length") >= -1,
                    "Invalid parameter ordinal/length");
            string(parameter, "type");
            if (withStorage) {
                storage(object(parameter, "storage"));
            }
        }
    }

    private static void storage(JsonObject row) throws IOException {
        string(row, "text");
        for (JsonElement entry : array(row, "varnodes")) {
            require(entry.isJsonObject(), "Invalid storage varnode");
            JsonObject piece = entry.getAsJsonObject();
            string(piece, "space");
            require(
                    string(piece, "offsetHex").matches("[0-9a-fA-F]{1,16}")
                            && number(piece, "size") > 0,
                    "Invalid storage offset/size");
        }
    }

    public static Result compare(Export oldExport, Export newExport, BooleanSupplier cancelled)
            throws IOException {
        check(cancelled);
        String tool = string(oldExport.header, "tool");
        oldExport = validate(oldExport.header, oldExport.records, oldExport.summary, tool);
        newExport = validate(newExport.header, newExport.records, newExport.summary, tool);
        for (String key : Arrays.asList("language", "compiler")) {
            require(
                    string(object(oldExport.header, "program"), key)
                            .equals(string(object(newExport.header, "program"), key)),
                    "Incompatible " + key);
        }
        boolean[] usedOld = new boolean[oldExport.records.size()],
                usedNew = new boolean[newExport.records.size()];
        List<JsonObject> records = new ArrayList<>();
        Map<String, List<Integer>> oldNames = groups(oldExport.records, false),
                newNames = groups(newExport.records, false);
        int pairs = 0, candidates = 0, oldOnly = 0, newOnly = 0;
        for (Map.Entry<String, List<Integer>> entry : oldNames.entrySet()) {
            check(cancelled);
            List<Integer> newMatches = newNames.get(entry.getKey());
            if (entry.getValue().size() == 1 && newMatches != null && newMatches.size() == 1) {
                int i = entry.getValue().get(0), j = newMatches.get(0);
                usedOld[i] = true;
                usedNew[j] = true;
                pairs++;
                JsonObject oldRecord = oldExport.records.get(i),
                        newRecord = newExport.records.get(j);
                records.add(
                        obj(
                                "kind",
                                "pair",
                                "basis",
                                "unique-stable-identity",
                                "identityEstablished",
                                true,
                                "status",
                                projection(oldRecord).equals(projection(newRecord))
                                        ? "unchanged-evidence"
                                        : "changed-evidence",
                                "old",
                                oldRecord,
                                "new",
                                newRecord));
            }
        }
        if (tool.equals("ExportData")) {
            Map<String, List<Integer>> oldRva = groups(oldExport.records, true),
                    newRva = groups(newExport.records, true);
            for (Map.Entry<String, List<Integer>> entry : oldRva.entrySet()) {
                check(cancelled);
                List<Integer> newMatches = newRva.get(entry.getKey());
                if (entry.getValue().size() == 1 && newMatches != null && newMatches.size() == 1) {
                    int i = entry.getValue().get(0), j = newMatches.get(0);
                    if (!usedOld[i] && !usedNew[j]) {
                        candidates++;
                        records.add(
                                obj(
                                        "kind",
                                        "candidate",
                                        "basis",
                                        "same-rva",
                                        "identityEstablished",
                                        false,
                                        "consumesUnmatched",
                                        false,
                                        "old",
                                        oldExport.records.get(i),
                                        "new",
                                        newExport.records.get(j)));
                    }
                }
            }
        }
        for (int i = 0; i < usedOld.length; i++) {
            check(cancelled);
            if (!usedOld[i]) {
                oldOnly++;
                records.add(obj("kind", "old-only", "record", oldExport.records.get(i)));
            }
        }
        for (int i = 0; i < usedNew.length; i++) {
            check(cancelled);
            if (!usedNew[i]) {
                newOnly++;
                records.add(obj("kind", "new-only", "record", newExport.records.get(i)));
            }
        }
        return new Result(
                obj(
                        "kind",
                        "header",
                        "schema",
                        "generaldiff/1",
                        "tool",
                        tool.equals("ExportData") ? "CompareData" : "CompareInterfaces",
                        "oldSource",
                        oldExport.header,
                        "newSource",
                        newExport.header,
                        "caution",
                        "doesnt guarentee equivalence"),
                records,
                obj(
                        "kind",
                        "summary",
                        "complete",
                        true,
                        "pairCount",
                        pairs,
                        "candidateCount",
                        candidates,
                        "oldOnlyCount",
                        oldOnly,
                        "newOnlyCount",
                        newOnly));
    }

    private static Map<String, List<Integer>> groups(List<JsonObject> rows, boolean rva)
            throws IOException {
        Map<String, List<Integer>> result = new LinkedHashMap<>();
        for (int i = 0; i < rows.size(); i++) {
            JsonObject row = rows.get(i);
            String key = null, kind = string(row, "kind");
            if (rva) {
                if (row.has("rva") && !row.get("rva").isJsonNull()) {
                    key = new java.math.BigInteger(string(row, "rva"), 16).toString(16);
                }
            } else if (row.has("stableName") && bool(row, "stableName")) {
                if (kind.equals("data")) {
                    key = "data:" + string(row, "symbol");
                } else if (kind.equals("type")) {
                    key = "type:" + string(row, "path");
                } else {
                    key = "interface:" + string(row, "category") + ":" + string(row, "identity");
                }
            }
            if (key != null) {
                result.computeIfAbsent(key, k -> new ArrayList<>()).add(i);
            }
        }
        return result;
    }

    private static JsonObject projection(JsonObject row) {
        if (row.get("kind").getAsString().equals("data")) {
            return obj(
                    "type",
                    row.get("type"),
                    "length",
                    row.get("length"),
                    "string",
                    row.get("string"),
                    "value",
                    row.get("value"),
                    "bytesSha256",
                    row.get("bytesSha256"));
        }
        JsonObject copy = row.deepCopy();
        for (String key : Arrays.asList("address", "stableName", "symbolSource")) {
            copy.remove(key);
        }
        return copy;
    }

    /** Don't replace an input, and don't publish the output until it's finished. */
    public static void compareFiles(
            Path oldPath, Path newPath, Path output, String tool, BooleanSupplier cancelled)
            throws IOException {
        oldPath = oldPath.toAbsolutePath().normalize();
        newPath = newPath.toAbsolutePath().normalize();
        output = output.toAbsolutePath().normalize();
        require(
                !output.equals(oldPath)
                        && !output.equals(newPath)
                        && !(Files.exists(output)
                                && (Files.isSameFile(output, oldPath)
                                        || Files.isSameFile(output, newPath))),
                "Output must not overwrite input");
        Result result =
                compare(read(oldPath, tool, cancelled), read(newPath, tool, cancelled), cancelled);
        result.header.addProperty("oldInput", oldPath.toString());
        result.header.addProperty("newInput", newPath.toString());
        Files.createDirectories(output.getParent());
        Path temporary = Files.createTempFile(output.getParent(), ".export-comparison-", ".tmp");
        try {
            try (BufferedWriter writer =
                    Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
                writer.write(JSON.toJson(result.header));
                writer.newLine();
                for (JsonObject row : result.records) {
                    check(cancelled);
                    writer.write(JSON.toJson(row));
                    writer.newLine();
                }
                check(cancelled);
                writer.write(JSON.toJson(result.summary));
                writer.newLine();
            }
            check(cancelled);
            Files.move(
                    temporary,
                    output,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static String hexDigest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("Export comparison cancelled");
        }
    }

    private static void require(boolean condition, String message) throws IOException {
        if (!condition) {
            throw new IOException(message);
        }
    }

    private static String string(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(
                value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString(),
                "String required: " + key);
        return value.getAsString();
    }

    private static boolean bool(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(
                value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isBoolean(),
                "Boolean required: " + key);
        return value.getAsBoolean();
    }

    private static long number(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(
                value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber(),
                "Integer required: " + key);
        try {
            return value.getAsBigDecimal().longValueExact();
        } catch (RuntimeException exception) {
            throw new IOException("Integer required: " + key, exception);
        }
    }

    private static JsonObject object(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(value != null && value.isJsonObject(), "Object required: " + key);
        return value.getAsJsonObject();
    }

    private static JsonArray array(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(value != null && value.isJsonArray(), "Array required: " + key);
        return value.getAsJsonArray();
    }

    private static JsonObject obj(Object... values) {
        JsonObject row = new JsonObject();
        for (int i = 0; i < values.length; i += 2) {
            row.add((String) values[i], JSON.toJsonTree(values[i + 1]));
        }
        return row;
    }
}
