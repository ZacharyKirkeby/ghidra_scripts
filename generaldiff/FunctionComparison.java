package generaldiff;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Compare function exports */
public final class FunctionComparison {
    private FunctionComparison() {}

    private static final Pattern RAW = Pattern.compile("^.+?: ([0-9a-f]+) (.*)$");
    private static final Pattern IMAGE = Pattern.compile("image\\[[^\\]]*\\]");
    private static final long MAX_PAIRS = 250000;

    public static final class Export {
        public final JsonObject header, summary;
        public final List<JsonObject> functions;

        private Export(
                JsonObject sourceHeader,
                List<JsonObject> sourceFunctions,
                JsonObject sourceSummary) {
            header = sourceHeader.deepCopy();
            summary = sourceSummary.deepCopy();
            List<JsonObject> copy = new ArrayList<>();
            for (JsonObject row : sourceFunctions) {
                copy.add(row.deepCopy());
            }
            functions = Collections.unmodifiableList(copy);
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

    public static Export read(Path path) throws IOException {
        return read(path, () -> false);
    }

    public static Export read(Path path, BooleanSupplier cancelled) throws IOException {
        JsonObject header = null, summary = null;
        List<JsonObject> rows = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            int number = 0;
            while ((line = reader.readLine()) != null) {
                checkCancelled(cancelled);
                number++;
                if (summary != null) {
                    throw new IOException("Trailing record after summary at line " + number);
                }
                if (line.trim().isEmpty()) {
                    throw new IOException("Blank record at line " + number);
                }
                JsonObject row;
                try {
                    row = JsonParser.parseString(line).getAsJsonObject();
                } catch (RuntimeException e) {
                    throw new IOException("Invalid JSON object at line " + number, e);
                }
                String kind = string(row, "kind");
                if (header == null) {
                    if (!kind.equals("header")) {
                        throw new IOException("First record must be header");
                    }
                    header = row;
                } else if (kind.equals("function")) {
                    rows.add(row);
                } else if (kind.equals("summary")) {
                    summary = row;
                } else {
                    throw new IOException("Unexpected record kind: " + kind);
                }
            }
        }
        return validate(header, rows, summary);
    }

    public static Export validate(JsonObject header, List<JsonObject> functions, JsonObject summary)
            throws IOException {
        if (header == null || summary == null) {
            throw new IOException("Missing header or final summary");
        }
        require(string(header, "kind").equals("header"), "Invalid header kind");
        require(string(header, "schema").equals("generaldiff/1"), "Unsupported schema");
        require(string(header, "tool").equals("ExportFunctions"), "Input is not ExportFunctions");
        require(
                string(header, "normalization").equals("operand-references-v1"),
                "Unsupported normalization");
        JsonObject program = objectField(header, "program");
        string(program, "language");
        string(program, "compiler");
        require(string(summary, "kind").equals("summary"), "Invalid summary kind");
        require(bool(summary, "complete"), "Incomplete export summary");
        require(
                number(summary, "functionCount") == functions.size(),
                "Summary functionCount mismatch");
        Set<String> addresses = new HashSet<>();
        for (JsonObject row : functions) {
            require(string(row, "kind").equals("function"), "Invalid function kind");
            string(row, "name");
            string(row, "signature");
            bool(row, "stableName");
            bool(row, "thunk");
            require(addresses.add(string(row, "address")), "Duplicate function address");
            bool(row, "coverageComplete");
            long count = number(row, "count"),
                    size = number(row, "bodySize"),
                    defined = number(row, "definedInstructionBytes");
            require(count >= 0 && size >= 0 && defined >= 0, "Invalid function coverage counts");
            List<String> normalized = strings(row, "normalized"), raw = strings(row, "raw");
            require(
                    count == normalized.size() && count == raw.size(),
                    "Instruction/raw count mismatch");
            require(
                    digest(normalized).equals(string(row, "normalizedSha256")),
                    "Normalized digest mismatch");
            List<String> hex = new ArrayList<>();
            long byteCount = 0;
            for (String entry : raw) {
                Matcher match = RAW.matcher(entry);
                require(match.matches(), "Malformed raw instruction entry");
                String bytes = match.group(1);
                require(bytes.length() % 2 == 0, "Odd raw byte hex length");
                hex.add(bytes);
                byteCount += bytes.length() / 2;
            }
            require(byteCount == defined, "Defined instruction byte count mismatch");
            require(digest(hex).equals(string(row, "rawSha256")), "Raw digest mismatch");
        }
        return new Export(header, functions, summary);
    }

    public static Result compare(Export oldExport, Export newExport) throws IOException {
        return compare(oldExport, newExport, () -> false);
    }

    public static Result compare(Export oldExport, Export newExport, BooleanSupplier cancelled)
            throws IOException {
        checkCancelled(cancelled);
        // Validate again because Gson objects are mutable, including objects exposed by Export.
        oldExport = validate(oldExport.header, oldExport.functions, oldExport.summary);
        newExport = validate(newExport.header, newExport.functions, newExport.summary);
        for (String key : Arrays.asList("schema", "normalization")) {
            require(
                    string(oldExport.header, key).equals(string(newExport.header, key)),
                    "Incompatible " + key);
        }
        for (String key : Arrays.asList("language", "compiler")) {
            require(
                    string(objectField(oldExport.header, "program"), key)
                            .equals(string(objectField(newExport.header, "program"), key)),
                    "Incompatible " + key);
        }
        List<JsonObject> oldFunctions = oldExport.functions, newFunctions = newExport.functions;
        boolean[] usedOld = new boolean[oldFunctions.size()],
                usedNew = new boolean[newFunctions.size()];
        List<JsonObject> records = new ArrayList<>();
        Map<String, List<Integer>> oldNames = groups(oldFunctions, usedOld, true),
                newNames = groups(newFunctions, usedNew, true);
        for (Map.Entry<String, List<Integer>> entry : oldNames.entrySet()) {
            List<Integer> newMatches = newNames.get(entry.getKey());
            if (entry.getValue().size() == 1 && newMatches != null && newMatches.size() == 1) {
                pair(
                        oldFunctions,
                        newFunctions,
                        usedOld,
                        usedNew,
                        entry.getValue().get(0),
                        newMatches.get(0),
                        "unique-stable-name",
                        records);
            }
        }
        checkCancelled(cancelled);
        Map<String, List<Integer>> oldExact = groups(oldFunctions, usedOld, false),
                newExact = groups(newFunctions, usedNew, false);
        for (Map.Entry<String, List<Integer>> entry : oldExact.entrySet()) {
            List<Integer> newMatches = newExact.get(entry.getKey());
            if (newMatches == null) {
                continue;
            }
            // Keep every duplicate
            int pairCount = Math.min(entry.getValue().size(), newMatches.size());
            for (int k = 0; k < pairCount; k++) {
                pair(
                        oldFunctions,
                        newFunctions,
                        usedOld,
                        usedNew,
                        entry.getValue().get(k),
                        newMatches.get(k),
                        "exact-normalized-body-multiplicity",
                        records);
            }
        }
        checkCancelled(cancelled);
        Map<String, List<Integer>> oldShapes = shapes(oldFunctions, usedOld),
                newShapes = shapes(newFunctions, usedNew);
        Set<String> candidateKeys = new HashSet<>();
        for (Map.Entry<String, List<Integer>> entry : oldShapes.entrySet()) {
            List<Integer> newMatches = newShapes.get(entry.getKey());
            if (entry.getValue().size() == 1 && newMatches != null && newMatches.size() == 1) {
                candidate(
                        oldFunctions,
                        newFunctions,
                        entry.getValue().get(0),
                        newMatches.get(0),
                        "unique-reference-masked-shape",
                        1.0,
                        records,
                        candidateKeys);
            }
        }
        List<Integer> remainingOld = remaining(usedOld), remainingNew = remaining(usedNew);
        long searchPairs = (long) remainingOld.size() * remainingNew.size();
        boolean candidateSearchSkipped = searchPairs > MAX_PAIRS;
        if (!candidateSearchSkipped && !remainingOld.isEmpty() && !remainingNew.isEmpty()) {
            double[] oldBest = new double[oldFunctions.size()],
                    oldSecond = new double[oldFunctions.size()],
                    newBest = new double[newFunctions.size()],
                    newSecond = new double[newFunctions.size()];
            int[] oldChoice = new int[oldFunctions.size()],
                    newChoice = new int[newFunctions.size()];
            Arrays.fill(oldChoice, -1);
            Arrays.fill(newChoice, -1);
            Map<Integer, Map<String, Integer>> oldBags = bags(oldFunctions, remainingOld),
                    newBags = bags(newFunctions, remainingNew);
            for (int i : remainingOld) {
                for (int j : remainingNew) {
                    checkCancelled(cancelled);
                    double score = overlap(oldBags.get(i), newBags.get(j));
                    if (score > oldBest[i]) {
                        oldSecond[i] = oldBest[i];
                        oldBest[i] = score;
                        oldChoice[i] = j;
                    } else {
                        oldSecond[i] = Math.max(oldSecond[i], score);
                    }
                    if (score > newBest[j]) {
                        newSecond[j] = newBest[j];
                        newBest[j] = score;
                        newChoice[j] = i;
                    } else {
                        newSecond[j] = Math.max(newSecond[j], score);
                    }
                }
            }
            for (int i : remainingOld) {
                int j = oldChoice[i];
                if (j >= 0
                        && newChoice[j] == i
                        && oldBest[i] >= .8
                        && oldBest[i] - oldSecond[i] >= .1 - 1e-12
                        && newBest[j] - newSecond[j] >= .1 - 1e-12) {
                    candidate(
                            oldFunctions,
                            newFunctions,
                            i,
                            j,
                            "mutual-best-instruction-bag",
                            oldBest[i],
                            records,
                            candidateKeys);
                }
            }
        }
        int oldOnly = 0, newOnly = 0, pairs = 0, candidates = 0, unchanged = 0;
        for (int i : remainingOld) {
            records.add(obj("kind", "old-only", "function", oldFunctions.get(i)));
            oldOnly++;
        }
        for (int j : remainingNew) {
            records.add(obj("kind", "new-only", "function", newFunctions.get(j)));
            newOnly++;
        }
        for (JsonObject row : records) {
            if (row.get("kind").getAsString().equals("pair")) {
                pairs++;
                if (row.get("status").getAsString().equals("unchanged-evidence")) {
                    unchanged++;
                }
            }
            if (row.get("kind").getAsString().equals("candidate")) {
                candidates++;
            }
        }
        JsonObject header =
                obj(
                        "kind",
                        "header",
                        "schema",
                        "generaldiff/1",
                        "tool",
                        "CompareFunctions",
                        "normalization",
                        "operand-references-v1",
                        "oldSource",
                        oldExport.header,
                        "newSource",
                        newExport.header,
                        "identityCaution",
                        "Exact normalized bodies are evidence, not proof of semantic equivalence; candidates never consume unmatched functions.");
        JsonObject summary =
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
                        newOnly,
                        "unchangedEvidenceCount",
                        unchanged,
                        "candidateSearchSkipped",
                        candidateSearchSkipped,
                        "remainingPairCount",
                        searchPairs,
                        "candidatePairLimit",
                        MAX_PAIRS);
        return new Result(header, records, summary);
    }

    private static Map<String, List<Integer>> groups(
            List<JsonObject> rows, boolean[] used, boolean names) throws IOException {
        Map<String, List<Integer>> out = new LinkedHashMap<>();
        for (int i = 0; i < rows.size(); i++) {
            JsonObject row = rows.get(i);
            if (used[i] || (names && !bool(row, "stableName"))) {
                continue;
            }
            String key =
                    names
                            ? string(row, "name")
                            : number(row, "count") + ":" + string(row, "normalizedSha256");
            if (!names && number(row, "count") == 0) {
                continue;
            }
            out.computeIfAbsent(key, ignored -> new ArrayList<>()).add(i);
        }
        return out;
    }

    private static Map<String, List<Integer>> shapes(List<JsonObject> rows, boolean[] used)
            throws IOException {
        Map<String, List<Integer>> out = new LinkedHashMap<>();
        for (int i = 0; i < rows.size(); i++) {
            if (used[i] || number(rows.get(i), "count") == 0) {
                continue;
            }
            String key = digest(mask(strings(rows.get(i), "normalized"), false));
            out.computeIfAbsent(key, ignored -> new ArrayList<>()).add(i);
        }
        return out;
    }

    private static List<Integer> remaining(boolean[] used) {
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < used.length; i++) {
            if (!used[i]) {
                out.add(i);
            }
        }
        return out;
    }

    private static List<String> mask(List<String> lines, boolean unresolvedOnly) {
        List<String> out = new ArrayList<>();
        Pattern address = Pattern.compile("address\\[[^\\]]*\\]");
        for (String line : lines) {
            String masked = address.matcher(line).replaceAll("address[?]");
            if (!unresolvedOnly) {
                masked = IMAGE.matcher(masked).replaceAll("image[?]");
            }
            out.add(masked);
        }
        return out;
    }

    private static boolean covered(JsonObject row) throws IOException {
        return bool(row, "coverageComplete")
                && number(row, "count") > 0
                && number(row, "bodySize") > 0
                && number(row, "definedInstructionBytes") == number(row, "bodySize");
    }

    private static void pair(
            List<JsonObject> oldFunctions,
            List<JsonObject> newFunctions,
            boolean[] usedOld,
            boolean[] usedNew,
            int i,
            int j,
            String basis,
            List<JsonObject> out)
            throws IOException {
        JsonObject oldFunction = oldFunctions.get(i), newFunction = newFunctions.get(j);
        List<String> before = strings(oldFunction, "normalized"),
                after = strings(newFunction, "normalized");
        boolean normalizedEqual = before.equals(after),
                rawEqual =
                        string(oldFunction, "rawSha256").equals(string(newFunction, "rawSha256"));
        boolean signatureChanged =
                !string(oldFunction, "signature").equals(string(newFunction, "signature"));
        boolean coverage = covered(oldFunction) && covered(newFunction);
        String status;
        if (!coverage) {
            status = "incomplete-coverage";
        } else if (!normalizedEqual && mask(before, true).equals(mask(after, true))) {
            status = "unresolved-reference-only-change";
        } else if (!normalizedEqual && mask(before, false).equals(mask(after, false))) {
            status = "reference-only-change";
        } else if (!normalizedEqual) {
            status = "normalized-operand-or-data-change";
        } else if (!rawEqual) {
            status = "raw-only-change";
        } else if (signatureChanged) {
            status = "analysis-signature-change";
        } else {
            status = "unchanged-evidence";
        }
        JsonObject row =
                obj(
                        "kind",
                        "pair",
                        "basis",
                        basis,
                        "identityEstablished",
                        basis.equals("unique-stable-name"),
                        "status",
                        status,
                        "normalizedChanged",
                        !normalizedEqual,
                        "rawChanged",
                        !rawEqual,
                        "analysisSignatureChanged",
                        signatureChanged,
                        "coverageComplete",
                        coverage,
                        "old",
                        oldFunction,
                        "new",
                        newFunction);
        if (!normalizedEqual || !rawEqual || signatureChanged || !coverage) {
            row.add("normalizedEvidence", span(before, after));
            row.add("rawEvidence", span(strings(oldFunction, "raw"), strings(newFunction, "raw")));
            row.add("instructionEdits", instructionEdits(oldFunction, newFunction));
        }
        usedOld[i] = true;
        usedNew[j] = true;
        out.add(row);
    }

    /** Trim equal ends and keep the whole changed middle. */
    private static JsonObject span(List<String> before, List<String> after) {
        int prefix = 0, suffix = 0;
        while (prefix < Math.min(before.size(), after.size())
                && before.get(prefix).equals(after.get(prefix))) {
            prefix++;
        }
        while (suffix < Math.min(before.size(), after.size()) - prefix
                && before.get(before.size() - 1 - suffix)
                        .equals(after.get(after.size() - 1 - suffix))) {
            suffix++;
        }
        return obj(
                "alignment",
                "coarse-exact-prefix-suffix",
                "equalPrefixCount",
                prefix,
                "equalSuffixCount",
                suffix,
                "beforeStartIndex",
                prefix,
                "afterStartIndex",
                prefix,
                "before",
                before.subList(prefix, before.size() - suffix),
                "after",
                after.subList(prefix, after.size() - suffix));
    }

    private static void candidate(
            List<JsonObject> oldFunctions,
            List<JsonObject> newFunctions,
            int i,
            int j,
            String basis,
            double score,
            List<JsonObject> out,
            Set<String> keys)
            throws IOException {
        if (!keys.add(i + ":" + j)) {
            return;
        }
        JsonObject evidence =
                obj(
                        "kind",
                        "candidate",
                        "basis",
                        basis,
                        "score",
                        score,
                        "identityEstablished",
                        false,
                        "consumesUnmatched",
                        false,
                        "old",
                        oldFunctions.get(i),
                        "new",
                        newFunctions.get(j),
                        "normalizedEvidence",
                        span(
                                strings(oldFunctions.get(i), "normalized"),
                                strings(newFunctions.get(j), "normalized")),
                        "rawEvidence",
                        span(
                                strings(oldFunctions.get(i), "raw"),
                                strings(newFunctions.get(j), "raw")));
        evidence.add(
                "instructionEdits", instructionEdits(oldFunctions.get(i), newFunctions.get(j)));
        out.add(evidence);
    }

    /** Align instructions within the cell limit; ignore raw address prefixes. */
    private static JsonObject instructionEdits(JsonObject oldFunction, JsonObject newFunction)
            throws IOException {
        List<String> oldInstructions = strings(oldFunction, "normalized"),
                newInstructions = strings(newFunction, "normalized");
        List<String> rawOld = strings(oldFunction, "raw"), rawNew = strings(newFunction, "raw");
        long cells = ((long) oldInstructions.size() + 1) * ((long) newInstructions.size() + 1);
        if (cells > 1000000) {
            return obj(
                    "alignment",
                    "coarse-fallback",
                    "reason",
                    "alignment-cell-limit",
                    "cellLimit",
                    1000000,
                    "requiredCells",
                    cells,
                    "normalized",
                    span(oldInstructions, newInstructions),
                    "raw",
                    span(rawOld, rawNew));
        }
        int[][] cost = new int[oldInstructions.size() + 1][newInstructions.size() + 1];
        for (int i = oldInstructions.size(); i >= 0; i--) {
            for (int j = newInstructions.size(); j >= 0; j--) {
                if (i == oldInstructions.size()) {
                    cost[i][j] = newInstructions.size() - j;
                } else if (j == newInstructions.size()) {
                    cost[i][j] = oldInstructions.size() - i;
                } else {
                    cost[i][j] =
                            Math.min(
                                    cost[i + 1][j + 1]
                                            + (oldInstructions.get(i).equals(newInstructions.get(j))
                                                    ? 0
                                                    : 1),
                                    Math.min(cost[i + 1][j] + 1, cost[i][j + 1] + 1));
                }
            }
        }
        List<JsonObject> edits = new ArrayList<>();
        int i = 0, j = 0;
        while (i < oldInstructions.size() || j < newInstructions.size()) {
            boolean diagonal =
                    i < oldInstructions.size()
                            && j < newInstructions.size()
                            && cost[i][j]
                                    == cost[i + 1][j + 1]
                                            + (oldInstructions.get(i).equals(newInstructions.get(j))
                                                    ? 0
                                                    : 1);
            if (diagonal) {
                if (!oldInstructions.get(i).equals(newInstructions.get(j))
                        || !rawBytes(rawOld.get(i)).equals(rawBytes(rawNew.get(j)))) {
                    boolean sameMnemonic =
                            oldInstructions
                                    .get(i)
                                    .split(" ", 2)[0]
                                    .equals(newInstructions.get(j).split(" ", 2)[0]);
                    edits.add(
                            obj(
                                    "operation",
                                    "replace",
                                    "oldIndex",
                                    i,
                                    "newIndex",
                                    j,
                                    "beforeRaw",
                                    rawOld.get(i),
                                    "afterRaw",
                                    rawNew.get(j),
                                    "beforeNormalized",
                                    oldInstructions.get(i),
                                    "afterNormalized",
                                    newInstructions.get(j),
                                    "observation",
                                    oldInstructions.get(i).equals(newInstructions.get(j))
                                            ? "raw-encoding-change"
                                            : sameMnemonic
                                                    ? "operand-or-bound-change"
                                                    : "instruction-text-change"));
                }
                i++;
                j++;
            } else if (i < oldInstructions.size() && cost[i][j] == cost[i + 1][j] + 1) {
                edits.add(
                        obj(
                                "operation",
                                "delete",
                                "oldIndex",
                                i,
                                "newIndex",
                                j,
                                "beforeRaw",
                                rawOld.get(i),
                                "afterRaw",
                                null,
                                "beforeNormalized",
                                oldInstructions.get(i),
                                "afterNormalized",
                                null));
                i++;
            } else {
                edits.add(
                        obj(
                                "operation",
                                "insert",
                                "oldIndex",
                                i,
                                "newIndex",
                                j,
                                "beforeRaw",
                                null,
                                "afterRaw",
                                rawNew.get(j),
                                "beforeNormalized",
                                null,
                                "afterNormalized",
                                newInstructions.get(j)));
                j++;
            }
        }
        return obj(
                "alignment",
                "exact-unit-cost-instruction-sequence",
                "indexBase",
                0,
                "cellLimit",
                1000000,
                "edits",
                edits,
                "caution",
                "Text and encoding observations");
    }

    private static String rawBytes(String line) {
        Matcher match = RAW.matcher(line);
        return match.matches() ? match.group(1) : line;
    }

    private static Map<Integer, Map<String, Integer>> bags(
            List<JsonObject> rows, List<Integer> indices) throws IOException {
        Map<Integer, Map<String, Integer>> out = new HashMap<>();
        for (int i : indices) {
            Map<String, Integer> bag = new HashMap<>();
            for (String line : mask(strings(rows.get(i), "normalized"), false)) {
                bag.put(line, bag.getOrDefault(line, 0) + 1);
            }
            out.put(i, bag);
        }
        return out;
    }

    private static double overlap(Map<String, Integer> oldBag, Map<String, Integer> newBag) {
        long oldTotal = 0, newTotal = 0, common = 0;
        for (int count : oldBag.values()) {
            oldTotal += count;
        }
        for (int count : newBag.values()) {
            newTotal += count;
        }
        for (Map.Entry<String, Integer> entry : oldBag.entrySet()) {
            common += Math.min(entry.getValue(), newBag.getOrDefault(entry.getKey(), 0));
        }
        return Math.max(oldTotal, newTotal) == 0
                ? 0
                : (double) common / Math.max(oldTotal, newTotal);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("Function comparison cancelled");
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
                "Missing/string required: " + key);
        return value.getAsString();
    }

    private static boolean bool(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(
                value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isBoolean(),
                "Missing/boolean required: " + key);
        return value.getAsBoolean();
    }

    private static long number(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(
                value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber(),
                "Missing/integer required: " + key);
        try {
            return value.getAsBigDecimal().longValueExact();
        } catch (ArithmeticException | NumberFormatException e) {
            throw new IOException("Integer required: " + key, e);
        }
    }

    private static JsonObject objectField(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(value != null && value.isJsonObject(), "Object required: " + key);
        return value.getAsJsonObject();
    }

    private static List<String> strings(JsonObject row, String key) throws IOException {
        JsonElement value = row.get(key);
        require(value != null && value.isJsonArray(), "Array required: " + key);
        List<String> out = new ArrayList<>();
        for (JsonElement entry : value.getAsJsonArray()) {
            require(
                    entry.isJsonPrimitive() && entry.getAsJsonPrimitive().isString(),
                    "String array required: " + key);
            out.add(entry.getAsString());
        }
        return out;
    }

    private static String digest(List<String> lines) {
        try {
            byte[] hash =
                    MessageDigest.getInstance("SHA-256")
                            .digest(String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte value : hash) {
                hex.append(String.format(Locale.ROOT, "%02x", value & 255));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static JsonObject obj(Object... pairs) {
        Gson gson = new Gson();
        JsonObject row = new JsonObject();
        for (int i = 0; i < pairs.length; i += 2) {
            row.add((String) pairs[i], gson.toJsonTree(pairs[i + 1]));
        }
        return row;
    }
}
