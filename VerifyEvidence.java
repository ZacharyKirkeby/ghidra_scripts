import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import generaldiff.AnalysisSupport;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;

/**
 * Verify bytes and decoded instructions against a specification with the source sha256 and optional
 * language. byteAssertions [{address,bytes}]; codeRanges [{start,end,
 * forbidRegisterWrites,allowWritesAt,allowPaddingHex}]. Padding entries are single byte hex.
 * Register checks cover decoded instructions and exclude callee effects.
 */
public class VerifyEvidence extends GhidraScript {
    private byte[] hex(String value) {
        String hexText = value.replaceAll("\\s+", "");
        if (hexText.isEmpty() || (hexText.length() & 1) != 0 || !hexText.matches("(?i)[0-9a-f]+")) {
            throw new IllegalArgumentException("Expected nonempty whole hexadecimal bytes");
        }
        byte[] bytes = new byte[hexText.length() / 2];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) Integer.parseInt(hexText.substring(index * 2, index * 2 + 2), 16);
        }
        return bytes;
    }

    private String base(Register register) {
        return register.getBaseRegister().getName();
    }

    private JsonArray array(JsonObject object, String key) {
        return object.has(key) ? object.getAsJsonArray(key) : new JsonArray();
    }

    private void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("Usage: VerifyEvidence OUTPUT SPEC.json");
        }
        JsonObject spec =
                JsonParser.parseString(Files.readString(Path.of(args[1]), StandardCharsets.UTF_8))
                        .getAsJsonObject();
        require(spec.has("sha256"), "Evidence specification requires source sha256");
        String expectedSha256 = spec.get("sha256").getAsString();
        require(expectedSha256.matches("(?i)[0-9a-f]{64}"), "Invalid source SHA256");
        require(
                expectedSha256.equalsIgnoreCase(currentProgram.getExecutableSHA256()),
                "Source SHA256 mismatch or unavailable source hash");
        if (spec.has("language")) {
            require(
                    spec.get("language")
                            .getAsString()
                            .equals(currentProgram.getLanguageID().toString()),
                    "Language mismatch");
        }
        require(
                array(spec, "byteAssertions").size() > 0 || array(spec, "codeRanges").size() > 0,
                "Evidence specification requires nonempty byteAssertions or codeRanges");
        long assertions = 0;
        long instructions = 0;
        long padding = 0;
        long calls = 0;
        try (AnalysisSupport.Output out =
                new AnalysisSupport.Output(Path.of(args[0]), currentProgram, "VerifyEvidence")) {
            for (JsonElement entry : array(spec, "byteAssertions")) {
                monitor.checkCancelled();
                JsonObject assertion = entry.getAsJsonObject();
                Address address =
                        AnalysisSupport.address(
                                currentProgram, assertion.get("address").getAsString());
                byte[] expectedBytes = hex(assertion.get("bytes").getAsString());
                byte[] actualBytes = new byte[expectedBytes.length];
                require(
                        currentProgram.getMemory().getBytes(address, actualBytes)
                                == expectedBytes.length,
                        "Unreadable byte assertion at " + address);
                require(Arrays.equals(expectedBytes, actualBytes), "Byte mismatch at " + address);
                assertions++;
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "byteAssertion",
                                "address",
                                address.toString(),
                                "bytes",
                                assertion.get("bytes").getAsString(),
                                "verified",
                                true));
            }
            for (JsonElement entry : array(spec, "codeRanges")) {
                monitor.checkCancelled();
                JsonObject range = entry.getAsJsonObject();
                Address start =
                        AnalysisSupport.address(currentProgram, range.get("start").getAsString());
                Address end =
                        AnalysisSupport.address(currentProgram, range.get("end").getAsString());
                require(
                        start.getAddressSpace().equals(end.getAddressSpace())
                                && start.compareTo(end) <= 0,
                        "Invalid code range");
                Set<String> forbidden = new TreeSet<>();
                for (JsonElement name : array(range, "forbidRegisterWrites")) {
                    Register register = currentProgram.getRegister(name.getAsString());
                    require(register != null, "Unknown register: " + name.getAsString());
                    forbidden.add(base(register));
                }
                Set<Address> allowed = new HashSet<>();
                for (JsonElement address : array(range, "allowWritesAt")) {
                    Address allowedAt =
                            AnalysisSupport.address(currentProgram, address.getAsString());
                    require(
                            allowedAt.getAddressSpace().equals(start.getAddressSpace())
                                    && allowedAt.compareTo(start) >= 0
                                    && allowedAt.compareTo(end) <= 0,
                            "Allowed write address is outside range");
                    allowed.add(allowedAt);
                }
                Set<Byte> allowedPadding = new HashSet<>();
                for (JsonElement value : array(range, "allowPaddingHex")) {
                    byte[] paddingBytes = hex(value.getAsString());
                    require(
                            paddingBytes.length == 1,
                            "Padding allowlist entries must contain exactly one byte");
                    allowedPadding.add(paddingBytes[0]);
                }
                Address cursor = start;
                while (cursor != null && cursor.compareTo(end) <= 0) {
                    monitor.checkCancelled();
                    Instruction instruction =
                            currentProgram.getListing().getInstructionContaining(cursor);
                    if (instruction == null) {
                        byte paddingByte = currentProgram.getMemory().getByte(cursor);
                        require(
                                allowedPadding.contains(paddingByte),
                                "Uncovered code byte at " + cursor);
                        padding++;
                        out.row(
                                AnalysisSupport.object(
                                        "kind",
                                        "padding",
                                        "address",
                                        cursor.toString(),
                                        "byte",
                                        String.format("%02x", paddingByte & 255),
                                        "verified",
                                        true));
                        cursor = cursor.equals(end) ? null : cursor.next();
                        continue;
                    }
                    require(
                            instruction.getMinAddress().equals(cursor)
                                    && instruction.getMaxAddress().compareTo(end) <= 0,
                            "Partial instruction at " + cursor);
                    Set<String> writes = new TreeSet<>();
                    for (Object result : instruction.getResultObjects()) {
                        if (result instanceof Register) {
                            writes.add(base((Register) result));
                        }
                    }
                    PcodeOp[] operations = instruction.getPcode();
                    require(
                            operations.length > 0 || forbidden.isEmpty(),
                            "Missing p-code; cannot verify register writes at " + cursor);
                    for (PcodeOp operation : operations) {
                        Varnode output = operation.getOutput();
                        if (output != null && output.isRegister()) {
                            Register register =
                                    currentProgram.getRegister(
                                            output.getAddress(), output.getSize());
                            require(register != null, "Unresolved output register at " + cursor);
                            writes.add(base(register));
                        }
                    }
                    Set<String> prohibited = new TreeSet<>(writes);
                    prohibited.retainAll(forbidden);
                    require(
                            prohibited.isEmpty() || allowed.contains(cursor),
                            "Forbidden register write at " + cursor + ": " + prohibited);
                    boolean call = instruction.getFlowType().isCall();
                    if (call) {
                        calls++;
                    }
                    instructions++;
                    out.row(
                            AnalysisSupport.object(
                                    "kind",
                                    "verifiedInstruction",
                                    "facts",
                                    AnalysisSupport.instruction(currentProgram, instruction, true),
                                    "registerBaseWrites",
                                    writes,
                                    "writeExceptionUsed",
                                    !prohibited.isEmpty(),
                                    "calleeEffectsVerified",
                                    false));
                    cursor =
                            instruction.getMaxAddress().equals(end)
                                    ? null
                                    : instruction.getMaxAddress().next();
                }
                out.row(
                        AnalysisSupport.object(
                                "kind",
                                "codeRange",
                                "start",
                                start.toString(),
                                "end",
                                end.toString(),
                                "forbiddenBaseRegisters",
                                forbidden,
                                "verified",
                                true,
                                "registerClaimScope",
                                "decoded instruction results and p-code outputs only; excludes callee effects"));
            }
            monitor.checkCancelled();
            out.finish(
                    AnalysisSupport.object(
                            "byteAssertions",
                            assertions,
                            "instructions",
                            instructions,
                            "paddingBytes",
                            padding,
                            "calls",
                            calls,
                            "verified",
                            true,
                            "registerClaimScope",
                            "decoded instruction results and p-code outputs only"));
        }
    }
}
