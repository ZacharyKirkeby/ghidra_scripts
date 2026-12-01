package generaldiff;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.MalformedJsonException;

import java.io.EOFException;
import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/* its like yara rules but for bad engineers */
public final class ReviewRules {
    private static final List<Rule> DEFAULTS = builtins();

    private ReviewRules() {}

    public static final class Rule {
        private final String id;
        private final int priority;
        private final String category;
        private final String hint;
        private final Set<String> names;
        private final String pattern;
        private final Pattern compiled;

        public Rule(
                String id,
                int priority,
                String category,
                String hint,
                Set<String> names,
                String pattern) {
            this.id = ruleId(id);
            if (priority < 0 || priority > 2) {
                throw new IllegalArgumentException("priority must be 0, 1, or 2");
            }
            this.priority = priority;
            this.category = nonblank(category, "category");
            this.hint = nonblank(hint, "hint");
            LinkedHashSet<String> checked = new LinkedHashSet<>();
            for (String name : names) {
                checked.add(nonblank(name, "name"));
            }
            this.names = Collections.unmodifiableSet(checked);
            this.pattern = pattern == null ? null : nonblank(pattern, "pattern");
            this.compiled = pattern == null ? null : Pattern.compile(pattern);
            if (checked.isEmpty() && compiled == null) {
                throw new IllegalArgumentException("Rule needs names or a pattern: " + id);
            }
        }

        public String id() {
            return id;
        }

        public int priority() {
            return priority;
        }

        public String category() {
            return category;
        }

        public String hint() {
            return hint;
        }

        public Set<String> names() {
            return names;
        }

        public String pattern() {
            return pattern;
        }

        private boolean matches(String name) {
            return names.contains(name) || (compiled != null && compiled.matcher(name).matches());
        }
    }

    public record Match(Rule rule, String matchedName, String normalization) {}

    public static List<Rule> defaults() {
        return DEFAULTS;
    }

    private static String ruleId(String id) {
        nonblank(id, "id");
        if (!id.matches("[A-Za-z0-9][A-Za-z0-9_.-]*")) {
            throw new IllegalArgumentException(
                    "Rule id must use letters, digits, dots, underscores or hyphens and start with a letter or digit");
        }
        return id;
    }

    /** Add missing tags without rewriting the text or line endings already there. */
    public static String appendTags(String comment, Set<String> ids) {
        Set<String> existing =
                comment == null ? Set.of() : new HashSet<>(List.of(comment.split("\\R", -1)));
        StringBuilder updated = new StringBuilder(comment == null ? "" : comment);
        boolean changed = false;
        for (String id : new TreeSet<>(ids)) {
            String tag = "[REVIEW " + ruleId(id) + "]";
            if (existing.contains(tag)) {
                continue;
            }
            if (!updated.isEmpty()
                    && updated.charAt(updated.length() - 1) != '\n'
                    && updated.charAt(updated.length() - 1) != '\r') {
                updated.append('\n');
            }
            updated.append(tag);
            changed = true;
        }
        return changed ? updated.toString() : comment;
    }

    public static List<Rule> load(Path path) throws IOException {
        try (Reader input = Files.newBufferedReader(path);
                JsonReader reader = new JsonReader(input)) {
            reader.setStrictness(Strictness.STRICT);
            boolean includeDefaults = true;
            List<Rule> custom = new ArrayList<>();
            Set<String> keys = new LinkedHashSet<>();
            reader.beginObject();
            while (reader.hasNext()) {
                String key = uniqueKey(reader, keys);
                switch (key) {
                    case "includeDefaults" -> {
                        require(reader, JsonToken.BOOLEAN);
                        includeDefaults = reader.nextBoolean();
                    }
                    case "rules" -> {
                        reader.beginArray();
                        while (reader.hasNext()) {
                            custom.add(readRule(reader));
                        }
                        reader.endArray();
                    }
                    default -> throw new IllegalArgumentException("Unknown rules key: " + key);
                }
            }
            reader.endObject();
            require(reader, JsonToken.END_DOCUMENT);
            List<Rule> rules = new ArrayList<>(includeDefaults ? DEFAULTS : List.of());
            Set<String> ids = new LinkedHashSet<>();
            for (Rule rule : rules) {
                ids.add(rule.id());
            }
            for (Rule rule : custom) {
                if (!ids.add(rule.id())) {
                    throw new IllegalArgumentException("Duplicate rule id: " + rule.id());
                }
                rules.add(rule);
            }
            if (rules.isEmpty()) {
                throw new IllegalArgumentException("Rules must not be empty");
            }
            return List.copyOf(rules);
        } catch (MalformedJsonException | EOFException | IllegalStateException exception) {
            throw new IllegalArgumentException("Invalid review rules JSON: " + path, exception);
        }
    }

    private static Rule readRule(JsonReader reader) throws IOException {
        String id = null;
        String category = null;
        String hint = null;
        String pattern = null;
        int priority = -1;
        Set<String> names = new LinkedHashSet<>();
        Set<String> keys = new LinkedHashSet<>();
        reader.beginObject();
        while (reader.hasNext()) {
            String key = uniqueKey(reader, keys);
            switch (key) {
                case "id" -> id = string(reader);
                case "category" -> category = string(reader);
                case "hint" -> hint = string(reader);
                case "pattern" -> pattern = string(reader);
                case "priority" -> {
                    require(reader, JsonToken.NUMBER);
                    String number = reader.nextString();
                    if (!number.matches("[0-2]")) {
                        throw new IllegalArgumentException(
                                "priority must be an integer from 0 to 2");
                    }
                    priority = Integer.parseInt(number);
                }
                case "names" -> {
                    reader.beginArray();
                    while (reader.hasNext()) {
                        names.add(string(reader));
                    }
                    reader.endArray();
                }
                default -> throw new IllegalArgumentException("Unknown rule key: " + key);
            }
        }
        reader.endObject();
        return new Rule(id, priority, category, hint, names, pattern);
    }

    private static String uniqueKey(JsonReader reader, Set<String> keys) throws IOException {
        String key = reader.nextName();
        if (!keys.add(key)) {
            throw new IllegalArgumentException("Duplicate JSON key: " + key);
        }
        return key;
    }

    private static void require(JsonReader reader, JsonToken token) throws IOException {
        if (reader.peek() != token) {
            throw new IllegalArgumentException("Expected " + token + " at " + reader.getPath());
        }
    }

    private static String string(JsonReader reader) throws IOException {
        require(reader, JsonToken.STRING);
        return nonblank(reader.nextString(), "string");
    }

    private static String nonblank(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(label + " must not be blank");
        }
        return value;
    }

    public static List<Match> match(List<Rule> rules, String rawName) {
        if (rawName == null || rawName.isEmpty()) {
            return List.of();
        }
        Map<String, String> candidates = new LinkedHashMap<>();
        candidates.put(rawName, "exact");
        if (rawName.startsWith("__imp_")) {
            String imported = rawName.substring(6);
            candidates.putIfAbsent(imported, "import-prefix");
            if (imported.startsWith("_") && !imported.startsWith("__")) {
                candidates.putIfAbsent(imported.substring(1), "import-prefix");
            }
        }
        for (String name : new ArrayList<>(candidates.keySet())) {
            if (name.matches("_?[A-Za-z_][A-Za-z0-9_]*@[0-9]+")) {
                String base = name.substring(0, name.lastIndexOf('@'));
                candidates.putIfAbsent(base, "stdcall-suffix");
                if (base.startsWith("_") && !base.startsWith("__")) {
                    candidates.putIfAbsent(base.substring(1), "stdcall-suffix");
                }
            }
            if (name.matches(
                            "[A-Za-z_][A-Za-z0-9_]*@@?[A-Za-z_][A-Za-z0-9_.-]*[_.][0-9][A-Za-z0-9_.-]*")
                    && !name.endsWith("@plt")) {
                candidates.putIfAbsent(name.substring(0, name.indexOf('@')), "elf-version");
            }
            if (name.endsWith("@plt")
                    && name.substring(0, name.length() - 4).matches("[A-Za-z_][A-Za-z0-9_]*")) {
                candidates.putIfAbsent(name.substring(0, name.length() - 4), "plt-suffix");
            }
        }
        List<Match> matches = new ArrayList<>();
        for (Rule rule : rules) {
            for (Map.Entry<String, String> candidate : candidates.entrySet()) {
                if (rule.matches(candidate.getKey())) {
                    matches.add(new Match(rule, candidate.getKey(), candidate.getValue()));
                    break;
                }
            }
        }
        return List.copyOf(matches);
    }

    private static List<Rule> builtins() {
        List<Rule> rules = new ArrayList<>();
        add(
                rules,
                "string-copy",
                0,
                "strings",
                "Check destination capacity, source length, and termination.",
                "strcpy _strcpy strcpyA strcpyW wcscpy _wcscpy _tcscpy _mbscpy StrCpy StrCpyA"
                        + " StrCpyW lstrcpy lstrcpyA lstrcpyW _tccpy _mbccpy _ftcscpy stpcpy wcpcpy"
                        + " strccpy strecpy strcadd streadd strtrns");
        add(
                rules,
                "string-append",
                0,
                "strings",
                "Check remaining destination capacity and termination.",
                "strcat _strcat strcatA strcatW wcscat _wcscat _tcscat _mbscat StrCat StrCatA"
                        + " StrCatW lstrcat _lstrcat lstrcatA _lstrcatA lstrcatW _lstrcatW StrCatBuff"
                        + " StrCatBuffA StrCatBuffW StrCatChainW _tccat _mbccat _ftcscat");
        add(
                rules,
                "unbounded-format",
                0,
                "formatting",
                "Check output capacity and who controls the format string.",
                "sprintf _sprintf _sprintf_c89 vsprintf _vsprintf _vsprintf_c89 _wsprintfA"
                        + " _wsprintfW sprintfW sprintfA wsprintf _wsprintf wsprintfW wsprintfA"
                        + " _stprintf wvsprintf wvsprintfA wvsprintfW _vstprintf");
        add(
                rules,
                "formatted-input",
                0,
                "input",
                "Check field widths, destination sizes, format control, and conversion results.",
                "scanf _scanf __isoc99_scanf wscanf _tscanf sscanf _sscanf __isoc99_sscanf"
                        + " _sscanf_c89 swscanf _stscanf fscanf _fscanf __isoc99_fscanf fwscanf vscanf"
                        + " _vscanf __isoc99_vscanf vwscanf _vwscanf vfscanf _vfscanf __isoc99_vfscanf"
                        + " vfwscanf _vfwscanf vsscanf _vsscanf __isoc99_vsscanf vswscanf _vswscanf"
                        + " snscanf _snscanf snwscanf _snwscanf _sntscanf");
        add(
                rules,
                "character-input",
                0,
                "input",
                "Check destination capacity where applicable, termination, and return values.",
                "gets _gets _getts _getws _gettws getpw getpass getc getchar");
        add(
                rules,
                "stack-allocation",
                0,
                "allocation",
                "Check allocation size, arithmetic, and available stack space.",
                "alloca _alloca");
        add(
                rules,
                "shell-command",
                0,
                "execution",
                "Check shell interpretation and who controls commands and environment.",
                "system _system popen _popen wpopen _wpopen p2open wordexp");
        add(
                rules,
                "temporary-name",
                0,
                "files",
                "Check exclusive creation, permissions, and races between naming and opening.",
                "mktemp tmpnam tempnam tmpnam_r");
        add(
                rules,
                "time-format",
                0,
                "formatting",
                "Check destination capacity, format control, and return values.",
                "cftime ascftime");
        add(
                rules,
                "accounting-path",
                0,
                "files",
                "Check path control, permissions, and return values.",
                "utmpname utmpxname");
        add(
                rules,
                "pseudorandom",
                0,
                "randomness",
                "Check whether predictability is acceptable for this use and how the generator is"
                        + " seeded.",
                "rand rand_r srand drand48 erand48 lrand48 nrand48 mrand48 jrand48 lcong48 srand48"
                        + " seed48");
        add(
                rules,
                "bounded-string-copy",
                1,
                "strings",
                "Check destination size, truncation, and termination for this API.",
                "strncpy _strncpy wcsncpy _tcsncpy _mbsncpy _mbsnbcpy StrCpyN StrCpyNA StrCpyNW"
                        + " StrNCpy strcpynA StrNCpyA StrNCpyW lstrcpyn lstrcpynA lstrcpynW _csncpy"
                        + " wcscpyn stpncpy wcpncpy");
        add(
                rules,
                "bounded-string-append",
                1,
                "strings",
                "Check remaining capacity, length arithmetic, and termination.",
                "strncat _strncat wcsncat _tcsncat _mbsncat _mbsnbcat StrCatN StrCatNA StrCatNW"
                        + " StrNCat StrNCatA StrNCatW lstrncat lstrcatnA lstrcatnW lstrcatn");
        add(
                rules,
                "string-copy-result",
                1,
                "strings",
                "Check destination size and whether the return value reports truncation.",
                "strlcpy wcslcpy _mbslcpy");
        add(
                rules,
                "string-append-result",
                1,
                "strings",
                "Check destination size, existing termination, and truncation results.",
                "strlcat wcslcat _mbslcat");
        add(
                rules,
                "string-length",
                1,
                "strings",
                "Check readable bounds, termination, and the width of the result and later"
                        + " arithmetic.",
                "strlen lstrlen strnlen wcslen wcsnlen _mbslen _mbstrlen _mbsnlen _mbstrnlen");
        add(
                rules,
                "string-token",
                1,
                "strings",
                "Check readable bounds, mutation, termination, and shared state.",
                "strtok _tcstok wcstok _mbstok strfind strrspn");
        add(
                rules,
                "bounded-format",
                1,
                "formatting",
                "Check capacity, format control, and API-specific return and truncation semantics.",
                "snprintf _sntprintf _snprintf _snprintf_c89 _snwprintf vsnprintf _vsnprintf"
                        + " _vsnprintf_c89 vsnwprintf _vsnwprintf wnsprintf wnsprintfA wnsprintfW"
                        + " _vsntprintf wvnsprintf wvnsprintfA wvnsprintfW swprintf _swprintf vswprintf"
                        + " _vswprintf");
        add(
                rules,
                "memory-copy",
                1,
                "memory",
                "Check sizes, signed conversions, overlap rules, readable and writable ranges, and"
                        + " return values where applicable.",
                "memcpy _memcpy memccpy mempcpy memmove _memmove bcopy memset wmemcpy _wmemcpy"
                        + " wmempcpy wmemmove _wmemmove RtlCopyMemory CopyMemory memcpy_s wmemcpy_s"
                        + " memmove_s wmemmove_s memset_s memset_explicit");
        add(
                rules,
                "identity-change",
                1,
                "identity",
                "Check return values, credential order, inherited groups, and resulting"
                        + " privileges.",
                "setuid seteuid setreuid setresuid setgid setegid setregid setresgid setgroups"
                        + " initgroups");
        add(
                rules,
                "process-execution",
                1,
                "execution",
                "Check executable selection, arguments, environment, handle inheritance, and return"
                        + " values.",
                "execl execlp execle execv execve execvp execvpe _execl _execlp _execle _execv"
                        + " _execve _execvp _execvpe execvP fork vfork clone pipe posix_spawn"
                        + " posix_spawnp spawn spawnv _spawnv wspawnv _wspawnv WinExec ShellExecute"
                        + " ShellExecuteA ShellExecuteExA ShellExecuteW ShellExecuteExW CreateProcess"
                        + " CreateProcessA CreateProcessW CreateProcessAsUserA CreateProcessAsUserW"
                        + " CreateProcessWithLogon CreateProcessWithLogonW CreateProcessWithToken"
                        + " CreateProcessWithTokenW");
        add(
                rules,
                "io-and-loading",
                1,
                "io",
                "Check path or endpoint control, permissions, buffer sizes, short operations,"
                        + " termination, and return values as applicable.",
                "open open64 openat openat64 fopen fopen64 freopen freopen64 dlopen connect"
                        + " copylist dbm_open dbminit read fread write fwrite recv recvfrom fgets"
                        + " fgetws LoadLibrary LoadLibraryA LoadLibraryExA LoadLibraryW"
                        + " LoadLibraryExW");
        add(
                rules,
                "kernel-copy",
                1,
                "memory",
                "Check caller address ranges, lengths, partial copies, and return values.",
                "copy_from_user copy_to_user get_user put_user copyin copyout");
        add(
                rules,
                "environment",
                2,
                "configuration",
                "Check who controls the value, lifetime, and how it affects paths or decisions.",
                "getenv setenv putenv unsetenv g_get_home_dir g_get_tmp_dir");
        add(
                rules,
                "system-configuration",
                2,
                "configuration",
                "Check return values, buffer sizes, termination, and trust assumptions.",
                "confstr getlogin getlogin_r getgroups gethostname getdomainname cuserid");
        add(
                rules,
                "arguments",
                2,
                "input",
                "Check option validation, missing values, and later use of argument data.",
                "getopt getopt_long");
        add(
                rules,
                "heap-lifetime",
                2,
                "allocation",
                "Check size arithmetic, allocation results, initialization, ownership, and"
                        + " lifetime.",
                "malloc xmalloc calloc realloc xrealloc reallocf valloc pvalloc memalign"
                        + " aligned_alloc vzalloc kmalloc kmalloc_array kcalloc kzalloc mallocarray"
                        + " free _free kfree");
        add(
                rules,
                "filesystem",
                2,
                "files",
                "Check path control, permissions, symlinks, races, buffer sizes, and return values"
                        + " as applicable.",
                "mkdir mkdirat mknod mknodat chdir creat truncate link linkat symlink symlinkat"
                        + " readlink readlinkat unlink unlinkat realpath PathAppend rename renameat"
                        + " stat lstat fstat fstatat chown lchown fchown fchownat chmod fchmod fchmodat"
                        + " access faccessat faccessat2 access_ok getwd getcwd chroot ttyname_r"
                        + " ptsname_r fmemopen fattach ftw nftw umask ulimit AddAccessAllowedAce");
        add(
                rules,
                "temporary-file",
                2,
                "files",
                "Check creation results, permissions, directory selection, and cleanup.",
                "mkstemp mkstemp64 tmpfile mkdtemp GetTempFileName GetTempFileNameA"
                        + " GetTempFileNameW");
        add(
                rules,
                "path-building",
                2,
                "files",
                "Check component lengths, destination capacity, and path interpretation.",
                "makepath _tmakepath _makepath _wmakepath _splitpath _tsplitpath _wsplitpath");
        add(
                rules,
                "format-output",
                2,
                "formatting",
                "Check who controls the format string and whether argument types match.",
                "syslog NSLog printf fprintf wprintf fwprintf asprintf dprintf printk vprintf"
                        + " vfprintf vasprintf vdprintf vfwprintf vcprintf vcwprintf vscprintf"
                        + " vscwprintf vwprintf _printf _fprintf _wprintf _fwprintf _asprintf _dprintf"
                        + " _printk _vprintf _vfprintf _vasprintf _vdprintf _vfwprintf _vcprintf"
                        + " _vcwprintf _vscprintf _vscwprintf _vwprintf _printf_c89 _fprintf_c89 err"
                        + " errx errc warn warnx warnc verr verrx verrc vwarn vwarnx vwarnc");
        add(
                rules,
                "network-address",
                2,
                "conversion",
                "Check address family, buffer capacity, and conversion results.",
                "inet_ntop inet_pton");
        add(
                rules,
                "character-conversion",
                2,
                "conversion",
                "Check byte versus character counts, destination capacity, and failed or partial"
                        + " conversions.",
                "mbstowcs mbsrtowcs mbsnrtowcs wcstombs wcsrtombs wcsnrtombs OemToCharW"
                        + " MultiByteToWideChar");
        add(
                rules,
                "locale",
                2,
                "configuration",
                "Check locale influence, shared state, catalog paths, and return values.",
                "setlocale catopen");
        add(
                rules,
                "device-registration",
                2,
                "kernel",
                "Check callback initialization, ownership, and registration lifetime.",
                "cdev_init");
        return List.copyOf(rules);
    }

    private static void add(
            List<Rule> rules, String id, int priority, String category, String hint, String names) {
        rules.add(
                new Rule(
                        id,
                        priority,
                        category,
                        hint,
                        new LinkedHashSet<>(List.of(names.split(" +"))),
                        null));
    }
}
