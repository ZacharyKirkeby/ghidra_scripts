#!/usr/bin/env bash
# Export an existing analysis, or import a binary first. The target binary isn't run.
# this is some abomination claude spat out to transcribe the powershell script and its worked? sorta? mayeb?
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: bash RunAnalysis.sh --project-directory DIR --project-name NAME
       --output-directory DIR (--program NAME | --binary FILE) [options]

  --ghidra-directory DIR     Defaults to GHIDRA_INSTALL_DIR
  --selector SELECTOR        Defaults to *; @FILE is also supported
  --previous-functions FILE  Compare against an earlier function export
  --previous-data FILE       Compare against an earlier data export
  --previous-interfaces FILE Compare against an earlier interface export
  --decompile                Decompile the selected functions
  --inspect-values           Include bounds and call-argument reports
  --review-points            Include configured API review points
  --review-rules FILE        Custom rules; requires --review-points
  -h, --help                 Show this help

Requires Bash and Python 3. Set PYTHON if the interpreter isn't named python3.
Uses Ghidra's support/analyzeHeadless launcher on Linux, macOS, or WSL.
Use a new output directory for each run. Failed runs keep their diagnostics.
USAGE
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

need_value() {
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "Missing value for $1"
}

absolute_path() {
    case $1 in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

input_file() {
    [[ -f $1 ]] || die "Missing $2: $1"
    absolute_path "$1"
}

project_directory=''
project_name=''
output_directory=''
program=''
binary=''
selector='*'
previous_functions=''
previous_data=''
previous_interfaces=''
ghidra_directory=${GHIDRA_INSTALL_DIR:-}
review_rules=''
decompile=0
inspect_values=0
review_points=0

while (($#)); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --project-directory|--project-name|--output-directory|--program|--binary|--selector|--previous-functions|--previous-data|--previous-interfaces|--ghidra-directory|--review-rules)
            need_value "$@"
            case $1 in
                --project-directory) project_directory=$2 ;;
                --project-name) project_name=$2 ;;
                --output-directory) output_directory=$2 ;;
                --program) program=$2 ;;
                --binary) binary=$2 ;;
                --selector) selector=$2 ;;
                --previous-functions) previous_functions=$2 ;;
                --previous-data) previous_data=$2 ;;
                --previous-interfaces) previous_interfaces=$2 ;;
                --ghidra-directory) ghidra_directory=$2 ;;
                --review-rules) review_rules=$2 ;;
            esac
            shift 2
            ;;
        --decompile) decompile=1; shift ;;
        --inspect-values) inspect_values=1; shift ;;
        --review-points) review_points=1; shift ;;
        *) die "Unknown option: $1 (use --help)" ;;
    esac
done

[[ -n $project_directory && -n $project_name && -n $output_directory ]] || die 'Project directory, project name, and output directory are required.'
[[ $project_name != */* && $project_name != *\\* && $project_name != . && $project_name != .. ]] || die 'Project name must be a single name, not a path.'
if [[ -n $program && -n $binary ]] || [[ -z $program && -z $binary ]]; then
    die 'Choose exactly one of --program (existing analysis) or --binary (new import).'
fi
case $program in
    *'*'*|*'?'*|*'['*|*']'*) die 'Program must identify exactly one program; wildcards would overwrite exports.' ;;
esac
[[ -z $review_rules || $review_points == 1 ]] || die '--review-rules requires --review-points.'
[[ -n $ghidra_directory ]] || die 'Set GHIDRA_INSTALL_DIR or provide --ghidra-directory.'

python_bin=${PYTHON:-python3}
python_bin=$(type -P -- "$python_bin") || die 'Python 3 is required for JSON output checks; set PYTHON to its executable.'
python_bin=$(absolute_path "$python_bin")
"$python_bin" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die 'Python 3.8 or newer is required.'

headless=$(absolute_path "$ghidra_directory/support/analyzeHeadless")
[[ -f $headless && -x $headless ]] || die "Missing or non-executable Ghidra launcher: $headless"
project_root=$(absolute_path "$project_directory")
output_root=$(absolute_path "$output_directory")
[[ ! -e $output_root && ! -L $output_root ]] || die "Use a new output directory to avoid stale results: $output_root"
if [[ -n $program ]]; then
    [[ -f $project_root/$project_name.gpr ]] || die "Missing existing Ghidra project: $project_name"
else
    binary=$(input_file "$binary" 'input binary')
fi
[[ -z $previous_functions ]] || previous_functions=$(input_file "$previous_functions" 'previous function export')
[[ -z $previous_data ]] || previous_data=$(input_file "$previous_data" 'previous data export')
[[ -z $previous_interfaces ]] || previous_interfaces=$(input_file "$previous_interfaces" 'previous interface export')
[[ -z $review_rules ]] || review_rules=$(input_file "$review_rules" 'review rules')
if [[ $selector == @* ]]; then
    selector=@$(input_file "${selector#@}" 'selector file')
fi

# Follow a launcher symlink back to the folder containing the Java helpers.
script_path=${BASH_SOURCE[0]}
while [[ -L $script_path ]]; do
    script_parent=$(cd -P -- "$(dirname -- "$script_path")" && pwd)
    script_path=$(readlink "$script_path")
    [[ $script_path == /* ]] || script_path=$script_parent/$script_path
done
script_directory=$(cd -P -- "$(dirname -- "$script_path")" && pwd)

mkdir -p -- "$project_root" "$(dirname -- "$output_root")"
mkdir -- "$output_root"
if [[ $selector != '*' && $selector != @* ]]; then
    # Keep selectors as data, including regex characters and shell metacharacters.
    printf '%s\n' "$selector" > "$output_root/selectors.txt"
    selector=@$output_root/selectors.txt
fi

arguments=("$project_root" "$project_name")
if [[ -n $program ]]; then
    arguments+=(-process "$program" -noanalysis -readOnly)
else
    arguments+=(-import "$binary")
fi
arguments+=(-scriptPath "$script_directory" -max-cpu 4)
scripts=(ExportInventory ExportFunctions ExportData ExportReferences ExportControlFlow ExportInterfaces ExportRelocations)
files=(inventory functions data references cfg interfaces relocations)
expected=()
for ((index=0; index<${#scripts[@]}; index++)); do
    arguments+=(-postScript "${scripts[index]}.java" "$output_root/${files[index]}.jsonl")
    case ${scripts[index]} in
        ExportFunctions|ExportReferences|ExportControlFlow) arguments+=("$selector") ;;
    esac
    expected+=("${files[index]}.jsonl")
done
if ((decompile)); then
    arguments+=(-postScript DecompileFunctions.java "$output_root/decompilation.jsonl" "$selector" 60)
    expected+=(decompilation.jsonl)
fi
if [[ -n $previous_functions ]]; then
    arguments+=(-postScript CompareFunctions.java "$previous_functions" "$output_root/functions.jsonl" "$output_root/comparison.jsonl")
    expected+=(comparison.jsonl)
fi
if [[ -n $previous_data ]]; then
    arguments+=(-postScript CompareData.java "$previous_data" "$output_root/data.jsonl" "$output_root/data-comparison.jsonl")
    expected+=(data-comparison.jsonl)
fi
if [[ -n $previous_interfaces ]]; then
    arguments+=(-postScript CompareInterfaces.java "$previous_interfaces" "$output_root/interfaces.jsonl" "$output_root/interface-comparison.jsonl")
    expected+=(interface-comparison.jsonl)
fi
if ((inspect_values)); then
    arguments+=(-postScript InspectBounds.java "$output_root/bounds.jsonl" "$selector" 60)
    arguments+=(-postScript InspectCallArguments.java "$output_root/arguments.jsonl" "$selector" '.*' 60)
    expected+=(bounds.jsonl arguments.jsonl)
fi
if ((review_points)); then
    arguments+=(-postScript FindReviewPoints.java "$output_root/review-points.jsonl" "$selector" "${review_rules:-defaults}")
    expected+=(review-points.jsonl)
fi

# Ghidra checks the working directory as well as scriptPath when loading scripts.
cd -- "$script_directory"
if "$headless" "${arguments[@]}" > "$output_root/ghidra.log" 2>&1; then
    :
else
    status=$?
    printf 'Error: Ghidra exited with %s; inspect %s/ghidra.log\n' "$status" "$output_root" >&2
    exit "$status"
fi

# A zero exit code doesn't prove that the scripts finished. Check the actual records.
source_hash=$("$python_bin" - "$output_root" "${expected[@]}" <<'PY'
import json
from pathlib import Path
import re
import sys

tools = {
    "inventory": "ExportInventory", "functions": "ExportFunctions", "data": "ExportData",
    "references": "ExportReferences", "cfg": "ExportControlFlow", "interfaces": "ExportInterfaces",
    "relocations": "ExportRelocations", "decompilation": "DecompileFunctions",
    "comparison": "CompareFunctions", "data-comparison": "CompareData",
    "interface-comparison": "CompareInterfaces", "bounds": "InspectBounds",
    "arguments": "InspectCallArguments", "review-points": "FindReviewPoints",
}
root = Path(sys.argv[1])
source_hash = None

def invalid_constant(value):
    raise ValueError("non-JSON numeric value: " + value)

for name in sys.argv[2:]:
    try:
        header = last = None
        with (root / name).open(encoding="utf-8-sig") as stream:
            for line in stream:
                if last is not None and last.get("kind") == "summary":
                    raise ValueError("records after final summary")
                row = json.loads(line, parse_constant=invalid_constant)
                if not isinstance(row, dict):
                    raise ValueError("record must be a JSON object")
                if header is None:
                    if row.get("kind") != "header" or row.get("schema") != "generaldiff/1":
                        raise ValueError("missing or unsupported header")
                    if row.get("tool") != tools[Path(name).stem]:
                        raise ValueError("wrong exporter in header")
                    header = row
                elif row.get("kind") == "header":
                    raise ValueError("duplicate header")
                last = row
        if last is None or last.get("kind") != "summary" or last.get("complete") is not True:
            raise ValueError("missing or incomplete final summary")
        comparison = header["tool"].startswith("Compare")
        program = header.get("newSource", {}).get("program", {}) if comparison else header.get("program", {})
        digest = program.get("sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError("missing source SHA256")
        if source_hash is None:
            source_hash = digest.lower()
        if digest.lower() != source_hash:
            raise ValueError("source SHA256 mismatch")
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
        sys.exit(f"Invalid output {name}: {error}; inspect {root / 'ghidra.log'}")
print(source_hash)
PY
)
printf 'Complete exports: %s\nSource SHA256: %s\n' "$output_root" "$source_hash"
printf '%s\n' 'Coverage and unresolved-reference records still require review; completed export does not mean complete analysis.'
