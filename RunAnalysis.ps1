# Export an existing analysis, or import a binary first.
# The target binary itself isn't run.
# this file scares me
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProjectDirectory,
    [Parameter(Mandatory)][string]$ProjectName,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$Program,
    [string]$Binary,
    [string]$Selector = '*',
    [string]$PreviousFunctions,
    [string]$PreviousData,
    [string]$PreviousInterfaces,
    [string]$GhidraDirectory = $env:GHIDRA_INSTALL_DIR,
    [switch]$Decompile,
    [switch]$InspectValues,
    [switch]$ReviewPoints,
    [string]$ReviewRules
)
$ErrorActionPreference = 'Stop'
if ($ReviewRules -and !$ReviewPoints) { throw '-ReviewRules requires -ReviewPoints.' }
if ($ReviewRules) {
    if (!(Test-Path -LiteralPath $ReviewRules -PathType Leaf)) { throw "Missing review rules: $ReviewRules" }
    $ReviewRules = (Resolve-Path -LiteralPath $ReviewRules).Path
}
if ([bool]$Program -eq [bool]$Binary) { throw 'Choose exactly one of -Program (existing analysis) or -Binary (new import).' }
if ($Program -and [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($Program)) {
    throw 'Program must identify exactly one program; wildcards would overwrite exports between programs.'
}
if (!$GhidraDirectory) { throw 'Set GHIDRA_INSTALL_DIR or provide -GhidraDirectory.' }
$headless = Join-Path $GhidraDirectory 'support/analyzeHeadless.bat'
if (!(Test-Path -LiteralPath $headless -PathType Leaf)) { throw "Missing Ghidra headless launcher: $headless" }
$projectRoot = [IO.Path]::GetFullPath($ProjectDirectory)
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $outputRoot) { throw "Use a new output directory to avoid stale results: $outputRoot" }
if ($Program -and !(Test-Path -LiteralPath (Join-Path $projectRoot "$ProjectName.gpr") -PathType Leaf)) {
    throw "Missing existing Ghidra project: $ProjectName"
}
if ($Binary) {
    if (!(Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "Missing input binary: $Binary" }
    $Binary = (Resolve-Path -LiteralPath $Binary).Path
}
if ($PreviousFunctions) {
    if (!(Test-Path -LiteralPath $PreviousFunctions -PathType Leaf)) { throw "Missing previous function export: $PreviousFunctions" }
    $PreviousFunctions = (Resolve-Path -LiteralPath $PreviousFunctions).Path
}
if ($Selector.StartsWith('@')) {
    $selectorInput = $Selector.Substring(1)
    if (!(Test-Path -LiteralPath $selectorInput -PathType Leaf)) { throw "Missing selector file: $selectorInput" }
    $Selector = '@' + (Resolve-Path -LiteralPath $selectorInput).Path
}
foreach ($parameter in @('PreviousData','PreviousInterfaces')) {
    $inputPath = Get-Variable -Name $parameter -ValueOnly
    if ($inputPath) {
        if (!(Test-Path -LiteralPath $inputPath -PathType Leaf)) { throw "Missing previous export: $inputPath" }
        Set-Variable -Name $parameter -Value (Resolve-Path -LiteralPath $inputPath).Path
    }
}
New-Item -ItemType Directory -Path $projectRoot,$outputRoot -Force | Out-Null
# Keep the selector in a file. Windows batch handling can eat characters like ^ and !.
if ($Selector -ne '*' -and !$Selector.StartsWith('@')) {
    $selectorPath = Join-Path $outputRoot 'selectors.txt'
    Set-Content -LiteralPath $selectorPath -Value $Selector -Encoding utf8
    $Selector = '@' + $selectorPath
}
$arguments = @($projectRoot,$ProjectName)
if ($Program) { $arguments += @('-process',$Program,'-noanalysis','-readOnly') }
else { $arguments += @('-import',$Binary) }
$arguments += @('-scriptPath',$PSScriptRoot,'-max-cpu','4')
$outputs = [ordered]@{
    'ExportInventory.java' = 'inventory.jsonl'
    'ExportFunctions.java' = 'functions.jsonl'
    'ExportData.java' = 'data.jsonl'
    'ExportReferences.java' = 'references.jsonl'
    'ExportControlFlow.java' = 'cfg.jsonl'
    'ExportInterfaces.java' = 'interfaces.jsonl'
    'ExportRelocations.java' = 'relocations.jsonl'
}
foreach ($entry in $outputs.GetEnumerator()) {
    $arguments += @('-postScript',$entry.Key,(Join-Path $outputRoot $entry.Value))
    if ($entry.Key -in @('ExportFunctions.java','ExportReferences.java','ExportControlFlow.java')) { $arguments += $Selector }
}
if ($Decompile) {
    $arguments += @('-postScript','DecompileFunctions.java',(Join-Path $outputRoot 'decompilation.jsonl'),$Selector,'60')
}
if ($PreviousFunctions) {
    $arguments += @('-postScript','CompareFunctions.java',$PreviousFunctions,
        (Join-Path $outputRoot 'functions.jsonl'),(Join-Path $outputRoot 'comparison.jsonl'))
}
if ($PreviousData) {
    $arguments += @('-postScript','CompareData.java',$PreviousData,
        (Join-Path $outputRoot 'data.jsonl'),(Join-Path $outputRoot 'data-comparison.jsonl'))
}
if ($PreviousInterfaces) {
    $arguments += @('-postScript','CompareInterfaces.java',$PreviousInterfaces,
        (Join-Path $outputRoot 'interfaces.jsonl'),(Join-Path $outputRoot 'interface-comparison.jsonl'))
}
if ($InspectValues) {
    $arguments += @('-postScript','InspectBounds.java',(Join-Path $outputRoot 'bounds.jsonl'),$Selector,'60')
    $arguments += @('-postScript','InspectCallArguments.java',(Join-Path $outputRoot 'arguments.jsonl'),$Selector,'.*','60')
}
if ($ReviewPoints) {
    $rulesArgument = if ($ReviewRules) { $ReviewRules } else { 'defaults' }
    $arguments += @('-postScript','FindReviewPoints.java',(Join-Path $outputRoot 'review-points.jsonl'),$Selector,$rulesArgument)
}
# Ghidra checks the working directory as well as scriptPath when loading scripts.
Push-Location -LiteralPath $PSScriptRoot
try {
    & $headless @arguments 2>&1 | Out-File -LiteralPath (Join-Path $outputRoot 'ghidra.log') -Encoding utf8
    $processExit = $LASTEXITCODE
} finally { Pop-Location }
if ($processExit -ne 0) { throw "Ghidra exited with $processExit; inspect $outputRoot\ghidra.log" }
# A zero exit code doesn't guarantee that every script succeeded. Check the files too.
$expected = @($outputs.Values)
if ($Decompile) { $expected += 'decompilation.jsonl' }
if ($PreviousFunctions) { $expected += 'comparison.jsonl' }
if ($PreviousData) { $expected += 'data-comparison.jsonl' }
if ($PreviousInterfaces) { $expected += 'interface-comparison.jsonl' }
if ($InspectValues) { $expected += @('bounds.jsonl','arguments.jsonl') }
if ($ReviewPoints) { $expected += 'review-points.jsonl' }
$sourceHash = $null
foreach ($name in $expected) {
    $path = Join-Path $outputRoot $name
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Script did not publish $name; inspect ghidra.log" }
    $header = Get-Content -LiteralPath $path -TotalCount 1 | ConvertFrom-Json
    $summary = Get-Content -LiteralPath $path -Tail 1 | ConvertFrom-Json
    if ($header.kind -ne 'header' -or $summary.kind -ne 'summary' -or $summary.complete -ne $true) {
        throw "Partial/invalid output: $name"
    }
    if ($name -notin @('comparison.jsonl','data-comparison.jsonl','interface-comparison.jsonl')) {
        if (!$sourceHash) { $sourceHash = $header.program.sha256 }
        if (!$header.program.sha256 -or $header.program.sha256 -ne $sourceHash) { throw "Input provenance mismatch in $name" }
    }
}
Write-Output "Complete exports: $outputRoot"
Write-Output "Source SHA256: $sourceHash"
Write-Output 'Coverage and unresolved-reference records still require review; completed export does not mean complete analysis.'
