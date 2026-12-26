# Copy pinned OCR components to the Windows package and check each upstream Git blob.
param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference = 'Stop'
New-Item -Path $Destination -ItemType Directory -Force | Out-Null
function Copy-VerifiedOcrFile([string]$Source, [string]$Name, [string]$Blob) {
    $path = Join-Path $Destination $Name
    Invoke-WebRequest "https://raw.githubusercontent.com/$Source" -OutFile $path -MaximumRetryCount 3
    $actual = git hash-object --no-filters -- $path
    if ($LASTEXITCODE -ne 0 -or $actual -ne $Blob) { throw "Unexpected OCR file $Name" }
}
$wrapper = 'charlesw/tesseract/b5329d5be92fa670031d94c3875f879651a01f55'
$fast = 'tesseract-ocr/tessdata_fast/87416418657359cb625c412a48b6e1d6d41c29bd'
$lept = 'DanBloomberg/leptonica/f4138265b390f1921b9891d6669674d3157887d8'
Copy-VerifiedOcrFile "$wrapper/src/Tesseract/x64/tesseract50.dll" 'tesseract50.dll' '92a0dd317ce247f417ad5c09fbb19225f60cec9c'
Copy-VerifiedOcrFile "$wrapper/src/Tesseract/x64/leptonica-1.82.0.dll" 'leptonica-1.82.0.dll' '64f449cd7b5b5c9fd4b4b7c7f6261c4a24bf6583'
Copy-VerifiedOcrFile "$fast/eng.traineddata" 'eng.traineddata' 'bbef4675053b5b468cdb477053e28b1c698ba08e'
Copy-VerifiedOcrFile "$fast/LICENSE" 'TESSERACT-AND-MODEL-LICENSE.txt' 'd645695673349e3947e8e5ae42332d0ac3164cd7'
Copy-VerifiedOcrFile "$lept/leptonica-license.txt" 'LEPTONICA-LICENSE.txt' '73d44c601c0746534128804c3fb0b93772897f82'
