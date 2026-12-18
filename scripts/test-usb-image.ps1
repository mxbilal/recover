# Elevated smoke test for `recover image` against the Lexar USB stick (device 2).
# Writes the image + logs to E:\recover-test\ (disk 1, NOT the USB).
$ErrorActionPreference = 'Continue'
$exe = 'E:\SOFTWARES\AI\recover\target\release\recover.exe'
$dir = 'E:\recover-test'
New-Item -ItemType Directory -Force $dir | Out-Null

Write-Host '=== recover list ==='
& $exe list

Write-Host "`n=== recover image --device 2 (first run) ==="
& $exe image --device 2 --out "$dir\usb.img" 1> "$dir\summary1.txt"
$first = $LASTEXITCODE
Get-Content "$dir\summary1.txt"

Write-Host "`n=== recover image --device 2 (second run: must resume/complete instantly) ==="
& $exe image --device 2 --out "$dir\usb.img" 1> "$dir\summary2.txt"
$second = $LASTEXITCODE
Get-Content "$dir\summary2.txt"

"first=$first second=$second" | Out-File "$dir\exitcodes.txt" -Encoding ascii
Write-Host "`nDone. first=$first second=$second (0 = clean, 3 = had bad sectors). You can close this window."
