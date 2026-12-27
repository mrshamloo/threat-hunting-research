
# T1547.001 - Registry Run Keys / RunOnce
# Defensive research: configuration preview
# This script does not modify the Windows Registry.

$dll = "<LAB_DLL_PATH>"
$command = "rundll32.exe `"$dll`",DllRegisterServer"

$registryTargets = @(
    @{
        Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        Name = "microsoftAdobeRun"
    },
    @{
        Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        Name = "microsoftAdobeRunOnce"
    }
)

Write-Host "[*] T1547.001 Registry Persistence Preview"
Write-Host "[*] Intended command: $command"

foreach ($target in $registryTargets) {
    Write-Host ""
    Write-Host "[+] Registry Path: $($target.Path)"
    Write-Host "[+] Value Name: $($target.Name)"
    Write-Host "[+] Intended Value: $command"
}

Write-Host ""
Write-Host "[*] Preview completed. No registry changes were made."
