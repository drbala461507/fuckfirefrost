#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

// =============================================================
// CONFIGURATION: Set your SOCKS5 UDP-enabled proxy details here
// =============================================================
static const char* PROXY_IP   = "127.0.0.1"; // Replace with SOCKS5 server IP
static const uint16_t PROXY_PORT = 1080;     // Replace with SOCKS5 server port
static const char* PROXY_USER = "";          // Leave empty if no auth required
static const char* PROXY_PASS = "";          // Leave empty if no auth required

// Original Winsock function pointers
typedef int (WSAAPI* PFN_SENDTO)(SOCKET, const char*, int, int, const struct sockaddr*, int);
typedef int (WSAAPI* PFN_RECVFROM)(SOCKET, char*, int, int, struct sockaddr*, int*);

static PFN_SENDTO   g_origSendTo   = nullptr;
static PFN_RECVFROM g_origRecvFrom = nullptr;

// SOCKS5 UDP relay state
static SOCKET      g_ctrlSock  = INVALID_SOCKET;
static sockaddr_in g_relayAddr = {};
static bool        g_relayReady = false;
static CRITICAL_SECTION g_lock;

// Establish TCP control channel and request SOCKS5 UDP ASSOCIATE
bool InitSocks5UdpRelay() {
    if (g_relayReady && g_ctrlSock != INVALID_SOCKET) return true;

    if (g_ctrlSock != INVALID_SOCKET) {
        closesocket(g_ctrlSock);
        g_ctrlSock = INVALID_SOCKET;
    }

    g_ctrlSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_ctrlSock == INVALID_SOCKET) return false;

    sockaddr_in proxyAddr = {};
    proxyAddr.sin_family = AF_INET;
    proxyAddr.sin_port = htons(PROXY_PORT);
    proxyAddr.sin_addr.s_addr = inet_addr(PROXY_IP);

    if (connect(g_ctrlSock, (sockaddr*)&proxyAddr, sizeof(proxyAddr)) != 0) {
        closesocket(g_ctrlSock);
        g_ctrlSock = INVALID_SOCKET;
        return false;
    }

    bool hasAuth = (PROXY_USER[0] != '\0');
    uint8_t greeting[4] = { 0x05, (uint8_t)(hasAuth ? 2 : 1), 0x00, 0x02 };
    send(g_ctrlSock, (const char*)greeting, hasAuth ? 4 : 3, 0);

    uint8_t methodResp[2] = {};
    if (recv(g_ctrlSock, (char*)methodResp, 2, 0) != 2 || methodResp[0] != 0x05) {
        closesocket(g_ctrlSock);
        g_ctrlSock = INVALID_SOCKET;
        return false;
    }

    // Username/Password sub-negotiation (RFC 1929)
    if (methodResp[1] == 0x02) {
        uint8_t uLen = (uint8_t)strlen(PROXY_USER);
        uint8_t pLen = (uint8_t)strlen(PROXY_PASS);
        std::vector<uint8_t> authBuf;
        authBuf.push_back(0x01);
        authBuf.push_back(uLen);
        authBuf.insert(authBuf.end(), PROXY_USER, PROXY_USER + uLen);
        authBuf.push_back(pLen);
        authBuf.insert(authBuf.end(), PROXY_PASS, PROXY_PASS + pLen);

        send(g_ctrlSock, (const char*)authBuf.data(), (int)authBuf.size(), 0);
        uint8_t authResp[2] = {};
        if (recv(g_ctrlSock, (char*)authResp, 2, 0) != 2 || authResp[1] != 0x00) {
            closesocket(g_ctrlSock);
            g_ctrlSock = INVALID_SOCKET;
            return false;
        }
    } else if (methodResp[1] != 0x00) {
        closesocket(g_ctrlSock);
        g_ctrlSock = INVALID_SOCKET;
        return false;
    }

    // Request UDP ASSOCIATE (CMD = 0x03, ATYP = 0x01 IPv4 0.0.0.0:0)
    uint8_t udpReq[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    send(g_ctrlSock, (const char*)udpReq, sizeof(udpReq), 0);

    uint8_t udpResp[10] = {};
    if (recv(g_ctrlSock, (char*)udpResp, 10, 0) != 10 || udpResp[1] != 0x00 || udpResp[3] != 0x01) {
        closesocket(g_ctrlSock);
        g_ctrlSock = INVALID_SOCKET;
        return false;
    }

    memset(&g_relayAddr, 0, sizeof(g_relayAddr));
    g_relayAddr.sin_family = AF_INET;
    memcpy(&g_relayAddr.sin_addr.s_addr, &udpResp[4], 4);
    memcpy(&g_relayAddr.sin_port, &udpResp[8], 2);

    // If proxy returns 0.0.0.0, reuse the proxy's TCP IP address
    if (g_relayAddr.sin_addr.s_addr == 0) {
        g_relayAddr.sin_addr.s_addr = proxyAddr.sin_addr.s_addr;
    }

    g_relayReady = true;
    return true;
}

bool IsPrivateOrLoopback(uint32_t ipNetOrder) {
    uint32_t ip = ntohl(ipNetOrder);
    if ((ip & 0xFF000000) == 0x7F000000) return true; // 127.0.0.0/8
    if ((ip & 0xFF000000) == 0x0A000000) return true; // 10.0.0.0/8
    if ((ip & 0xFFF00000) == 0xAC100000) return true; // 172.16.0.0/12
    if ((ip & 0xFFFF0000) == 0xC0A80000) return true; // 192.168.0.0/16
    return false;
}

// Hooked sendto: wraps outbound game UDP packets in a 10-byte SOCKS5 UDP header
int WSAAPI HookedSendTo(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen) {
    if (to && to->sa_family == AF_INET && tolen >= (int)sizeof(sockaddr_in)) {
        const sockaddr_in* dest = (const sockaddr_in*)to;
        if (!IsPrivateOrLoopback(dest->sin_addr.s_addr)) {
            EnterCriticalSection(&g_lock);
            bool ok = InitSocks5UdpRelay();
            LeaveCriticalSection(&g_lock);

            if (ok) {
                std::vector<uint8_t> packet(10 + len);
                packet[0] = 0x00; // RSV
                packet[1] = 0x00; // RSV
                packet[2] = 0x00; // FRAG = 0
                packet[3] = 0x01; // ATYP = IPv4
                memcpy(&packet[4], &dest->sin_addr.s_addr, 4);
                memcpy(&packet[8], &dest->sin_port, 2);
                memcpy(&packet[10], buf, len);

                int sent = g_origSendTo(s, (const char*)packet.data(), (int)packet.size(), flags,
                                        (const sockaddr*)&g_relayAddr, sizeof(g_relayAddr));
                return (sent > 10) ? (sent - 10) : sent;
            }
        }
    }
    return g_origSendTo(s, buf, len, flags, to, tolen);
}

// Hooked recvfrom: strips the 10-byte SOCKS5 UDP header and restores the server's source IP/port
int WSAAPI HookedRecvFrom(SOCKET s, char* buf, int len, int flags, struct sockaddr* from, int* fromlen) {
    std::vector<uint8_t> tempBuf(len + 64);
    sockaddr_in srcAddr = {};
    int srcLen = sizeof(srcAddr);

    int recvd = g_origRecvFrom(s, (char*)tempBuf.data(), (int)tempBuf.size(), flags, (sockaddr*)&srcAddr, &srcLen);
    if (recvd > 10 && g_relayReady && srcAddr.sin_addr.s_addr == g_relayAddr.sin_addr.s_addr && tempBuf[3] == 0x01) {
        int payloadLen = recvd - 10;
        if (payloadLen > len) payloadLen = len;
        memcpy(buf, &tempBuf[10], payloadLen);

        if (from && fromlen && *fromlen >= (int)sizeof(sockaddr_in)) {
            sockaddr_in* outFrom = (sockaddr_in*)from;
            memset(outFrom, 0, sizeof(sockaddr_in));
            outFrom->sin_family = AF_INET;
            memcpy(&outFrom->sin_addr.s_addr, &tempBuf[4], 4);
            memcpy(&outFrom->sin_port, &tempBuf[8], 2);
            *fromlen = sizeof(sockaddr_in);
        }
        return payloadLen;
    }

    if (recvd > 0) {
        int copyLen = (recvd > len) ? len : recvd;
        memcpy(buf, tempBuf.data(), copyLen);
        if (from && fromlen && *fromlen >= srcLen) {
            memcpy(from, &srcAddr, srcLen);
            *fromlen = srcLen;
        }
        return copyLen;
    }
    return recvd;
}

// Patch Import Address Table (IAT) in the main game executable
void* PatchIAT(const char* targetDll, const char* funcName, void* newFunc) {
    HMODULE hMod = GetModuleHandleA(nullptr);
    auto* dosHeader = (PIMAGE_DOS_HEADER)hMod;
    auto* ntHeaders = (PIMAGE_NT_HEADERS)((uint8_t*)hMod + dosHeader->e_lfanew);

    DWORD importRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importRva) return nullptr;

    auto* importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((uint8_t*)hMod + importRva);
    while (importDesc->Name) {
        const char* dllName = (const char*)((uint8_t*)hMod + importDesc->Name);
        if (_stricmp(dllName, targetDll) == 0) {
            auto* origThunk = (PIMAGE_THUNK_DATA)((uint8_t*)hMod + importDesc->OriginalFirstThunk);
            auto* firstThunk = (PIMAGE_THUNK_DATA)((uint8_t*)hMod + importDesc->FirstThunk);

            while (origThunk->u1.AddressOfData) {
                if (!(origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    auto* importByName = (PIMAGE_IMPORT_BY_NAME)((uint8_t*)hMod + origThunk->u1.AddressOfData);
                    if (strcmp((char*)importByName->Name, funcName) == 0) {
                        DWORD oldProtect;
                        VirtualProtect(&firstThunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect);
                        void* origFunc = (void*)firstThunk->u1.Function;
                        firstThunk->u1.Function = (ULONG_PTR)newFunc;
                        VirtualProtect(&firstThunk->u1.Function, sizeof(void*), oldProtect, &oldProtect);
                        return origFunc;
                    }
                }
                origThunk++;
                firstThunk++;
            }
        }
        importDesc++;
    }
    return nullptr;
}

DWORD WINAPI InitThread(LPVOID) {
    InitializeCriticalSection(&g_lock);
    g_origSendTo   = (PFN_SENDTO)PatchIAT("ws2_32.dll", "sendto", (void*)HookedSendTo);
    g_origRecvFrom = (PFN_RECVFROM)PatchIAT("ws2_32.dll", "recvfrom", (void*)HookedRecvFrom);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_ctrlSock != INVALID_SOCKET) closesocket(g_ctrlSock);
        DeleteCriticalSection(&g_lock);
    }
    return TRUE;
}