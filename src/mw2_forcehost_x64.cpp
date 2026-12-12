#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

#include "mw2_forcehost_profile.h"

namespace {
using namespace mw2fh;

volatile LONG g_initialized = 0;
volatile LONG g_patchResolved = 0;
volatile LONG g_requestedEnabled = 0;
volatile LONG g_patchApplied = 0;
volatile LONG g_lastError = ErrorNone;
std::uintptr_t g_loopbackBranch = 0;

struct ParsedPattern {
    std::vector<int> bytes;
};

bool isReadableRange(const void* address, std::size_t size) {
    if (!address || size == 0) return false;
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) != sizeof(info) ||
        info.State != MEM_COMMIT || (info.Protect & PAGE_GUARD) ||
        (info.Protect & PAGE_NOACCESS)) return false;
    const auto start = reinterpret_cast<std::uintptr_t>(address);
    const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    if (start < base || size > info.RegionSize ||
        start - base > info.RegionSize - size) return false;
    return true;
}

bool parsePattern(const char* text, ParsedPattern* output) {
    if (!text || !output) return false;
    output->bytes.clear();
    std::istringstream input(text);
    std::string token;
    while (input >> token) {
        if (token == "?" || token == "??") {
            output->bytes.push_back(-1);
            continue;
        }
        if (token.size() != 2) return false;
        char* end = nullptr;
        const unsigned long value = std::strtoul(token.c_str(), &end, 16);
        if (!end || *end || value > 0xFF) return false;
        output->bytes.push_back(static_cast<int>(value));
    }
    return !output->bytes.empty();
}

bool matchesPattern(const unsigned char* bytes, const ParsedPattern& pattern) {
    for (std::size_t i = 0; i < pattern.bytes.size(); ++i) {
        const int expected = pattern.bytes[i];
        if (expected >= 0 && bytes[i] != static_cast<unsigned char>(expected))
            return false;
    }
    return true;
}

bool findUniqueExecutablePattern(std::uintptr_t imageBase,
                                 std::size_t imageSize,
                                 const char* patternText,
                                 std::uintptr_t* matchAddress) {
    if (!imageBase || !imageSize || !matchAddress) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!isReadableRange(dos, sizeof(*dos)) ||
        dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<std::size_t>(dos->e_lfanew) >
            imageSize - sizeof(IMAGE_NT_HEADERS64)) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (!isReadableRange(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.SizeOfImage > imageSize) return false;

    ParsedPattern pattern;
    if (!parsePattern(patternText, &pattern)) return false;

    const auto* sections = IMAGE_FIRST_SECTION(nt);
    std::uintptr_t found = 0;
    unsigned int count = 0;
    for (unsigned int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& section = sections[i];
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        const std::size_t sectionSize = section.Misc.VirtualSize
            ? section.Misc.VirtualSize : section.SizeOfRawData;
        if (section.VirtualAddress >= nt->OptionalHeader.SizeOfImage ||
            sectionSize > nt->OptionalHeader.SizeOfImage - section.VirtualAddress ||
            sectionSize < pattern.bytes.size()) continue;
        const auto* bytes = reinterpret_cast<const unsigned char*>(
            imageBase + section.VirtualAddress);
        if (!isReadableRange(bytes, sectionSize)) continue;
        const std::size_t last = sectionSize - pattern.bytes.size();
        for (std::size_t offset = 0; offset <= last; ++offset) {
            if (!matchesPattern(bytes + offset, pattern)) continue;
            found = imageBase + section.VirtualAddress + offset;
            if (++count > 1) return false;
        }
    }
    if (count != 1) return false;
    *matchAddress = found;
    return true;
}

bool validateContainingFunction(std::uintptr_t imageBase,
                                std::size_t imageSize,
                                std::uintptr_t patternAddress,
                                std::size_t patternLength) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!isReadableRange(dos, sizeof(*dos)) || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew <= 0 ||
        static_cast<std::size_t>(dos->e_lfanew) >
            imageSize - sizeof(IMAGE_NT_HEADERS64)) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (!isReadableRange(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE)
        return false;
    const auto& directory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!directory.VirtualAddress || directory.Size < sizeof(RUNTIME_FUNCTION) ||
        directory.VirtualAddress >= imageSize ||
        directory.Size > imageSize - directory.VirtualAddress) return false;

    ParsedPattern prologue;
    if (!parsePattern(kPartyHostTestPotentialHostPrologue, &prologue))
        return false;

    const auto patternRva = patternAddress - imageBase;
    const auto* entries = reinterpret_cast<const RUNTIME_FUNCTION*>(
        imageBase + directory.VirtualAddress);
    if (!isReadableRange(entries, directory.Size))
        return false;
    const std::size_t count = directory.Size / sizeof(RUNTIME_FUNCTION);
    unsigned int matches = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto& entry = entries[i];
        if (entry.BeginAddress > patternRva || entry.EndAddress <= patternRva)
            continue;
        if (patternRva - entry.BeginAddress != kPartyHostLoopbackFunctionOffset ||
            entry.EndAddress <= entry.BeginAddress ||
            patternLength + 2 > entry.EndAddress - patternRva)
            return false;
        const auto* functionStart = reinterpret_cast<const unsigned char*>(
            imageBase + entry.BeginAddress);
        if (!isReadableRange(functionStart, prologue.bytes.size()) ||
            !matchesPattern(functionStart, prologue))
            return false;
        ++matches;
    }
    return matches == 1;
}

void setError(Error error) {
    InterlockedExchange(&g_lastError, static_cast<LONG>(error));
}

bool resolveCandidatePatch() {
    const auto imageBase = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    if (!imageBase) {
        setError(ErrorInvalidImage);
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!isReadableRange(dos, sizeof(*dos)) || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew <= 0) {
        setError(ErrorInvalidImage);
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (!isReadableRange(nt, sizeof(*nt)) || nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        setError(ErrorInvalidImage);
        return false;
    }
    const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
    std::uintptr_t patternAddress = 0;
    if (!findUniqueExecutablePattern(imageBase, imageSize,
                                     kPartyHostLoopbackTestPattern,
                                     &patternAddress)) {
        setError(ErrorCandidatePattern);
        return false;
    }

    ParsedPattern loopbackPattern;
    if (!parsePattern(kPartyHostLoopbackTestPattern, &loopbackPattern) ||
        !validateContainingFunction(imageBase, imageSize, patternAddress,
                                     loopbackPattern.bytes.size())) {
        setError(ErrorCandidateFunction);
        return false;
    }

    const auto branch = patternAddress + kPartyHostLoopbackBranchOffset;
    const auto* bytes = reinterpret_cast<const unsigned char*>(patternAddress);
    if (!isReadableRange(bytes, loopbackPattern.bytes.size() + 2) ||
        bytes[kPartyHostLoopbackBranchOffset] != kPartyHostLoopbackBranchOriginal ||
        bytes[kPartyHostLoopbackBranchOffset + 1] != 0x12 ||
        bytes[loopbackPattern.bytes.size()] != 0xB0 ||
        bytes[loopbackPattern.bytes.size() + 1] != 0x01) {
        setError(ErrorCandidatePattern);
        return false;
    }
    g_loopbackBranch = branch;
    InterlockedExchange(&g_patchResolved, 1);
    InterlockedExchange(&g_lastError, ErrorNone);
    return true;
}

bool writeCandidatePatch(bool enable) {
    if (!g_loopbackBranch) {
        setError(ErrorCandidateFunction);
        return false;
    }
    auto* branch = reinterpret_cast<volatile unsigned char*>(g_loopbackBranch);
    const unsigned char expected = enable
        ? kPartyHostLoopbackBranchOriginal : kPartyHostLoopbackBranchPatched;
    const unsigned char replacement = enable
        ? kPartyHostLoopbackBranchPatched : kPartyHostLoopbackBranchOriginal;

    if (!isReadableRange(const_cast<const unsigned char*>(branch), 1)) {
        setError(ErrorPatchProtection);
        return false;
    }
    const unsigned char current = *branch;
    if (current == replacement) {
        InterlockedExchange(&g_patchApplied, enable ? 1 : 0);
        InterlockedExchange(&g_lastError, ErrorNone);
        return true;
    }
    if (current != expected) {
        setError(ErrorPatchConflict);
        return false;
    }

    DWORD oldProtection = 0;
    if (!VirtualProtect(const_cast<unsigned char*>(branch), 1,
                        PAGE_EXECUTE_READWRITE, &oldProtection)) {
        setError(ErrorPatchProtection);
        return false;
    }

    *branch = replacement;
    FlushInstructionCache(GetCurrentProcess(),
                          const_cast<const unsigned char*>(branch), 1);

    DWORD ignored = 0;
    const BOOL protectionRestored = VirtualProtect(
        const_cast<unsigned char*>(branch), 1, oldProtection, &ignored);
    if (*branch != replacement || !protectionRestored) {
        setError(ErrorPatchProtection);
        return false;
    }

    InterlockedExchange(&g_patchApplied, enable ? 1 : 0);
    InterlockedExchange(&g_lastError, ErrorNone);
    return true;
}

DWORD composeStatus() {
    DWORD status = 0;
    if (InterlockedCompareExchange(&g_initialized, 0, 0))
        status |= StatusInitialized;
    if (InterlockedCompareExchange(&g_patchResolved, 0, 0))
        status |= StatusProfileResolved; // Unique signature, function boundary and byte pre-image verified.
    if (InterlockedCompareExchange(&g_requestedEnabled, 0, 0))
        status |= StatusRequestedEnabled;
    if (InterlockedCompareExchange(&g_patchApplied, 0, 0))
        status |= StatusPatchActive; // One-byte loopback exception bypass is active.
    const DWORD error = static_cast<DWORD>(
        InterlockedCompareExchange(&g_lastError, 0, 0));
    if (error != ErrorNone)
        status |= StatusFailed | ((error & 0x7FFFu) << 16);
    return status;
}
} // namespace

extern "C" __declspec(dllexport) DWORD WINAPI MW2ForceHost_Initialize(LPVOID) {
    if (!InterlockedCompareExchange(&g_initialized, 0, 0)) {
        if (!resolveCandidatePatch()) return composeStatus();
        InterlockedExchange(&g_initialized, 1);
    }
    return composeStatus();
}

extern "C" __declspec(dllexport) DWORD WINAPI MW2ForceHost_SetEnabled(LPVOID enabled) {
    if (!InterlockedCompareExchange(&g_patchResolved, 0, 0))
        return 0;
    const bool activate = reinterpret_cast<std::uintptr_t>(enabled) != 0;
    InterlockedExchange(&g_requestedEnabled, activate ? 1 : 0);
    if (!writeCandidatePatch(activate)) {
        InterlockedExchange(&g_requestedEnabled, 0);
        return 0;
    }
    return 1;
}

extern "C" __declspec(dllexport) DWORD WINAPI MW2ForceHost_GetStatus(LPVOID) {
    return composeStatus();
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(instance);
    return TRUE;
}
