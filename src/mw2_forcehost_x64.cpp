#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstdlib>
#include <atomic>
#include <vector>
#include <string>
#include <sstream>
#include <cstring>
#include <cerrno>
#include <limits>

#include <MinHook.h>
#include "mw2_forcehost_profile.h"

namespace {

using namespace mw2fh;
using DvarGetVariantStringFn = const char* (__fastcall*)(const char*);
using DvarSetFromStringByNameFn = void (__fastcall*)(const char*, const char*);
using DvarRegisterBoolFn = Dvar* (__fastcall*)(const char*, bool, unsigned short, const char*);
using PartyHostFrameFn = void (__fastcall*)(void*, int, int);

DvarGetVariantStringFn g_dvarGetVariantString = nullptr;
DvarSetFromStringByNameFn g_dvarSetFromStringByName = nullptr;
DvarRegisterBoolFn g_dvarRegisterBool = nullptr;
Dvar* g_forceHostDvar = nullptr;
bool g_forceHostOriginalValue = false;
bool g_forceHostOriginalCaptured = false;
PartyHostFrameFn g_originalPartyHostFrame = nullptr;
void* g_partyHostFrameAddress = nullptr;
volatile LONG g_initialized = 0;
volatile LONG g_hookInstalled = 0;
volatile LONG g_requestedEnabled = 0;
volatile LONG g_settingsApplied = 0;
volatile LONG g_hostStateKnown = 0;
volatile LONG g_weAreHost = 0;
volatile LONG g_lastError = ErrorNone;
std::int32_t* g_svsClientCount = nullptr;

struct SavedSettings {
    bool valid = false;
    std::string connectTimeoutValue;
    std::string matchedPlayerCountValue;
    std::string searchPauseTimeValue;
    std::string maxTeamDiffValue;
    SessionData* session = nullptr;
    std::int32_t publicSlotsValue = 0;
} g_saved;

struct ParsedPattern {
    std::vector<int> bytes;
};

bool parsePattern(const char* text, ParsedPattern* output) {
    if (!text || !output)
        return false;
    output->bytes.clear();
    std::istringstream input(text);
    std::string token;
    while (input >> token) {
        if (token == "?" || token == "??") {
            output->bytes.push_back(-1);
            continue;
        }
        if (token.size() != 2)
            return false;
        char* end = nullptr;
        const unsigned long value = std::strtoul(token.c_str(), &end, 16);
        if (!end || *end != '\0' || value > 0xFF)
            return false;
        output->bytes.push_back(static_cast<int>(value));
    }
    return !output->bytes.empty();
}

bool patternMatches(const unsigned char* candidate, const ParsedPattern& pattern) {
    for (std::size_t i = 0; i < pattern.bytes.size(); ++i) {
        const int expected = pattern.bytes[i];
        if (expected >= 0 && candidate[i] != static_cast<unsigned char>(expected))
            return false;
    }
    return true;
}

bool findUniqueExecutablePattern(std::uintptr_t imageBase, std::size_t imageSize,
                                 const char* text, std::uintptr_t* result) {
    if (!imageBase || !imageSize || !result)
        return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew <= 0 ||
        static_cast<std::size_t>(dos->e_lfanew) >
            imageSize - sizeof(IMAGE_NT_HEADERS64))
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.SizeOfImage > imageSize)
        return false;

    ParsedPattern pattern;
    if (!parsePattern(text, &pattern))
        return false;

    const auto* sections = IMAGE_FIRST_SECTION(nt);
    std::uintptr_t found = 0;
    unsigned int count = 0;

    for (unsigned int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& section = sections[i];
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
            continue;

        const std::size_t sectionSize = section.Misc.VirtualSize
            ? section.Misc.VirtualSize : section.SizeOfRawData;
        if (section.VirtualAddress >= nt->OptionalHeader.SizeOfImage ||
            sectionSize > nt->OptionalHeader.SizeOfImage - section.VirtualAddress ||
            sectionSize < pattern.bytes.size())
            continue;

        const auto* bytes = reinterpret_cast<const unsigned char*>(
            imageBase + section.VirtualAddress);
        const std::size_t last = sectionSize - pattern.bytes.size();
        for (std::size_t offset = 0; offset <= last; ++offset) {
            if (!patternMatches(bytes + offset, pattern))
                continue;
            found = imageBase + section.VirtualAddress + offset;
            if (++count > 1)
                return false;
        }
    }

    if (count != 1)
        return false;
    *result = found;
    return true;
}

bool isRuntimeFunctionEntry(std::uintptr_t imageBase, std::size_t imageSize,
                            std::uintptr_t functionAddress,
                            std::size_t signatureSize) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<std::size_t>(dos->e_lfanew) >
            imageSize - sizeof(IMAGE_NT_HEADERS64))
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    const IMAGE_DATA_DIRECTORY& directory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!directory.VirtualAddress || directory.Size < sizeof(RUNTIME_FUNCTION) ||
        directory.VirtualAddress >= imageSize ||
        directory.Size > imageSize - directory.VirtualAddress)
        return false;

    const auto* entries = reinterpret_cast<const RUNTIME_FUNCTION*>(
        imageBase + directory.VirtualAddress);
    const std::size_t count = directory.Size / sizeof(RUNTIME_FUNCTION);
    const std::uintptr_t rva = functionAddress - imageBase;
    unsigned int matches = 0;

    for (std::size_t i = 0; i < count; ++i) {
        const auto& entry = entries[i];
        if (entry.BeginAddress != rva)
            continue;
        if (entry.EndAddress <= entry.BeginAddress ||
            signatureSize > entry.EndAddress - entry.BeginAddress)
            return false;
        ++matches;
    }
    return matches == 1;
}

bool isMemoryRange(const void* address, std::size_t size, bool writeAccess) {
    if (!address || size == 0)
        return false;

    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) != sizeof(info) ||
        info.State != MEM_COMMIT || (info.Protect & PAGE_GUARD) != 0 ||
        (info.Protect & PAGE_NOACCESS) != 0)
        return false;

    const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(address);
    const std::uintptr_t regionStart = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    if (start < regionStart || size > info.RegionSize ||
        start - regionStart > info.RegionSize - size)
        return false;

    if (!writeAccess)
        return true;

    const DWORD protect = info.Protect & 0xFF;
    return protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
           protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
}

bool resolveRipRelativeGlobal(std::uintptr_t instruction,
                              std::size_t displacementOffset,
                              std::size_t instructionEndOffset,
                              std::uintptr_t* target) {
    if (!target || !isMemoryRange(reinterpret_cast<void*>(instruction),
                                  instructionEndOffset, false))
        return false;
    std::int32_t displacement = 0;
    std::memcpy(&displacement,
                reinterpret_cast<const void*>(instruction + displacementOffset),
                sizeof(displacement));
    const std::intptr_t next = static_cast<std::intptr_t>(
        instruction + instructionEndOffset);
    const std::intptr_t resolved = next + displacement;
    if (resolved <= 0)
        return false;
    *target = static_cast<std::uintptr_t>(resolved);
    return isMemoryRange(reinterpret_cast<void*>(*target), sizeof(std::int32_t), false);
}

DWORD composeStatus() {
    DWORD value = 0;
    if (InterlockedCompareExchange(&g_initialized, 0, 0))
        value |= StatusInitialized;
    if (InterlockedCompareExchange(&g_hookInstalled, 0, 0))
        value |= StatusHookInstalled;
    if (InterlockedCompareExchange(&g_requestedEnabled, 0, 0))
        value |= StatusRequestedEnabled;
    if (InterlockedCompareExchange(&g_settingsApplied, 0, 0))
        value |= StatusSettingsApplied;
    if (InterlockedCompareExchange(&g_hostStateKnown, 0, 0))
        value |= StatusHostStateKnown;
    if (InterlockedCompareExchange(&g_weAreHost, 0, 0))
        value |= StatusWeAreHost;
    const DWORD error = static_cast<DWORD>(
        InterlockedCompareExchange(&g_lastError, 0, 0));
    if (error != ErrorNone)
        value |= StatusFailed | ((error & 0x7FFFu) << 16);
    return value;
}

void setError(Error error) {
    InterlockedExchange(&g_lastError, static_cast<LONG>(error));
}

bool readBoundedString(const char* value, std::string* output,
                      std::size_t maximumLength = 96) {
    if (!value || !output)
        return false;
    output->clear();
    for (std::size_t i = 0; i < maximumLength; ++i) {
        if (!isMemoryRange(value + i, 1, false))
            return false;
        const char ch = value[i];
        if (ch == '\0')
            return !output->empty();
        output->push_back(ch);
    }
    return false;
}

bool readDvarString(const char* name, std::string* output) {
    if (!g_dvarGetVariantString || !name || !output)
        return false;
    const char* result = g_dvarGetVariantString(name);
    return readBoundedString(result, output);
}

bool parseDvarInteger(const std::string& text, std::int32_t* output) {
    if (!output || text.empty())
        return false;
    errno = 0;
    char* end = nullptr;
    const long value = std::strtol(text.c_str(), &end, 10);
    if (errno != 0 || !end || end == text.c_str() || *end != '\0' ||
        value < (std::numeric_limits<std::int32_t>::min)() ||
        value > (std::numeric_limits<std::int32_t>::max)())
        return false;
    *output = static_cast<std::int32_t>(value);
    return true;
}

bool setDvarString(const char* name, const std::string& value) {
    if (!g_dvarSetFromStringByName || !name || value.empty())
        return false;
    g_dvarSetFromStringByName(name, value.c_str());
    std::string actual;
    return readDvarString(name, &actual) && actual == value;
}

bool restoreSavedSettings(SessionData* currentSession) {
    bool restored = true;
    if (g_saved.valid) {
        restored = setDvarString("party_connectTimeout", g_saved.connectTimeoutValue) && restored;
        restored = setDvarString("party_matchedPlayerCount", g_saved.matchedPlayerCountValue) && restored;
        restored = setDvarString("party_searchPauseTime", g_saved.searchPauseTimeValue) && restored;
        restored = setDvarString("party_maxTeamDiff", g_saved.maxTeamDiffValue) && restored;

        SessionData* sessionToRestore = currentSession
            ? currentSession : g_saved.session;
        if (sessionToRestore) {
            auto* publicSlots = reinterpret_cast<std::int32_t*>(
                reinterpret_cast<std::uintptr_t>(sessionToRestore) +
                offsetof(SessionData, dyn) +
                offsetof(SessionDynamicData, publicSlots));
            if (isMemoryRange(publicSlots, sizeof(*publicSlots), true))
                *publicSlots = g_saved.publicSlotsValue;
            else
                restored = false;
        }
    }

    if (g_forceHostDvar && isMemoryRange(g_forceHostDvar, sizeof(Dvar), true) &&
        g_forceHostDvar->type == DvarTypeBool && g_forceHostOriginalCaptured) {
        g_forceHostDvar->current.enabled = g_forceHostOriginalValue;
    }

    if (restored) {
        g_saved = SavedSettings{};
        g_forceHostOriginalCaptured = false;
        InterlockedExchange(&g_settingsApplied, 0);
    } else {
        setError(ErrorMemoryRange);
    }
    return restored;
}

void applyForceHost(void* party) {
    if (!party || !isMemoryRange(party, sizeof(PartyDataPrefix), true))
        return;

    if (!g_forceHostDvar && g_dvarRegisterBool) {
        g_forceHostDvar = g_dvarRegisterBool(
            "force_host", false, 0,
            "Forces the local player to be the host of the lobby.");
    }

    if (!g_forceHostDvar ||
        !isMemoryRange(g_forceHostDvar, sizeof(Dvar), true) ||
        g_forceHostDvar->type != DvarTypeBool) {
        setError(ErrorMissingDvar);
        return;
    }

    if (!g_forceHostOriginalCaptured) {
        g_forceHostOriginalValue = g_forceHostDvar->current.enabled;
        g_forceHostOriginalCaptured = true;
    }

    const bool enabled = InterlockedCompareExchange(&g_requestedEnabled, 0, 0) != 0;
    g_forceHostDvar->current.enabled = enabled;

    auto* partyPrefix = reinterpret_cast<PartyDataPrefix*>(party);
    SessionData* session = partyPrefix->session;
    if (!enabled) {
        restoreSavedSettings(session);
        return;
    }
    if (!session) {
        setError(ErrorInvalidSession);
        return;
    }

    auto* publicSlots = reinterpret_cast<std::int32_t*>(
        reinterpret_cast<std::uintptr_t>(session) +
        offsetof(SessionData, dyn) +
        offsetof(SessionDynamicData, publicSlots));

    if (!isMemoryRange(session, sizeof(SessionData), true) ||
        !isMemoryRange(publicSlots, sizeof(*publicSlots), true)) {
        setError(ErrorInvalidSession);
        return;
    }

    std::string maxPlayersText;
    std::string connectTimeoutText;
    std::string matchedPlayerCountText;
    std::string searchPauseTimeText;
    std::string maxTeamDiffText;

    if (!readDvarString("party_maxplayers", &maxPlayersText)) {
        setError(ErrorMissingDvar);
        return;
    }

    std::int32_t maximum = 0;
    if (!parseDvarInteger(maxPlayersText, &maximum) ||
        maximum < 1 || maximum > 18) {
        setError(ErrorInvalidMaxPlayers);
        return;
    }

    if (!g_saved.valid) {
        if (!readDvarString("party_connectTimeout", &connectTimeoutText) ||
            !readDvarString("party_matchedPlayerCount", &matchedPlayerCountText) ||
            !readDvarString("party_searchPauseTime", &searchPauseTimeText) ||
            !readDvarString("party_maxTeamDiff", &maxTeamDiffText)) {
            setError(ErrorMissingDvar);
            return;
        }

        std::int32_t ignored = 0;
        if (!parseDvarInteger(connectTimeoutText, &ignored) ||
            !parseDvarInteger(matchedPlayerCountText, &ignored) ||
            !parseDvarInteger(searchPauseTimeText, &ignored) ||
            !parseDvarInteger(maxTeamDiffText, &ignored)) {
            setError(ErrorInvalidDvarType);
            return;
        }

        g_saved.connectTimeoutValue = connectTimeoutText;
        g_saved.matchedPlayerCountValue = matchedPlayerCountText;
        g_saved.searchPauseTimeValue = searchPauseTimeText;
        g_saved.maxTeamDiffValue = maxTeamDiffText;
        g_saved.valid = true;
    }

    if (g_saved.session != session) {
        g_saved.session = session;
        g_saved.publicSlotsValue = *publicSlots;
    }

    // Retail x64 PartyHost_Frame policy from the public reference source.
    *publicSlots = maximum;
    const std::string maximumText = std::to_string(maximum);
    const bool applied =
        setDvarString("party_connectTimeout", "0") &&
        setDvarString("party_matchedPlayerCount", maximumText) &&
        setDvarString("party_searchPauseTime", "2147483647") &&
        setDvarString("party_maxTeamDiff", "18");

    if (!applied) {
        restoreSavedSettings(session);
        setError(ErrorMissingDvar);
        return;
    }

    InterlockedExchange(&g_settingsApplied, 1);
    InterlockedExchange(&g_lastError, ErrorNone);
}

void __fastcall PartyHostFrameHook(void* party,
                                   int localControllerIndex,
                                   int localClientNum) {
    applyForceHost(party);

    if (g_svsClientCount &&
        isMemoryRange(g_svsClientCount, sizeof(*g_svsClientCount), false)) {
        InterlockedExchange(&g_hostStateKnown, 1);
        InterlockedExchange(&g_weAreHost, *g_svsClientCount > 0 ? 1 : 0);
    } else {
        InterlockedExchange(&g_hostStateKnown, 0);
        InterlockedExchange(&g_weAreHost, 0);
    }

    if (g_originalPartyHostFrame)
        g_originalPartyHostFrame(party, localControllerIndex, localClientNum);
}

bool resolveProfile() {
    const std::uintptr_t imageBase =
        reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
    if (!imageBase)
        return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    if (!isMemoryRange(dos, sizeof(*dos), false) ||
        dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        imageBase + static_cast<std::uintptr_t>(dos->e_lfanew));
    if (!isMemoryRange(nt, sizeof(*nt), false) ||
        nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    const std::size_t imageSize = nt->OptionalHeader.SizeOfImage;
    if (imageSize < sizeof(IMAGE_DOS_HEADER))
        return false;

    std::uintptr_t partyHost = 0;
    if (!findUniqueExecutablePattern(imageBase, imageSize,
                                     kPartyHostFramePattern, &partyHost)) {
        setError(ErrorPartyHostSignature);
        return false;
    }
    ParsedPattern partyPattern;
    parsePattern(kPartyHostFramePattern, &partyPattern);
    if (!isRuntimeFunctionEntry(imageBase, imageSize,
                                partyHost, partyPattern.bytes.size())) {
        setError(ErrorPartyHostSignature);
        return false;
    }

    std::uintptr_t getVariantString = 0;
    if (!findUniqueExecutablePattern(imageBase, imageSize,
                                     kDvarGetVariantStringPattern, &getVariantString)) {
        setError(ErrorDvarGetVariantStringSignature);
        return false;
    }
    ParsedPattern getStringPattern;
    parsePattern(kDvarGetVariantStringPattern, &getStringPattern);
    if (!isRuntimeFunctionEntry(imageBase, imageSize,
                                getVariantString, getStringPattern.bytes.size())) {
        setError(ErrorDvarGetVariantStringSignature);
        return false;
    }

    std::uintptr_t setFromString = 0;
    if (!findUniqueExecutablePattern(imageBase, imageSize,
                                     kDvarSetFromStringByNamePattern, &setFromString)) {
        setError(ErrorDvarSetFromStringSignature);
        return false;
    }
    ParsedPattern setStringPattern;
    parsePattern(kDvarSetFromStringByNamePattern, &setStringPattern);
    if (!isRuntimeFunctionEntry(imageBase, imageSize,
                                setFromString, setStringPattern.bytes.size())) {
        setError(ErrorDvarSetFromStringSignature);
        return false;
    }

    std::uintptr_t registerBool = 0;
    if (!findUniqueExecutablePattern(imageBase, imageSize,
                                     kDvarRegisterBoolPattern, &registerBool)) {
        setError(ErrorDvarRegisterSignature);
        return false;
    }
    ParsedPattern registerPattern;
    parsePattern(kDvarRegisterBoolPattern, &registerPattern);
    if (!isRuntimeFunctionEntry(imageBase, imageSize,
                                registerBool, registerPattern.bytes.size())) {
        setError(ErrorDvarRegisterSignature);
        return false;
    }

    g_partyHostFrameAddress = reinterpret_cast<void*>(partyHost);
    g_dvarGetVariantString = reinterpret_cast<DvarGetVariantStringFn>(getVariantString);
    g_dvarSetFromStringByName = reinterpret_cast<DvarSetFromStringByNameFn>(setFromString);
    g_dvarRegisterBool = reinterpret_cast<DvarRegisterBoolFn>(registerBool);

    std::uintptr_t hostCountFunction = 0;
    if (findUniqueExecutablePattern(imageBase, imageSize,
                                    kSvsClientCountPattern, &hostCountFunction)) {
        ParsedPattern hostCountPattern;
        if (parsePattern(kSvsClientCountPattern, &hostCountPattern) &&
            isRuntimeFunctionEntry(imageBase, imageSize,
                                   hostCountFunction, hostCountPattern.bytes.size())) {
            std::uintptr_t globalAddress = 0;
            if (resolveRipRelativeGlobal(hostCountFunction, 12, 16, &globalAddress))
                g_svsClientCount = reinterpret_cast<std::int32_t*>(globalAddress);
        }
    }

    return true;
}

bool installHook() {
    if (!kSteamX64ForceHostRuntimeValidated) {
        setError(ErrorProfileNotValidated);
        return false;
    }
    if (InterlockedCompareExchange(&g_hookInstalled, 0, 0))
        return true;
    if (!resolveProfile()) {
        if (InterlockedCompareExchange(&g_lastError, 0, 0) == ErrorNone)
            setError(ErrorInvalidImage);
        return false;
    }

    const MH_STATUS initResult = MH_Initialize();
    if (initResult != MH_OK && initResult != MH_ERROR_ALREADY_INITIALIZED) {
        setError(ErrorMinHookInitialize);
        return false;
    }

    const MH_STATUS createResult = MH_CreateHook(
        g_partyHostFrameAddress,
        reinterpret_cast<void*>(&PartyHostFrameHook),
        reinterpret_cast<void**>(&g_originalPartyHostFrame));
    if (createResult != MH_OK && createResult != MH_ERROR_ALREADY_CREATED) {
        setError(ErrorMinHookCreate);
        return false;
    }

    const MH_STATUS enableResult = MH_EnableHook(g_partyHostFrameAddress);
    if (enableResult != MH_OK && enableResult != MH_ERROR_ENABLED) {
        setError(ErrorMinHookEnable);
        return false;
    }

    InterlockedExchange(&g_initialized, 1);
    InterlockedExchange(&g_hookInstalled, 1);
    InterlockedExchange(&g_hostStateKnown, g_svsClientCount ? 1 : 0);
    InterlockedExchange(&g_lastError, ErrorNone);
    return true;
}

} // namespace

extern "C" __declspec(dllexport) DWORD WINAPI MW2ForceHost_Initialize(LPVOID) {
    installHook();
    return composeStatus();
}

extern "C" __declspec(dllexport) DWORD WINAPI MW2ForceHost_SetEnabled(LPVOID enabled) {
    if (!InterlockedCompareExchange(&g_hookInstalled, 0, 0))
        return 0;
    InterlockedExchange(&g_requestedEnabled,
                        reinterpret_cast<std::uintptr_t>(enabled) != 0 ? 1 : 0);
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
