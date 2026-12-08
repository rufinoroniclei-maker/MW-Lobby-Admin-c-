#pragma once

#include <QByteArray>
#include <QMap>
#include <QString>
#include <QStringList>

#include <cstddef>
#include <cstdint>
#include <vector>

struct X64RipReference {
    uintptr_t instructionAddress = 0;
    uintptr_t targetAddress = 0;
    QByteArray bytes;
    QString instruction;
};

struct X64DvarPointerSlot {
    QString dvarName;
    uintptr_t nameLoadInstructionAddress = 0;
    uintptr_t registrationCallAddress = 0;
    uintptr_t registrationCallTarget = 0;
    uintptr_t storeInstructionAddress = 0;
    uintptr_t slotAddress = 0;
};

struct X64DisassemblySummary {
    bool available = false;
    bool complete = false;
    size_t instructionCount = 0;
    size_t bytesDecoded = 0;
    size_t directCallCount = 0;
    size_t indirectCallCount = 0;
    size_t directBranchCount = 0;
    size_t ripRelativeOperandCount = 0;
    QString error;
    QStringList relevantInstructions;
};

// Pure buffer disassembly only. This function never opens a process or writes
// memory; callers must supply bytes already obtained through a read-only path.
X64DisassemblySummary disassembleX64ReadOnly(
    const QByteArray& code,
    uintptr_t baseAddress,
    const QMap<uintptr_t, QString>& knownTargets = {},
    size_t maxOutputLines = 160);

std::vector<X64RipReference> findX64RipRelativeReferences(
    const QByteArray& code,
    uintptr_t baseAddress,
    const QMap<uintptr_t, QString>& targetLabels,
    size_t maxReferences = 2048);

std::vector<X64DvarPointerSlot> findX64DvarPointerSlots(
    const QByteArray& functionCode,
    uintptr_t functionBase,
    const QMap<uintptr_t, QString>& knownDvarNameAddresses,
    size_t maxResults = 256);

bool runCapstoneX64SelfTests(QString* failure);


// Verifies an instruction at an exact address inside a supplied function buffer.
// These predicates are pure decoding helpers and never access process memory.
bool x64IsShortConditionalJumpAt(
    const QByteArray& functionCode, uintptr_t functionBase, uintptr_t instructionAddress);
// Verifies a 6-byte near Jcc and an exact patch to its first rel32 byte.
bool x64IsNearConditionalJumpRel32LowByteAt(
    const QByteArray& functionCode, uintptr_t functionBase,
    uintptr_t instructionAddress, uintptr_t patchAddress,
    const QByteArray& expectedInstructionBytes);
// Ensures an exact byte span from an instruction boundary contains only
// complete x64 instructions; useful before replacing a short function body.
bool x64HasCompleteInstructionSpanAt(
    const QByteArray& functionCode, uintptr_t functionBase,
    uintptr_t instructionAddress, std::size_t spanBytes);
bool x64IsDirectRelativeCall5At(
    const QByteArray& functionCode, uintptr_t functionBase, uintptr_t instructionAddress);
