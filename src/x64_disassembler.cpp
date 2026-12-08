#include "x64_disassembler.h"

#include <capstone/capstone.h>
#include <capstone/x86.h>

#include <algorithm>
#include <limits>
#include <vector>

namespace {

bool addSignedDisplacement(uintptr_t base, int64_t displacement, uintptr_t* result) {
    if (!result)
        return false;
    if (displacement >= 0) {
        const uintptr_t amount = static_cast<uintptr_t>(displacement);
        if (base > (std::numeric_limits<uintptr_t>::max)() - amount)
            return false;
        *result = base + amount;
        return true;
    }

    const uint64_t amount = static_cast<uint64_t>(-(displacement + 1)) + 1;
    if (base < amount)
        return false;
    *result = base - static_cast<uintptr_t>(amount);
    return true;
}

QString hexBytes(const uint8_t* bytes, uint16_t size) {
    QStringList parts;
    parts.reserve(size);
    for (uint16_t i = 0; i < size; ++i)
        parts.append(QStringLiteral("%1").arg(static_cast<unsigned int>(bytes[i]), 2, 16, QLatin1Char('0')).toUpper());
    return parts.join(QLatin1Char(' '));
}

QString formatAddress(uintptr_t address) {
    return QStringLiteral("0x%1").arg(static_cast<qulonglong>(address), 0, 16);
}

bool isGroup(csh handle, const cs_insn& instruction, uint8_t group) {
    return instruction.detail && cs_insn_group(handle, &instruction, group);
}

} // namespace

X64DisassemblySummary disassembleX64ReadOnly(
    const QByteArray& code,
    uintptr_t baseAddress,
    const QMap<uintptr_t, QString>& knownTargets,
    size_t maxOutputLines) {
    X64DisassemblySummary summary;
    if (code.isEmpty() || !baseAddress || maxOutputLines == 0) {
        summary.error = QStringLiteral("Buffer vazio, endereco base invalido ou limite de saida zero");
        return summary;
    }

    csh handle = 0;
    const cs_err openError = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
    if (openError != CS_ERR_OK) {
        summary.error = QStringLiteral("cs_open falhou: %1").arg(cs_strerror(openError));
        return summary;
    }

    const cs_err detailError = cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    if (detailError != CS_ERR_OK) {
        summary.error = QStringLiteral("CS_OPT_DETAIL falhou: %1").arg(cs_strerror(detailError));
        cs_close(&handle);
        return summary;
    }

    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(
        handle,
        reinterpret_cast<const uint8_t*>(code.constData()),
        static_cast<size_t>(code.size()),
        static_cast<uint64_t>(baseAddress),
        0,
        &instructions);

    if (!count || !instructions) {
        summary.error = QStringLiteral("Capstone nao conseguiu decodificar o inicio do buffer");
        cs_close(&handle);
        return summary;
    }

    summary.available = true;
    summary.instructionCount = count;
    const uint64_t decodedEnd = instructions[count - 1].address + instructions[count - 1].size;
    if (decodedEnd >= baseAddress &&
        decodedEnd - baseAddress <= static_cast<uint64_t>(code.size())) {
        summary.bytesDecoded = static_cast<size_t>(decodedEnd - baseAddress);
    }
    summary.complete = summary.bytesDecoded == static_cast<size_t>(code.size());

    std::vector<bool> selected(count, false);
    std::vector<QStringList> annotations(count);
    for (size_t i = 0; i < count; ++i) {
        const cs_insn& instruction = instructions[i];
        if (!instruction.detail)
            continue;

        const bool isCall = isGroup(handle, instruction, CS_GRP_CALL);
        const bool isJump = isGroup(handle, instruction, CS_GRP_JUMP);
        const cs_x86& x86 = instruction.detail->x86;
        bool hasRipRelativeMemory = false;

        if (isCall) {
            bool direct = false;
            if (x86.op_count > 0 && x86.operands[0].type == X86_OP_IMM) {
                const uintptr_t target = static_cast<uintptr_t>(x86.operands[0].imm);
                annotations[i].append(QStringLiteral("CALL direto -> %1").arg(formatAddress(target)));
                ++summary.directCallCount;
                direct = true;
            }
            if (!direct) {
                annotations[i].append(QStringLiteral("CALL indireto"));
                ++summary.indirectCallCount;
            }
        }

        if (isJump) {
            if (x86.op_count > 0 && x86.operands[0].type == X86_OP_IMM) {
                const uintptr_t target = static_cast<uintptr_t>(x86.operands[0].imm);
                annotations[i].append(QStringLiteral("BRANCH -> %1").arg(formatAddress(target)));
                ++summary.directBranchCount;
            } else {
                annotations[i].append(QStringLiteral("BRANCH indireto/condicional"));
            }
        }

        for (uint8_t opIndex = 0; opIndex < x86.op_count; ++opIndex) {
            const cs_x86_op& operand = x86.operands[opIndex];
            if (operand.type != X86_OP_MEM || operand.mem.base != X86_REG_RIP)
                continue;

            hasRipRelativeMemory = true;
            ++summary.ripRelativeOperandCount;
            uintptr_t nextInstruction = 0;
            if (instruction.address <=
                (std::numeric_limits<uintptr_t>::max)() - instruction.size) {
                nextInstruction = static_cast<uintptr_t>(instruction.address + instruction.size);
            }
            uintptr_t target = 0;
            if (nextInstruction && addSignedDisplacement(
                    nextInstruction, operand.mem.disp, &target)) {
                const QString label = knownTargets.value(target);
                annotations[i].append(
                    QStringLiteral("RIP[%1]%2")
                        .arg(formatAddress(target))
                        .arg(label.isEmpty() ? QString() : QStringLiteral(" -> %1").arg(label)));
            } else {
                annotations[i].append(QStringLiteral("RIP-relative operand (alvo fora da faixa uintptr_t)"));
            }
        }

        if (isCall || isJump || hasRipRelativeMemory) {
            selected[i] = true;
            if (i > 0) selected[i - 1] = true;
            if (i + 1 < count) selected[i + 1] = true;
        }
    }

    size_t emitted = 0;
    for (size_t i = 0; i < count && emitted < maxOutputLines; ++i) {
        if (!selected[i])
            continue;
        const cs_insn& instruction = instructions[i];
        QString line = QStringLiteral("%1  %2  %3 %4")
            .arg(formatAddress(static_cast<uintptr_t>(instruction.address)))
            .arg(hexBytes(instruction.bytes, instruction.size))
            .arg(QString::fromLatin1(instruction.mnemonic))
            .arg(QString::fromLatin1(instruction.op_str)).trimmed();
        for (const QString& annotation : annotations[i])
            line += QStringLiteral("  ; %1").arg(annotation);
        summary.relevantInstructions.append(line);
        ++emitted;
    }
    if (emitted < static_cast<size_t>(std::count(selected.begin(), selected.end(), true))) {
        summary.relevantInstructions.append(
            QStringLiteral("(saida limitada; %1 instrucoes relevantes adicionais omitidas)")
                .arg(static_cast<qulonglong>(
                    std::count(selected.begin(), selected.end(), true) - emitted)));
    }

    cs_free(instructions, count);
    cs_close(&handle);
    return summary;
}


std::vector<X64RipReference> findX64RipRelativeReferences(
    const QByteArray& code,
    uintptr_t baseAddress,
    const QMap<uintptr_t, QString>& targetLabels,
    size_t maxReferences) {
    std::vector<X64RipReference> references;
    if (code.isEmpty() || !baseAddress || targetLabels.isEmpty() || maxReferences == 0)
        return references;

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return references;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return references;
    }

    cs_insn* instruction = cs_malloc(handle);
    if (!instruction) {
        cs_close(&handle);
        return references;
    }

    const uint8_t* cursor = reinterpret_cast<const uint8_t*>(code.constData());
    size_t remaining = static_cast<size_t>(code.size());
    uint64_t address = static_cast<uint64_t>(baseAddress);

    while (remaining > 0) {
        const uint8_t* cursorBefore = cursor;
        const size_t remainingBefore = remaining;
        const uint64_t addressBefore = address;
        if (!cs_disasm_iter(handle, &cursor, &remaining, &address, instruction)) {
            // A .text section can contain alignment bytes or embedded tables.
            // Resynchronize one byte later instead of abandoning the full scan.
            cursor = cursorBefore + 1;
            remaining = remainingBefore - 1;
            address = addressBefore + 1;
            continue;
        }
        if (!instruction->detail)
            continue;

        const cs_x86& x86 = instruction->detail->x86;
        for (uint8_t index = 0; index < x86.op_count; ++index) {
            const cs_x86_op& operand = x86.operands[index];
            if (operand.type != X86_OP_MEM || operand.mem.base != X86_REG_RIP)
                continue;

            if (instruction->address >
                (std::numeric_limits<uintptr_t>::max)() - instruction->size)
                continue;
            const uintptr_t nextAddress =
                static_cast<uintptr_t>(instruction->address + instruction->size);
            uintptr_t target = 0;
            if (!addSignedDisplacement(nextAddress, operand.mem.disp, &target) ||
                !targetLabels.contains(target))
                continue;

            X64RipReference reference;
            reference.instructionAddress =
                static_cast<uintptr_t>(instruction->address);
            reference.targetAddress = target;
            reference.bytes = QByteArray(reinterpret_cast<const char*>(instruction->bytes), instruction->size);
            reference.instruction = QStringLiteral("%1  %2  %3 %4")
                .arg(formatAddress(reference.instructionAddress))
                .arg(hexBytes(instruction->bytes, instruction->size))
                .arg(QString::fromLatin1(instruction->mnemonic))
                .arg(QString::fromLatin1(instruction->op_str)).trimmed();
            references.push_back(std::move(reference));
            if (references.size() >= maxReferences)
                break;
        }
        if (references.size() >= maxReferences)
            break;
    }

    cs_free(instruction, 1);
    cs_close(&handle);
    return references;
}


std::vector<X64DvarPointerSlot> findX64DvarPointerSlots(
    const QByteArray& functionCode, uintptr_t functionBase,
    const QMap<uintptr_t, QString>& knownDvarNameAddresses, size_t maxResults) {
    std::vector<X64DvarPointerSlot> results;
    if (functionCode.isEmpty() || !functionBase || knownDvarNameAddresses.isEmpty() || maxResults == 0)
        return results;

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return results;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return results;
    }

    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(handle,
        reinterpret_cast<const uint8_t*>(functionCode.constData()),
        static_cast<size_t>(functionCode.size()),
        static_cast<uint64_t>(functionBase), 0, &instructions);
    if (!count || !instructions) {
        cs_close(&handle);
        return results;
    }

    struct PendingCall {
        bool active = false;
        QString dvarName;
        uintptr_t nameLoadAddress = 0;
        uintptr_t callAddress = 0;
        uintptr_t callTarget = 0;
        size_t callIndex = 0;
    } pending;
    QString rcxDvarName;
    uintptr_t rcxNameLoadAddress = 0;

    for (size_t i = 0; i < count && results.size() < maxResults; ++i) {
        const cs_insn& instruction = instructions[i];
        if (!instruction.detail)
            continue;
        const cs_x86& x86 = instruction.detail->x86;
        const bool isCall = isGroup(handle, instruction, CS_GRP_CALL);

        if (pending.active && i > pending.callIndex) {
            bool storedRax = false;
            if (instruction.id == X86_INS_MOV && x86.op_count >= 2 &&
                x86.operands[0].type == X86_OP_MEM &&
                x86.operands[0].mem.base == X86_REG_RIP &&
                x86.operands[0].size == sizeof(uintptr_t) &&
                x86.operands[1].type == X86_OP_REG &&
                x86.operands[1].reg == X86_REG_RAX &&
                instruction.address <= (std::numeric_limits<uintptr_t>::max)() - instruction.size) {
                const uintptr_t next = static_cast<uintptr_t>(instruction.address + instruction.size);
                uintptr_t slotAddress = 0;
                if (addSignedDisplacement(next, x86.operands[0].mem.disp, &slotAddress)) {
                    const bool duplicate = std::any_of(results.cbegin(), results.cend(),
                        [&](const X64DvarPointerSlot& old) {
                            return old.dvarName == pending.dvarName && old.slotAddress == slotAddress;
                        });
                    if (!duplicate) {
                        results.push_back({pending.dvarName, pending.nameLoadAddress,
                            pending.callAddress, pending.callTarget,
                            static_cast<uintptr_t>(instruction.address), slotAddress});
                    }
                    storedRax = true;
                }
            }

            bool clobbersTrackedRegister = false;
            if (x86.op_count > 0 && x86.operands[0].type == X86_OP_REG) {
                const x86_reg destination = static_cast<x86_reg>(x86.operands[0].reg);
                clobbersTrackedRegister = destination == X86_REG_RAX || destination == X86_REG_EAX ||
                                          destination == X86_REG_RCX || destination == X86_REG_ECX;
            }
            if (storedRax || clobbersTrackedRegister || isCall || i - pending.callIndex > 8)
                pending = PendingCall{};
        }

        if (isCall) {
            if (!rcxDvarName.isEmpty() && x86.op_count > 0 &&
                x86.operands[0].type == X86_OP_IMM) {
                pending.active = true;
                pending.dvarName = rcxDvarName;
                pending.nameLoadAddress = rcxNameLoadAddress;
                pending.callAddress = static_cast<uintptr_t>(instruction.address);
                pending.callTarget = static_cast<uintptr_t>(x86.operands[0].imm);
                pending.callIndex = i;
            } else {
                pending = PendingCall{};
            }
            rcxDvarName.clear();
            rcxNameLoadAddress = 0;
            continue;
        }

        bool loadedName = false;
        if (instruction.id == X86_INS_LEA && x86.op_count >= 2 &&
            x86.operands[0].type == X86_OP_REG &&
            x86.operands[0].reg == X86_REG_RCX &&
            x86.operands[1].type == X86_OP_MEM &&
            x86.operands[1].mem.base == X86_REG_RIP &&
            instruction.address <= (std::numeric_limits<uintptr_t>::max)() - instruction.size) {
            const uintptr_t next = static_cast<uintptr_t>(instruction.address + instruction.size);
            uintptr_t stringAddress = 0;
            if (addSignedDisplacement(next, x86.operands[1].mem.disp, &stringAddress)) {
                const auto name = knownDvarNameAddresses.constFind(stringAddress);
                if (name != knownDvarNameAddresses.constEnd()) {
                    rcxDvarName = name.value();
                    rcxNameLoadAddress = static_cast<uintptr_t>(instruction.address);
                    loadedName = true;
                }
            }
        }
        if (!loadedName && x86.op_count > 0 && x86.operands[0].type == X86_OP_REG) {
            const x86_reg destination = static_cast<x86_reg>(x86.operands[0].reg);
            if (destination == X86_REG_RCX || destination == X86_REG_ECX) {
                rcxDvarName.clear();
                rcxNameLoadAddress = 0;
            }
        }
    }

    cs_free(instructions, count);
    cs_close(&handle);
    return results;
}

namespace {

bool x64InstructionAt(const QByteArray& functionCode,
                      uintptr_t functionBase,
                      uintptr_t instructionAddress,
                      bool requireShortJcc,
                      bool requireDirectCall5) {
    if (functionCode.isEmpty() || !functionBase || instructionAddress < functionBase ||
        instructionAddress - functionBase >= static_cast<uintptr_t>(functionCode.size()))
        return false;

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return false;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return false;
    }

    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(
        handle,
        reinterpret_cast<const uint8_t*>(functionCode.constData()),
        static_cast<size_t>(functionCode.size()),
        static_cast<uint64_t>(functionBase),
        0,
        &instructions);

    bool matched = false;
    for (size_t i = 0; i < count; ++i) {
        const cs_insn& insn = instructions[i];
        if (insn.address != instructionAddress)
            continue;

        if (requireShortJcc) {
            matched = insn.size == 2 &&
                insn.bytes[0] >= 0x70 && insn.bytes[0] <= 0x7F &&
                isGroup(handle, insn, CS_GRP_JUMP);
        } else if (requireDirectCall5) {
            matched = insn.size == 5 && insn.bytes[0] == 0xE8 &&
                isGroup(handle, insn, CS_GRP_CALL) &&
                insn.detail && insn.detail->x86.op_count > 0 &&
                insn.detail->x86.operands[0].type == X86_OP_IMM;
        }
        break;
    }

    if (instructions)
        cs_free(instructions, count);
    cs_close(&handle);
    return matched;
}

} // namespace

bool x64IsShortConditionalJumpAt(
    const QByteArray& functionCode, uintptr_t functionBase, uintptr_t instructionAddress) {
    return x64InstructionAt(functionCode, functionBase, instructionAddress, true, false);
}

bool x64IsNearConditionalJumpRel32LowByteAt(
    const QByteArray& functionCode, uintptr_t functionBase,
    uintptr_t instructionAddress, uintptr_t patchAddress,
    const QByteArray& expectedInstructionBytes) {
    if (functionCode.isEmpty() || !functionBase ||
        expectedInstructionBytes.size() != 6 ||
        instructionAddress < functionBase ||
        instructionAddress - functionBase >= static_cast<uintptr_t>(functionCode.size()) ||
        instructionAddress > (std::numeric_limits<uintptr_t>::max)() - 2 ||
        patchAddress != instructionAddress + 2)
        return false;

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return false;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return false;
    }

    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(
        handle,
        reinterpret_cast<const uint8_t*>(functionCode.constData()),
        static_cast<size_t>(functionCode.size()),
        static_cast<uint64_t>(functionBase),
        0,
        &instructions);

    bool matched = false;
    for (size_t i = 0; i < count; ++i) {
        const cs_insn& insn = instructions[i];
        if (insn.address != instructionAddress)
            continue;

        const QByteArray actual(
            reinterpret_cast<const char*>(insn.bytes), static_cast<qsizetype>(insn.size));
        matched = insn.size == 6 &&
            insn.bytes[0] == 0x0F &&
            insn.bytes[1] >= 0x80 && insn.bytes[1] <= 0x8F &&
            isGroup(handle, insn, CS_GRP_JUMP) &&
            insn.detail && insn.detail->x86.op_count > 0 &&
            insn.detail->x86.operands[0].type == X86_OP_IMM &&
            actual == expectedInstructionBytes;
        break;
    }

    if (instructions)
        cs_free(instructions, count);
    cs_close(&handle);
    return matched;
}

bool x64HasCompleteInstructionSpanAt(
    const QByteArray& functionCode, uintptr_t functionBase,
    uintptr_t instructionAddress, std::size_t spanBytes) {
    if (functionCode.isEmpty() || !functionBase || !spanBytes ||
        instructionAddress < functionBase ||
        instructionAddress - functionBase >= static_cast<uintptr_t>(functionCode.size()) ||
        spanBytes > static_cast<std::size_t>(functionCode.size()) ||
        instructionAddress - functionBase >
            static_cast<uintptr_t>(functionCode.size() - static_cast<qsizetype>(spanBytes)))
        return false;

    csh handle = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return false;

    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(
        handle,
        reinterpret_cast<const uint8_t*>(functionCode.constData()),
        static_cast<size_t>(functionCode.size()),
        static_cast<uint64_t>(functionBase),
        0,
        &instructions);

    std::size_t consumed = 0;
    uintptr_t expectedAddress = instructionAddress;
    bool matched = false;
    for (size_t i = 0; i < count && consumed < spanBytes; ++i) {
        const cs_insn& insn = instructions[i];
        if (insn.address < instructionAddress)
            continue;
        if (insn.address != expectedAddress || insn.size == 0 ||
            insn.size > spanBytes - consumed)
            break;
        consumed += insn.size;
        expectedAddress += insn.size;
        if (consumed == spanBytes)
            matched = true;
    }

    if (instructions)
        cs_free(instructions, count);
    cs_close(&handle);
    return matched;
}

bool x64IsDirectRelativeCall5At(
    const QByteArray& functionCode, uintptr_t functionBase, uintptr_t instructionAddress) {
    return x64InstructionAt(functionCode, functionBase, instructionAddress, false, true);
}

bool runCapstoneX64SelfTests(QString* failure) {
    const auto fail = [failure](const QString& message) {
        if (failure)
            *failure = QStringLiteral("Capstone x64 self-test: ") + message;
        return false;
    };

    // Exact 81-byte PartyHost_Frame sample supplied by the user's report.
    // The embedded E8 byte in "45 8B E8" must not be counted as a CALL.
    const QByteArray partyHostBytes = QByteArray::fromHex(
        "44894424188954241057415441554881ECA0000000458BE8448BE2488BF9"
        "E89DCB120084C00F8535080000E8A0CB120084C00F8428080000"
        "E803C81200483987001800000F851608000083BF7018000000");
    const auto partyHost = disassembleX64ReadOnly(partyHostBytes, 0x100000, {}, 64);
    if (!partyHost.available || !partyHost.complete ||
        partyHost.bytesDecoded != 81 || partyHost.directCallCount != 3) {
        return fail(QStringLiteral(
            "PartyHost_Frame regression: esperado buffer completo de 81 bytes e tres CALLs; obtido bytes=%1, CALLs=%2, erro=%3")
                .arg(static_cast<qulonglong>(partyHost.bytesDecoded))
                .arg(static_cast<qulonglong>(partyHost.directCallCount))
                .arg(partyHost.error));
    }

    const uintptr_t leaBase = 0x200000;
    const QByteArray ripLea = QByteArray::fromHex("488D0D22CF2600");
    const uintptr_t ripTarget = leaBase + 7 + 0x26CF22;
    QMap<uintptr_t, QString> labels;
    labels.insert(ripTarget, QStringLiteral("requireOpenNat"));
    const auto lea = disassembleX64ReadOnly(ripLea, leaBase, labels, 16);
    if (!lea.available || !lea.complete || lea.bytesDecoded != 7 ||
        lea.ripRelativeOperandCount != 1 ||
        !lea.relevantInstructions.join(QLatin1Char('\n')).contains(QStringLiteral("requireOpenNat"))) {
        return fail(QStringLiteral("RIP-relative LEA regression: endereco/rotulo nao foi resolvido"));
    }

    const auto references = findX64RipRelativeReferences(ripLea, leaBase, labels, 8);
    if (references.size() != 1 ||
        references.front().instructionAddress != leaBase ||
        references.front().targetAddress != ripTarget ||
        references.front().bytes != ripLea ||
        !references.front().instruction.contains(QStringLiteral("lea"))) {
        return fail(QStringLiteral("RIP-relative reference scan regression"));
    }

    const QByteArray misalignedRipLea = QByteArray::fromHex("06488D0D09000000");
    QMap<uintptr_t, QString> resyncLabels;
    const uintptr_t resyncTarget = leaBase + 1 + 7 + 9;
    resyncLabels.insert(resyncTarget, QStringLiteral("resyncTarget"));
    const auto resynchronized = findX64RipRelativeReferences(
        misalignedRipLea, leaBase, resyncLabels, 8);
    if (resynchronized.size() != 1 ||
        resynchronized.front().instructionAddress != leaBase + 1 ||
        resynchronized.front().targetAddress != resyncTarget) {
        return fail(QStringLiteral("RIP-relative scanner failed to resynchronize after invalid x64 byte"));
    }

    const QByteArray dvarRegisterSequence = QByteArray::fromHex(
        "488D0D20000000E8F40F0000488905ED1F0000C3");
    QMap<uintptr_t, QString> dvarNameAddresses;
    dvarNameAddresses.insert(0x1027, QStringLiteral("party_minplayers"));
    const auto dvarSlots = findX64DvarPointerSlots(
        dvarRegisterSequence, 0x1000, dvarNameAddresses, 8);
    if (dvarSlots.size() != 1 ||
        dvarSlots.front().dvarName != QStringLiteral("party_minplayers") ||
        dvarSlots.front().nameLoadInstructionAddress != 0x1000 ||
        dvarSlots.front().registrationCallAddress != 0x1007 ||
        dvarSlots.front().registrationCallTarget != 0x2000 ||
        dvarSlots.front().storeInstructionAddress != 0x100c ||
        dvarSlots.front().slotAddress != 0x3000) {
        return fail(QStringLiteral("DVAR registration return-slot data-flow regression"));
    }

    const QByteArray jcc = QByteArray::fromHex("7505");
    if (!x64IsShortConditionalJumpAt(jcc, 0x300000, 0x300000) ||
        x64IsShortConditionalJumpAt(jcc, 0x300000, 0x300001)) {
        return fail(QStringLiteral("short conditional jump boundary regression"));
    }
    const QByteArray nearJcc = QByteArray::fromHex("0F84CD000000");
    if (!x64IsNearConditionalJumpRel32LowByteAt(
            nearJcc, 0x350000, 0x350000, 0x350002, nearJcc) ||
        x64IsNearConditionalJumpRel32LowByteAt(
            nearJcc, 0x350000, 0x350000, 0x350001, nearJcc) ||
        x64IsNearConditionalJumpRel32LowByteAt(
            nearJcc, 0x350000, 0x350000, 0x350002,
            QByteArray::fromHex("0F84CE000000"))) {
        return fail(QStringLiteral("near Jcc rel32-byte patch boundary/pre-image regression"));
    }

    const QByteArray retTrueStub = QByteArray::fromHex("B001C3");
    const QByteArray threeByteInstruction = QByteArray::fromHex("4889C0");
    const QByteArray splitInstruction = QByteArray::fromHex("488B05AABBCCDD");
    const QByteArray steamNatPunchPrologue = QByteArray::fromHex("40534883EC70");
    if (!x64HasCompleteInstructionSpanAt(retTrueStub, 0x510000, 0x510000, 3) ||
        !x64HasCompleteInstructionSpanAt(threeByteInstruction, 0x520000, 0x520000, 3) ||
        x64HasCompleteInstructionSpanAt(splitInstruction, 0x530000, 0x530000, 3) ||
        x64HasCompleteInstructionSpanAt(retTrueStub, 0x510000, 0x510001, 3) ||
        !x64HasCompleteInstructionSpanAt(
            steamNatPunchPrologue, 0x540000, 0x540000, 6) ||
        x64HasCompleteInstructionSpanAt(
            steamNatPunchPrologue, 0x540000, 0x540000, 3)) {
        return fail(QStringLiteral(
            "complete instruction span / Steam NET_IsNatPunchReady prologue regression"));
    }

    const QByteArray call5 = QByteArray::fromHex("E801000000");
    if (!x64IsDirectRelativeCall5At(call5, 0x400000, 0x400000) ||
        x64IsDirectRelativeCall5At(call5, 0x400000, 0x400001)) {
        return fail(QStringLiteral("direct relative CALL boundary regression"));
    }

    if (failure)
        failure->clear();
    return true;
}
