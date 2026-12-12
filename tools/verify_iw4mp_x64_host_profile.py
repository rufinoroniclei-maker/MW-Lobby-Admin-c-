#!/usr/bin/env python3
"""Verificador estrutural somente-leitura do perfil x64 de iw4mp.exe.

Não executa nem modifica o jogo. Confere hash, PE, assinaturas, .pdata,
branch de loopback e referência CALL para o binário exato validado.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

SHA256 = "926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492"
IMAGE_BASE = 0x140000000
IMAGE_SIZE = 0x0952C000
TIMESTAMP = 0x6AAAA25A
CANDIDATE_RVA = 0x112AC0
CANDIDATE_END = 0x112C29
LOOPBACK_RVA = 0x112BFB
PATCH_RVA = 0x112BFE
PATCH_OLD = 0x75
PATCH_NEW = 0xEB
PARTY_FRAME_RVA = 0x10FE70
PARTY_FRAME_END = 0x10FEC1
CALL_RVA = 0x292FAE
CALLER_START = 0x292E10
CALLER_END = 0x29307C
COPY_CANDIDATE_RVA = 0x111DE0
COPY_CANDIDATE_CALLS = (0x292FE3, 0x293009)
PARENT_CALLER_START = 0x291C76
PARENT_CALLER_END = 0x291DE7
PARENT_CALLER_SITE = 0x291D38
MEMBER_TIMEOUT_RVA = 0x11033A
MEMBER_TIMEOUT_PATTERN = bytes.fromhex("8B C5 2B 43 34 3D E0 2E 00 00 7E 17")
MEMBER_TIMEOUT_BRANCH_RVA = 0x110344
MEMBER_TIMEOUT_BRANCH = bytes.fromhex("7E 17")
MEMBER_TIMEOUT_OWNER_START = 0x110305
MEMBER_TIMEOUT_OWNER_END = 0x110640
NEWLOBBY_DISPATCH_PAIR_RVA = 0x369230
NEWLOBBY_STRING_RVA = 0x3692B8
NEWLOBBY_HANDLER_RVA = 0x104680
NEWLOBBY_HANDLER_CONT_RVA = 0x10479F
NEWLOBBY_HANDLER_CONT_END = 0x104AA4
NEWLOBBY_LOOPBACK_RVA = 0x104966
NEWLOBBY_BRANCH_RVA = 0x10499C
NEWLOBBY_BRANCH_BYTES = bytes.fromhex("0F 84 F2 00 00 00")
NEWLOBBY_LOOPBACK = bytes.fromhex(
    "80 F9 7F 75 37 66 0F 6F C1 66 0F 73 D8 05 66 0F 7E C0 "
    "84 C0 75 26 66 0F 6F C1 66 0F 73 D8 06 66 0F 7E C0 "
    "84 C0 75 15 66 0F 6F C1 66 0F 73 D8 07 66 0F 7E C0 "
    "3C 01 0F 84 F2 00 00 00"
)
PROLOGUE = bytes.fromhex(
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40"
)
LOOPBACK = bytes.fromhex(
    "80 3F 7F 75 12 80 7F 01 00 75 0C 80 7F 02 00 75 06 "
    "80 7F 03 01 74 A9"
)
PARTY_FRAME = (0x44, 0x89, 0x44, 0x24, None, 0x89, 0x54, 0x24, None, 0x57)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def all_hits(data, needle):
    out, pos = [], 0
    while True:
        pos = data.find(needle, pos)
        if pos < 0:
            return out
        out.append(pos)
        pos += 1


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("iw4mp", type=Path, help="Caminho para o iw4mp.exe")
    path = ap.parse_args().iw4mp
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(digest == SHA256, f"SHA-256 diferente do perfil: {digest}")

    require(data[:2] == b"MZ", "MZ ausente")
    peoff = struct.unpack_from("<I", data, 0x3C)[0]
    require(data[peoff:peoff + 4] == b"PE\0\0", "PE ausente")
    fh = peoff + 4
    machine, nsec, stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, fh)
    opt = fh + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    imagebase = struct.unpack_from("<Q", data, opt + 24)[0]
    image_size = struct.unpack_from("<I", data, opt + 56)[0]
    require(machine == 0x8664 and magic == 0x20B, "Não é PE32+ AMD64")
    require(stamp == TIMESTAMP, f"Timestamp inesperado: 0x{stamp:X}")
    require(imagebase == IMAGE_BASE and image_size == IMAGE_SIZE, "ImageBase/SizeOfImage inesperado")

    section_table = opt + opt_size
    sections = {}
    for i in range(nsec):
        off = section_table + i * 40
        name = data[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vs, va, raw_size, raw_off = struct.unpack_from("<IIII", data, off + 8)
        sections[name] = (vs, va, raw_size, raw_off)

    require(".text" in sections and ".pdata" in sections, "Seções .text/.pdata ausentes")
    _, text_rva, text_size, text_off = sections[".text"]
    text = data[text_off:text_off + text_size]

    prologue_hits = [text_rva + x for x in all_hits(text, PROLOGUE)]
    require(CANDIDATE_RVA in prologue_hits, "Prólogo esperado não está na entrada da função .pdata")
    loop_hits = [text_rva + x for x in all_hits(text, LOOPBACK)]
    require(loop_hits == [LOOPBACK_RVA], f"Assinatura loopback ausente/duplicada: {loop_hits}")

    def scan_wild(pattern):
        hits = []
        for i in range(len(text) - len(pattern) + 1):
            if all(byte is None or text[i + j] == byte for j, byte in enumerate(pattern)):
                hits.append(text_rva + i)
        return hits

    frame_hits = scan_wild(PARTY_FRAME)
    require(frame_hits == [PARTY_FRAME_RVA], f"Assinatura PartyHost_Frame inesperada: {frame_hits}")

    # IMAGE_DIRECTORY_ENTRY_EXCEPTION is data-directory index 3.
    ex_rva, ex_size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
    pdata_vs, pdata_rva, pdata_raw_size, pdata_raw_off = sections[".pdata"]
    require(ex_rva == pdata_rva and ex_size % 12 == 0, ".pdata directory inconsistente")
    funcs = [struct.unpack_from("<III", data, pdata_raw_off + i)
             for i in range(0, ex_size, 12)]

    def owner(rva, size):
        matches = [f for f in funcs if f[0] <= rva < f[1]]
        require(len(matches) == 1, f"RVA 0x{rva:X}: proprietário .pdata não é único")
        item = matches[0]
        require(size <= item[1] - rva, f"Assinatura em 0x{rva:X} ultrapassa .pdata")
        return item

    candidate_owner = owner(CANDIDATE_RVA, len(PROLOGUE))
    loop_owner = owner(LOOPBACK_RVA, len(LOOPBACK) + 2)
    frame_owner = owner(PARTY_FRAME_RVA, len(PARTY_FRAME))
    require(candidate_owner[:2] == (CANDIDATE_RVA, CANDIDATE_END), "Faixa .pdata da rotina candidata mudou")
    require(loop_owner == candidate_owner, "Loopback não pertence à rotina candidata")
    require(frame_owner[:2] == (PARTY_FRAME_RVA, PARTY_FRAME_END), "Faixa .pdata de PartyHost_Frame mudou")

    def rva_bytes(rva, size):
        for name, (vs, va, rs, ro) in sections.items():
            if va <= rva and rva + size <= va + rs:
                return data[ro + rva - va:ro + rva - va + size]
        raise ValueError(f"RVA 0x{rva:X} fora dos dados brutos")

    # Confirm the candidate test's unique call site and the caller body that
    # copies an accepted candidate into both local PartyData-like globals.
    caller_owner = owner(CALL_RVA, 5)
    require(caller_owner[:2] == (CALLER_START, CALLER_END),
            "Caller da rotina candidata não corresponde à faixa .pdata conhecida")
    copy_calls = []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            site = text_rva + i
            if site + 5 + rel == COPY_CANDIDATE_RVA:
                copy_calls.append(site)
    require(tuple(copy_calls) == COPY_CANDIDATE_CALLS,
            f"Chamadas para a rotina de cópia de candidato inesperadas: {copy_calls}")

    parent_owner = owner(PARENT_CALLER_SITE, 5)
    require(parent_owner[:2] == (PARENT_CALLER_START, PARENT_CALLER_END),
            "Função superior que chama o caller da rotina candidata mudou")
    parent_refs = direct_call_xrefs(pe, CALLER_START)
    require(parent_refs == [PARENT_CALLER_SITE],
            f"Referência CALL para o caller da rotina candidata inesperada: {parent_refs}")

    # Correlate the member-timeout check from the public x64 reference.
    timeout_hits = [text_rva + x for x in all_hits(text, MEMBER_TIMEOUT_PATTERN)]
    require(timeout_hits == [MEMBER_TIMEOUT_RVA],
            f"Teste de timeout de membro ausente/duplicado: {timeout_hits}")
    timeout_owner = owner(MEMBER_TIMEOUT_RVA, len(MEMBER_TIMEOUT_PATTERN))
    require(timeout_owner[:2] == (MEMBER_TIMEOUT_OWNER_START, MEMBER_TIMEOUT_OWNER_END),
            "Faixa .pdata da rotina de timeout de membro mudou")
    timeout_branch = rva_bytes(MEMBER_TIMEOUT_BRANCH_RVA, 2)
    require(timeout_branch == MEMBER_TIMEOUT_BRANCH,
            f"Branch JLE do timeout mudou: {timeout_branch.hex()}")
    timeout_target = MEMBER_TIMEOUT_BRANCH_RVA + 2 + timeout_branch[1]
    require(timeout_target == 0x11035D,
            f"Destino do branch de timeout inesperado: 0x{timeout_target:X}")

    # The separate newlobbyinfo OOB handler contains another exact
    # 127.0.0.1 rejection. Validate its dispatch pair, chained .pdata fragment,
    # and branch; report it but intentionally do not patch it.
    dispatch_pair = struct.unpack("<QQ", rva_bytes(NEWLOBBY_DISPATCH_PAIR_RVA, 16))
    require(dispatch_pair == (
        IMAGE_BASE + NEWLOBBY_STRING_RVA,
        IMAGE_BASE + NEWLOBBY_HANDLER_RVA
    ), f"Entrada newlobbyinfo no dispatch table divergente: {dispatch_pair}")
    require(rva_bytes(NEWLOBBY_STRING_RVA, len(b"newlobbyinfo\0")) == b"newlobbyinfo\0",
            "String newlobbyinfo não confere")
    newlobby_owner = owner(NEWLOBBY_HANDLER_RVA, 4)
    newlobby_cont_owner = owner(NEWLOBBY_LOOPBACK_RVA, len(NEWLOBBY_LOOPBACK))
    require(newlobby_owner[:2] == (NEWLOBBY_HANDLER_RVA, NEWLOBBY_HANDLER_CONT_RVA),
            "Entrada principal do handler newlobbyinfo mudou")
    require(newlobby_cont_owner[:2] == (
        NEWLOBBY_HANDLER_CONT_RVA, NEWLOBBY_HANDLER_CONT_END
    ), "Fragmento .pdata do handler newlobbyinfo mudou")
    unwind = rva_bytes(newlobby_cont_owner[2], 4)
    require(unwind[0] >> 3 == 4, "Fragmento newlobbyinfo não usa UNW_FLAG_CHAININFO")
    chain_offset = newlobby_cont_owner[2] + 4 + (((unwind[2] + 1) & ~1) * 2)
    chained = struct.unpack("<III", rva_bytes(chain_offset, 12))
    require(chained == newlobby_owner,
            f"UNWIND_INFO não encadeia ao handler newlobbyinfo principal: {chained}")
    newlobby_hits = [text_rva + x for x in all_hits(text, NEWLOBBY_LOOPBACK)]
    require(newlobby_hits == [NEWLOBBY_LOOPBACK_RVA],
            f"Filtro loopback newlobbyinfo ausente/duplicado: {newlobby_hits}")
    newlobby_branch = rva_bytes(NEWLOBBY_BRANCH_RVA, 6)
    require(newlobby_branch == NEWLOBBY_BRANCH_BYTES,
            f"Branch do filtro newlobbyinfo inesperado: {newlobby_branch.hex()}")
    newlobby_target = NEWLOBBY_BRANCH_RVA + 6 + struct.unpack_from("<i", newlobby_branch, 2)[0]
    require(newlobby_target == 0x104A94,
            f"Destino de rejeição do newlobbyinfo inesperado: 0x{newlobby_target:X}")

    preimage = rva_bytes(PATCH_RVA, 2)
    require(preimage == bytes((PATCH_OLD, 0x12)), f"Pre-image branch inesperada: {preimage.hex()}")
    target = PATCH_RVA + 2 + preimage[1]
    require(target == LOOPBACK_RVA + len(LOOPBACK), "Destino do branch não coincide com fim do teste")
    require(rva_bytes(target, 2) == b"\xB0\x01", "Destino não inicia em MOV AL,1")

    call_refs = []
    for i in range(len(text) - 5):
        if text[i] == 0xE8:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            site = text_rva + i
            if site + 5 + rel == CANDIDATE_RVA:
                call_refs.append(site)
    require(call_refs == [CALL_RVA], f"CALL direto inesperado: {call_refs}")

    print(f"Arquivo: {path}")
    print(f"Tamanho: {len(data):,} bytes")
    print(f"SHA-256: {digest}")
    print(f"PE: AMD64/PE32+ | ImageBase=0x{imagebase:X} | SizeOfImage=0x{image_size:X} | Timestamp=0x{stamp:08X}")
    print(f"Rotina candidata: RVA 0x{candidate_owner[0]:X}-0x{candidate_owner[1]:X} | .pdata")
    print(f"Prólogo: presente no início correto; a sequência aparece {len(prologue_hits)} vezes no .text")
    print(f"Teste literal de loopback: RVA 0x{LOOPBACK_RVA:X} | ocorrência única")
    print(f"Branch reversível: RVA 0x{PATCH_RVA:X} | 0x{PATCH_OLD:02X} -> 0x{PATCH_NEW:02X}")
    print(f"Destino: RVA 0x{target:X} | MOV AL,1")
    print(f"CALL direto para rotina candidata: RVA 0x{call_refs[0]:X} | ocorrência única")
    print(f"Caller: RVA 0x{caller_owner[0]:X}-0x{caller_owner[1]:X} | cópias do candidato: {[hex(x) for x in copy_calls]}")
    print(f"Chamador superior: RVA 0x{parent_owner[0]:X}-0x{parent_owner[1]:X} | CALL em 0x{parent_refs[0]:X}")
    print(f"Timeout de membro: RVA 0x{timeout_owner[0]:X}-0x{timeout_owner[1]:X} | teste 12 s em 0x{MEMBER_TIMEOUT_RVA:X}; JLE -> 0x{timeout_target:X}")
    print("O caminho de timeout é reportado, não modificado.")
    print(f"PartyHost_Frame: RVA 0x{frame_owner[0]:X}-0x{frame_owner[1]:X} | assinatura única")
    print(f"newlobbyinfo dispatch: handler RVA 0x{NEWLOBBY_HANDLER_RVA:X} | entrada e funclet .pdata encadeados")
    print(f"Filtro adicional de 127.0.0.1: RVA 0x{NEWLOBBY_LOOPBACK_RVA:X} | branch 0x{NEWLOBBY_BRANCH_RVA:X} -> 0x{newlobby_target:X}")
    print("O filtro newlobbyinfo é reportado, não modificado pelo bridge atual.")
    print("PASSOU: verificação estrutural somente-leitura.")
    print("Efeito: JMP ignora os três octetos restantes quando o primeiro é 127; libera 127.0.0.0/8 nesse filtro, sem garantir a eleição local como host.")
    print("Nenhum byte foi alterado.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error) as exc:
        print(f"FALHA: {exc}", file=sys.stderr)
        raise SystemExit(1)
