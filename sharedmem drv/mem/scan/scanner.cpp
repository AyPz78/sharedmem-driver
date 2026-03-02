#include "scanner.h"
PBYTE scanner::PatternScanEx(PVOID Module, DWORD Size, LPCSTR Pattern, LPCSTR Mask)
{

    auto CheckMask = [](PBYTE Buffer, LPCSTR Pattern, LPCSTR Mask) -> BOOL
        {
            for (auto x = Buffer; *Mask; Pattern++, Mask++, x++)
            {
                auto Addr = *(BYTE*)(Pattern);
                if (Addr != *x && *Mask != '?')
                    return FALSE;
            }

            return TRUE;
        };

    auto StrLen = [](const char* String) -> size_t
        {
            UINT32 Length = 0;

            while (*String)
            {
                Length++;
                String++;
            }

            return (Length);
        };

    for (auto x = 0; x < Size - StrLen(Mask); x++) {

        auto Addr = (PBYTE)Module + x;
        if (CheckMask(Addr, Pattern, Mask))
        {
            return Addr;
        }
    }

    return NULL;

}

PBYTE scanner::PatternScan(PVOID Module, LPCSTR Pattern, LPCSTR Mask)
{

    PIMAGE_NT_HEADERS Nt = (PIMAGE_NT_HEADERS)((PBYTE)Module + *(LONG*)((PBYTE)Module + 0x3C));

    auto Section = IMAGE_FIRST_SECTION(Nt);

    auto MemCmp = [](const void* s1, const void* s2, size_t n) -> int
        {
            if (n != 0) {
                const unsigned char* p1 = (const unsigned char*)s1, * p2 = (const unsigned char*)s2;
                do {
                    if (*p1++ != *p2++)
                        return (*--p1 - *--p2);
                } while (--n != 0);
            }
            return 0;
        };

    for (auto x = 0; x < Nt->FileHeader.NumberOfSections; x++, Section++)
    {
        if (!MemCmp(Section->Name, (".text"), 5) || !MemCmp(Section->Name, ("PAGE"), 4))
        {
            auto Addr = PatternScanEx((PBYTE)Module + Section->VirtualAddress, Section->Misc.VirtualSize, Pattern, Mask);
            return Addr;
        }
    }

    return NULL;

}

void scanner::ParseIdaSig(const char* idaSig, PUCHAR pattern, PUCHAR mask, size_t& outLen)
{
    auto in_range = [](char x, char a, char b) {
        return x >= a && x <= b;
        };

    auto get_bits = [in_range](char x) -> int {
        if (in_range(x, '0', '9')) return x - '0';
        if (in_range(x, 'A', 'F')) return x - 'A' + 0xA;
        if (in_range(x, 'a', 'f')) return x - 'a' + 0xA;
        return -1;
        };

    auto get_byte = [get_bits](const char* str) -> int {
        int high = get_bits(str[0]);
        int low = get_bits(str[1]);
        if (high < 0 || low < 0) return -1;
        return (high << 4) | low;
        };

    outLen = 0;

    while (*idaSig)
    {
        if (*idaSig == ' ') {
            idaSig++;
            continue;
        }

        if (*idaSig == '?') {
            pattern[outLen] = 0x00;
            mask[outLen] = 0;
            idaSig++;
            if (*idaSig == '?') idaSig++; // double ??
        }
        else {
            int byte = get_byte(idaSig);
            if (byte < 0)
                break; // stop if pattern malformé

            pattern[outLen] = (UCHAR)byte;
            mask[outLen] = 1;
            idaSig += 2;
        }

        outLen++;
    }
}

PBYTE scanner::PatternScanIDA(PVOID Base, DWORD Size, const char* idaSig)
{
    UCHAR pattern[256]{};
    UCHAR mask[256]{};
    size_t patternLength = 0;
    ParseIdaSig(idaSig, pattern, mask, patternLength);

    PUCHAR mem = (PUCHAR)Base;

    for (DWORD i = 0; i <= Size - patternLength; ++i)
    {
        BOOLEAN found = TRUE;
        for (DWORD j = 0; j < patternLength; ++j)
        {
            if (mask[j] && mem[i + j] != pattern[j])
            {
                found = FALSE;
                break;
            }
        }

        if (found)
            return mem + i;
    }

    return nullptr;
}

PBYTE scanner::KMFindPattern(PVOID ModuleBase, const char* idaSig)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ModuleBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return nullptr;

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ModuleBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return nullptr;

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
    {
        if (!memcmp(section->Name, ".text", 5) || !memcmp(section->Name, "PAGE", 4))
        {
            PBYTE addr = PatternScanIDA((PUCHAR)ModuleBase + section->VirtualAddress, section->Misc.VirtualSize, idaSig);
            if (addr)
                return addr;
        }
    }

    return nullptr;
}


PBYTE scanner::UMFindPattern(uintptr_t cr3, PVOID ModuleBase, const char* idaSig)
{
    IMAGE_DOS_HEADER dos = { 0 };
    if (!NT_SUCCESS(instance_cpy.read_memory(cr3, (uint64_t)ModuleBase, &dos, sizeof(IMAGE_DOS_HEADER))))
        return nullptr;

    if (dos.e_magic != IMAGE_DOS_SIGNATURE)
        return nullptr;

    IMAGE_NT_HEADERS64 nt = { 0 };
    uint64_t nt_header_addr = (uint64_t)ModuleBase + dos.e_lfanew;
    if (!NT_SUCCESS(instance_cpy.read_memory(cr3, nt_header_addr, &nt, sizeof(IMAGE_NT_HEADERS64))))
        return nullptr;

    if (nt.Signature != IMAGE_NT_SIGNATURE)
        return nullptr;

    uint64_t first_section_addr = nt_header_addr + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;

    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i)
    {
        IMAGE_SECTION_HEADER section = { 0 };
        uint64_t section_header_addr = first_section_addr + (i * sizeof(IMAGE_SECTION_HEADER));

        if (!NT_SUCCESS(instance_cpy.read_memory(cr3, section_header_addr, &section, sizeof(IMAGE_SECTION_HEADER))))
            continue;

        if (!memcmp(section.Name, ".data", 5) || !memcmp(section.Name, "PAGE", 4))
        {
            DWORD scan_size = section.Misc.VirtualSize;
            if (scan_size == 0 || scan_size > 50 * 1024 * 1024)
                continue;

            PBYTE section_buffer = (PBYTE)ExAllocatePoolWithTag(NonPagedPool, scan_size, 'nacs');
            if (!section_buffer)
                continue;

            uint64_t section_va = (uint64_t)ModuleBase + section.VirtualAddress;

            if (!NT_SUCCESS(instance_cpy.read_memory(cr3, section_va, section_buffer, scan_size))) {
                ExFreePoolWithTag(section_buffer, 'nacs');
                continue;
            }

            PBYTE found = PatternScanIDA(section_buffer, scan_size, idaSig);

            if (found) {
                uint64_t offset = (uint64_t)(found - section_buffer);
                PBYTE result = (PBYTE)(section_va + offset);
                ExFreePoolWithTag(section_buffer, 'nacs');
                log("Um Scanner Result %p\n", result);
                return result;
            }

            ExFreePoolWithTag(section_buffer, 'nacs');
        }
    }

    return nullptr;
}