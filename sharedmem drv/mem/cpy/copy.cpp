#include "copy.h"


void CustomMemCopy(const void* dstp, const void* srcp, SIZE_T len) {
	ULONG* dst = (ULONG*)dstp;
	ULONG* src = (ULONG*)srcp;
	SIZE_T i, tail;

	for (i = 0; i < (len / sizeof(ULONG)); i++)
		*dst++ = *src++;

	tail = len & (sizeof(ULONG) -1);
	if (tail) {

		UCHAR* dstb = (UCHAR*)dstp;
		UCHAR* srcb = (UCHAR*)srcp;

		for (i = len - tail; i < len; i++)
			dstb[i] = srcb[i];
	}
}

static uint32_t find_free_pml4e(PML4E* pml4, uint32_t min, uint32_t max) {
    for (uint32_t i = min; i < max; i++) {
        if (!pml4[i].bits.present) return i;
    }
    return 0xFFFFFFFF;
}

NTSTATUS cpy_tool::init_identity_map() {
    PHYSICAL_ADDRESS high = { .QuadPart = (LONGLONG)-1 };

    g_pdpt = (PDPTE*)MmAllocateContiguousMemory(PAGE_SIZE, high);
    if (!g_pdpt) return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(g_pdpt, PAGE_SIZE);

    uint64_t cr3 = __readcr3();
    PHYSICAL_ADDRESS pml4_phys = { .QuadPart = (cr3 & ~0xFFF) };

    PML4E* pml4 = (PML4E*)MmGetVirtualForPhysical(pml4_phys);
    if (!pml4) {
        MmFreeContiguousMemory(g_pdpt);
        return STATUS_UNSUCCESSFUL;
    }

    uint32_t idx = find_free_pml4e(pml4, 510, 512);
    if (idx == 0xFFFFFFFF) idx = find_free_pml4e(pml4, 256, 510);
    if (idx == 0xFFFFFFFF) {
        MmFreeContiguousMemory(g_pdpt);
        return STATUS_UNSUCCESSFUL;
    }

    g_identity_base = (uint64_t)idx << 39;
    if (idx > 255) g_identity_base |= 0xFFFF000000000000ULL;

    for (uint32_t i = 0; i < 128; i++) {
        g_pdpt[i].value = 0;
        g_pdpt[i].huge.present = 1;
        g_pdpt[i].huge.write = 1;
        g_pdpt[i].huge.usermode = 0;
        g_pdpt[i].huge.huge_page = 1;
        g_pdpt[i].huge.page_pa = i;
        g_pdpt[i].huge.global = 1;
        g_pdpt[i].huge.no_execute = 0;
    }

    PHYSICAL_ADDRESS pdpt_phys = MmGetPhysicalAddress(g_pdpt);

    pml4[idx].value = 0;
    pml4[idx].bits.present = 1;
    pml4[idx].bits.write = 1;
    pml4[idx].bits.usermode = 0;
    pml4[idx].bits.page_pa = pdpt_phys.QuadPart >> 12;
    pml4[idx].bits.no_execute = 0;

    return STATUS_SUCCESS;
}

static uint64_t translate(uint64_t va, uint64_t cr3) {
    if (!g_identity_base) return 0;

    VIRTUAL_ADDRESS virt = { .value = va };
    uint64_t pml4_pa = cr3 & ~0xFFF;

    PML4E* pml4 = (PML4E*)(g_identity_base + pml4_pa);
    PML4E pml4e = pml4[virt.pml4_index];
    if (!pml4e.bits.present) return 0;

    PDPTE* pdpt = (PDPTE*)(g_identity_base + (pml4e.bits.page_pa << 12));
    PDPTE pdpte = pdpt[virt.pdpt_index];
    if (!pdpte.bits.present) return 0;
    if (pdpte.huge.huge_page) return (pdpte.huge.page_pa << 30) + (va & 0x3FFFFFFF);

    PDE* pd = (PDE*)(g_identity_base + (pdpte.bits.page_pa << 12));
    PDE pde = pd[virt.pd_index];
    if (!pde.bits.present) return 0;
    if (pde.large.large_page) return (pde.large.page_pa << 21) + (va & 0x1FFFFF);

    PTE* pt = (PTE*)(g_identity_base + (pde.bits.page_pa << 12));
    PTE pte = pt[virt.pt_index];
    if (!pte.bits.present) return 0;

    return (pte.bits.page_pa << 12) + virt.offset;
}

NTSTATUS cpy_tool::read_memory(uint64_t cr3, uint64_t va, void* buffer, size_t size) {
    if (!buffer || !size) return STATUS_INVALID_PARAMETER;
    if (size > 10 * 1024 * 1024) return STATUS_INVALID_PARAMETER;
    size_t read = 0;
    uint8_t* buf = (uint8_t*)buffer;

    while (read < size) {
        uint64_t offset = va & 0xFFF;
        uint64_t chunk = min(PAGE_SIZE - offset, size - read);
        uint64_t page = va & ~0xFFF;

        uint64_t pa = translate(page, cr3);
        if (!pa) return STATUS_UNSUCCESSFUL;
        if (pa > 128ULL * 1024 * 1024 * 1024) return STATUS_INVALID_ADDRESS;

        RtlCopyMemory(buf + read, (void*)(g_identity_base + pa + offset), chunk);
        
        read += chunk;
        va += chunk;
    }

    return STATUS_SUCCESS;
}

NTSTATUS cpy_tool::write_memory(uint64_t cr3, uint64_t va, void* buffer, size_t size) {
    if (!buffer || !size) return STATUS_INVALID_PARAMETER;
    if (size > 10 * 1024 * 1024) return STATUS_INVALID_PARAMETER;

    size_t written = 0;
    uint8_t* buf = (uint8_t*)buffer;

    while (written < size) {
        uint64_t offset = va & 0xFFF;
        uint64_t chunk = min(PAGE_SIZE - offset, size - written);
        uint64_t page = va & ~0xFFF;

        uint64_t pa = translate(page, cr3);
        if (!pa) return STATUS_UNSUCCESSFUL;
        if (pa > 128ULL * 1024 * 1024 * 1024) return STATUS_INVALID_ADDRESS;

        RtlCopyMemory((void*)(g_identity_base + pa + offset), buf + written, chunk);

        written += chunk;
        va += chunk;
    }

    return STATUS_SUCCESS;
}


void cpy_tool::read_write(DriverOperation x) {
    cpy_tool tool;
    if (x.cr3)
    {
        if (x.read_operation) {
            tool.read_memory(x.cr3, x.address, (void*)x.buffer, x.size);
        }
        if(x.write_operation) {
            tool.write_memory(x.cr3, x.address, (void*)x.buffer, x.size);
        }
    }
}


