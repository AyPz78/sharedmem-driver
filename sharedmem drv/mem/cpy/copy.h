#pragma once
#include "../../includes.h"

#define PAGE_OFFSET_SIZE 12
inline static const UINT64 PMASK = (~0xfull << 8) & 0xfffffffffull;

#define PAGE_SIZE 0x1000

// ============================================================================
// STRUCTURES
// ============================================================================

typedef union {
    uint64_t value;
    struct {
        uint64_t offset : 12;
        uint64_t pt_index : 9;
        uint64_t pd_index : 9;
        uint64_t pdpt_index : 9;
        uint64_t pml4_index : 9;
        uint64_t reserved : 16;
    };
} VIRTUAL_ADDRESS;

typedef union {
    uint64_t value;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t ignored_1 : 1;
        uint64_t reserved_1 : 1;
        uint64_t ignored_2 : 4;
        uint64_t page_pa : 40;
        uint64_t ignored_3 : 11;
        uint64_t no_execute : 1;
    } bits;
} PML4E;

typedef union {
    uint64_t value;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t dirty : 1;
        uint64_t huge_page : 1;
        uint64_t global : 1;
        uint64_t ignored_1 : 3;
        uint64_t page_pa : 40;
        uint64_t ignored_2 : 11;
        uint64_t no_execute : 1;
    } bits;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t dirty : 1;
        uint64_t huge_page : 1;
        uint64_t global : 1;
        uint64_t ignored_1 : 3;
        uint64_t pat : 1;
        uint64_t reserved : 17;
        uint64_t page_pa : 22;
        uint64_t ignored_2 : 11;
        uint64_t no_execute : 1;
    } huge;
} PDPTE;

typedef union {
    uint64_t value;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t ignored_1 : 1;
        uint64_t large_page : 1;
        uint64_t ignored_2 : 4;
        uint64_t page_pa : 40;
        uint64_t ignored_3 : 11;
        uint64_t no_execute : 1;
    } bits;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t dirty : 1;
        uint64_t large_page : 1;
        uint64_t global : 1;
        uint64_t ignored_1 : 3;
        uint64_t pat : 1;
        uint64_t reserved : 8;
        uint64_t page_pa : 31;
        uint64_t ignored_2 : 11;
        uint64_t no_execute : 1;
    } large;
} PDE;

typedef union {
    uint64_t value;
    struct {
        uint64_t present : 1;
        uint64_t write : 1;
        uint64_t usermode : 1;
        uint64_t page_write_through : 1;
        uint64_t page_cache_disable : 1;
        uint64_t accessed : 1;
        uint64_t dirty : 1;
        uint64_t pat : 1;
        uint64_t global : 1;
        uint64_t ignored_1 : 3;
        uint64_t page_pa : 40;
        uint64_t ignored_2 : 7;
        uint64_t protection_key : 4;
        uint64_t no_execute : 1;
    } bits;
} PTE;
inline static PDPTE* g_pdpt = nullptr;
inline static uint64_t g_identity_base = 0;

class cpy_tool
{
	public:
      /*  NTSTATUS ReadMemory(PVOID target, PVOID buffer, SIZE_T size, UINT64 savedCR3);
		NTSTATUS WriteMemory(PVOID target, PVOID buffer, SIZE_T size, UINT64 savedCR3);*/
        NTSTATUS read_memory(uint64_t cr3, uint64_t va, void* buffer, size_t size);
		NTSTATUS write_memory(uint64_t cr3, uint64_t va, void* buffer, size_t size);
        static NTSTATUS init_identity_map();
        void read_write(DriverOperation x);
        
        UINT64 translate_linear(UINT64 directoryTableBase, UINT64 virtualAddress);
};
cpy_tool instance_cpy;
