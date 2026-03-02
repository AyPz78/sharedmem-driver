#include "module.h"
using addr_t = unsigned char*;
uintptr_t ntos_image_base = 0;
uintptr_t kernel_base = 0;
extern "C" PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS Process);

typedef struct _PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    // Autres champs...
} PEB_LDR_DATA, * PPEB_LDR_DATA;
typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN BitField;
    PVOID Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
} PEB, * PPEB;
typedef struct _RTL_PROCESS_MODULE_INFORMATION
{
    void* Section;
    void* MappedBase;
    void* ImageBase;
    unsigned long ImageSize;
    unsigned long Flags;
    unsigned short LoadOrderIndex;
    unsigned short InitOrderIndex;
    unsigned short LoadCount;
    unsigned short OffsetToFileName;
    unsigned char  FullPathName[MAXIMUM_FILENAME_LENGTH];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES
{
    unsigned long NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;


NTSTATUS module::name2pid(PCWSTR executable_name, PHANDLE pOutHandle)
{
    NTSTATUS status;
    PVOID buffer = NULL;
    ULONG bufferSize = 0;
    BOOLEAN found = FALSE;
    PSYSTEM_PROCESS_INFORMATION spi = NULL;
    UNICODE_STRING targetName;

    *pOutHandle = nullptr;

    RtlInitUnicodeString(&targetName, executable_name);

    status = ZwQuerySystemInformation(SystemProcessInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH)
        return status;

    buffer = ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'proc');
    if (!buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    status = ZwQuerySystemInformation(SystemProcessInformation, buffer, bufferSize, &bufferSize);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buffer, 'proc');
        return status;
    }

    spi = (PSYSTEM_PROCESS_INFORMATION)buffer;
    while (TRUE) {
        if (spi->UniqueProcessId && spi->ImageName.Buffer) {
            UNICODE_STRING currentName;
            RtlInitUnicodeString(&currentName, spi->ImageName.Buffer);

            if (RtlCompareUnicodeString(&currentName, &targetName, FALSE) == 0) {
                *pOutHandle = spi->UniqueProcessId;
                found = TRUE;
                break;
            }
        }

        if (spi->NextEntryOffset == 0)
            break;

        spi = (PSYSTEM_PROCESS_INFORMATION)((PUCHAR)spi + spi->NextEntryOffset);
    }

    ExFreePoolWithTag(buffer, 'proc');

    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

unsigned long long module::Internal_GetSystemModuleBase(const char* module_name)
{
    unsigned long info = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, 0, info, &info);
    if (!info)
        return 0;

    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePoolWithTag(NonPagedPool, info, 'tran');
    status = ZwQuerySystemInformation(SystemModuleInformation, modules, info, &info);
    if (!NT_SUCCESS(status))
        return 0;

    void* module_base = 0;
    PRTL_PROCESS_MODULE_INFORMATION current_module = modules->Modules;
    if (modules->NumberOfModules > 0)
    {
        if (module_name)
        {
            for (auto i = 0; i < modules->NumberOfModules; i++)
            {
                if (!strcmp((CHAR*)current_module[i].FullPathName, module_name))
                    module_base = current_module[i].ImageBase;
            }
        }
        else
        {
            module_base = modules->Modules[0].ImageBase;
        }
    }
    if (modules)
        ExFreePoolWithTag(modules, 'tran');

    return (unsigned long long)module_base;
}

SIZE_T module::Internal_GetSystemModuleSize(const char* module_name)
{
    unsigned long info = 0;

    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, 0, info, &info);
    if (!info)
        return 0;

    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePoolWithTag(NonPagedPool, info, 'tran');

    status = ZwQuerySystemInformation(SystemModuleInformation, modules, info, &info);
    if (!NT_SUCCESS(status))
        return 0;

    size_t module_size = 0;
    PRTL_PROCESS_MODULE_INFORMATION current_module = modules->Modules;
    if (modules->NumberOfModules > 0)
    {
        if (module_name)
        {
            for (auto i = 0; i < modules->NumberOfModules; i++)
            {
                if (!strcmp((CHAR*)current_module[i].FullPathName, module_name))
                    module_size = current_module[i].ImageSize;
            }
        }
    }

    if (modules)
        ExFreePoolWithTag(modules, 'tran');

    return module_size;
}

PVOID module::GetProcessBaseAddress(PEPROCESS pid)
{
    return PsGetProcessSectionBaseAddress(pid);
}
_declspec(noinline) auto resolve_address(
    uintptr_t Instruction,
    ULONG OffsetOffset,
    ULONG InstructionSize) -> uintptr_t
{

    LONG RipOffset = *(PLONG)(Instruction + OffsetOffset);
    auto ResolvedAddr = (
        Instruction +
        InstructionSize +
        RipOffset);

    return ResolvedAddr;
}

uintptr_t get_ntos_base_address() {

    typedef unsigned char uint8_t;
    auto Idt_base = reinterpret_cast<uintptr_t>(KeGetPcr()->IdtBase);
    auto align_page = *reinterpret_cast<uintptr_t*>(Idt_base + 4) >> 0xc << 0xc;

    for (; align_page; align_page -= PAGE_SIZE)
    {
        for (int index = 0; index < PAGE_SIZE - 0x7; index++)
        {
            auto current_address = static_cast<intptr_t>(align_page) + index;

            if (*reinterpret_cast<uint8_t*>(current_address) == 0x48
                && *reinterpret_cast<uint8_t*>(current_address + 1) == 0x8D
                && *reinterpret_cast<uint8_t*>(current_address + 2) == 0x1D
                && *reinterpret_cast<uint8_t*>(current_address + 6) == 0xFF) //48 8d 1D ?? ?? ?? FF
            {
                // rva our virtual address lol
                auto Ntosbase = resolve_address(current_address, 3, 7);
                if (!((UINT64)Ntosbase & 0xfff))
                {
                    return Ntosbase;
                }
            }
        }
    }
    return 0;
}

//struct section_header_t {
//    char m_name[0x8];
//    union {
//        int32_t m_physical_address;
//        int32_t m_virtual_size;
//    };
//    int32_t m_virtual_address;
//    int32_t m_size_of_raw_data;
//    int32_t m_pointer_to_raw_data;
//    int32_t m_pointer_to_relocations;
//    int32_t m_pointer_to_line_numbers;
//    int16_t m_number_of_relocations;
//    int16_t m_number_of_line_numbers;
//    int32_t m_characteristics;
//};
//
//struct list_entry_t {
//    list_entry_t* m_flink;
//    list_entry_t* m_blink;
//};
//
//enum pe_magic_t {
//    dos_header = 0x5a4d,
//    nt_headers = 0x4550,
//    opt_header = 0x020b
//};
//
//struct data_directory_t {
//    int32_t m_virtual_address;
//    int32_t m_size;
//
//    template< class type_t >
//
//    type_t as_rva(
//        unsigned char* rva
//    ) {
//        return reinterpret_cast<type_t>(rva + m_virtual_address);
//    }
//};
//
//struct dos_header_t {
//    int16_t m_magic;
//    int16_t m_cblp;
//    int16_t m_cp;
//    int16_t m_crlc;
//    int16_t m_cparhdr;
//    int16_t m_minalloc;
//    int16_t m_maxalloc;
//    int16_t m_ss;
//    int16_t m_sp;
//    int16_t m_csum;
//    int16_t m_ip;
//    int16_t m_cs;
//    int16_t m_lfarlc;
//    int16_t m_ovno;
//    int16_t m_res0[0x4];
//    int16_t m_oemid;
//    int16_t m_oeminfo;
//    int16_t m_res1[0xa];
//    int32_t m_lfanew;
//
//
//    constexpr bool is_valid() {
//        return m_magic == pe_magic_t::dos_header;
//    }
//};
//
//struct export_directory_t {
//    int32_t m_characteristics;
//    int32_t m_time_date_stamp;
//    int16_t m_major_version;
//    int16_t m_minor_version;
//    int32_t m_name;
//    int32_t m_base;
//    int32_t m_number_of_functions;
//    int32_t m_number_of_names;
//    int32_t m_address_of_functions;
//    int32_t m_address_of_names;
//    int32_t m_address_of_names_ordinals;
//};
//
//struct nt_headers_t {
//    int32_t m_signature;
//    int16_t m_machine;
//    int16_t m_number_of_sections;
//    int32_t m_time_date_stamp;
//    int32_t m_pointer_to_symbol_table;
//    int32_t m_number_of_symbols;
//    int16_t m_size_of_optional_header;
//    int16_t m_characteristics;
//
//    int16_t m_magic;
//    int8_t m_major_linker_version;
//    int8_t m_minor_linker_version;
//    int32_t m_size_of_code;
//    int32_t m_size_of_initialized_data;
//    int32_t m_size_of_uninitialized_data;
//    int32_t m_address_of_entry_point;
//    int32_t m_base_of_code;
//    uint64_t m_image_base;
//    int32_t m_section_alignment;
//    int32_t m_file_alignment;
//    int16_t m_major_operating_system_version;
//    int16_t m_minor_operating_system_version;
//    int16_t m_major_image_version;
//    int16_t m_minor_image_version;
//    int16_t m_major_subsystem_version;
//    int16_t m_minor_subsystem_version;
//    int32_t m_win32_version_value;
//    int32_t m_size_of_image;
//    int32_t m_size_of_headers;
//    int32_t m_check_sum;
//    int16_t m_subsystem;
//    int16_t m_dll_characteristics;
//    uint64_t m_size_of_stack_reserve;
//    uint64_t m_size_of_stack_commit;
//    uint64_t m_size_of_heap_reserve;
//    uint64_t m_size_of_heap_commit;
//    int32_t m_loader_flags;
//    int32_t m_number_of_rva_and_sizes;
//
//    data_directory_t m_export_table;
//    data_directory_t m_import_table;
//    data_directory_t m_resource_table;
//    data_directory_t m_exception_table;
//    data_directory_t m_certificate_table;
//    data_directory_t m_base_relocation_table;
//    data_directory_t m_debug;
//    data_directory_t m_architecture;
//    data_directory_t m_global_ptr;
//    data_directory_t m_tls_table;
//    data_directory_t m_load_config_table;
//    data_directory_t m_bound_import;
//    data_directory_t m_iat;
//    data_directory_t m_delay_import_descriptor;
//    data_directory_t m_clr_runtime_header;
//    data_directory_t m_reserved;
//
//
//    constexpr bool is_valid() {
//        return m_signature == pe_magic_t::nt_headers
//            && m_magic == pe_magic_t::opt_header;
//    }
//};
//
//struct unicode_string_t {
//    uint16_t m_length;
//    uint16_t m_maximum_length;
//    wchar_t* m_buffer;
//};
//
//
//template<class type_t>
//type_t find_export(const char* export_name) {
//    
//
//    auto NTOS = ntos_image_base;
//    if (NTOS == NULL) {
//        NTOS = get_ntos_base_address();
//        ntos_image_base = NTOS;
//        kernel_base = NTOS;
//    }
//    auto dos_header = reinterpret_cast<dos_header_t*>(NTOS);
//    if (!dos_header->is_valid()) {
//        return nullptr;  // Return nullptr on failure instead of `false`.
//    }
//
//    auto m_nt_header = reinterpret_cast<nt_headers_t*>(reinterpret_cast<uint64_t>(dos_header) + dos_header->m_lfanew);
//    if (!m_nt_header->is_valid()) {
//        return nullptr;  // Return nullptr on failure instead of `false`.
//    }
//
//    auto library{ reinterpret_cast<int8_t*>(dos_header) };
//    auto export_directory =
//        reinterpret_cast<export_directory_t*>(NTOS + m_nt_header->m_export_table.m_virtual_address);
//    if (!export_directory->m_address_of_functions
//        || !export_directory->m_address_of_names
//        || !export_directory->m_address_of_names_ordinals) {
//        return nullptr;  // Return nullptr on failure instead of an empty object.
//    }
//
//    auto names{ reinterpret_cast<int32_t*>(library + export_directory->m_address_of_names) };
//    auto functions{ reinterpret_cast<int32_t*>(library + export_directory->m_address_of_functions) };
//    auto ordinals{ reinterpret_cast<int16_t*>(library + export_directory->m_address_of_names_ordinals) };
//
//    for (int32_t i = 0; i < export_directory->m_number_of_names; i++) {
//        auto current_name{ library + names[i] };
//        auto current_function{ library + functions[ordinals[i]] };
//
//
//        if (!strcmp(export_name, reinterpret_cast<char*>(current_name)))
//            return reinterpret_cast<type_t>(current_function);
//    }
//    return nullptr;  // Return nullptr on failure instead of 0.
//}
//
//void* mm_map_io_space_ex(
//    PHYSICAL_ADDRESS PhysicalAddress,
//    SIZE_T NumberOfBytes,
//    ULONG Protect
//) {
//
//    auto function_address = find_export<addr_t>(E("MmMapIoSpaceEx"));
//    if (!function_address) {
//        return {};
//    }
//
//    using function_t = void* (
//        PHYSICAL_ADDRESS PhysicalAddress,
//        SIZE_T NumberOfBytes,
//        ULONG Protect
//        );
//
//    return reinterpret_cast<function_t*>(function_address) (
//        PhysicalAddress,
//        NumberOfBytes,
//        Protect);
//}
//
//void* mm_map_io_space(
//    uintptr_t physical_address,
//    SIZE_T number_of_bytes
//) {
//    
//
//    PHYSICAL_ADDRESS phys_addr{ physical_address };
//
//    auto function_address = find_export<addr_t>(E("MmMapIoSpace"));
//    if (!function_address) {
//        return {};
//    }
//
//    using function_t = void* (
//        PHYSICAL_ADDRESS physical_address,
//        SIZE_T number_of_bytes,
//        MEMORY_CACHING_TYPE cache_type
//        );
//
//    return reinterpret_cast<function_t*>(function_address) (
//        phys_addr,
//        number_of_bytes,
//        MmNonCached);
//}
//
//void mm_unmap_io_space(
//    PVOID BaseAddress,
//    SIZE_T NumberOfBytes
//) {
//    
//    auto function_address = find_export<addr_t>(E("MmUnmapIoSpace"));
//    if (!function_address) {
//        return;
//    }
//
//    using function_t = void(
//        PVOID BaseAddress,
//        SIZE_T NumberOfBytes
//        );
//
//    return reinterpret_cast<function_t*>(function_address) (
//        BaseAddress,
//        NumberOfBytes);
//}