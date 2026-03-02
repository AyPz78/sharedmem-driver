#include "../includes.h"
#include <vector>
#include <chrono>

struct DriverOperation
{
	bool user_connected;//0x0
	bool driver_connected;//0x1
	int pid;//0x6
	uintptr_t cr3;
	//read write operation
	int security_code;//0xA
	bool read_operation = false;
	bool write_operation = false;
	uint64_t address;//0xE
	uint64_t buffer;//0x16
	size_t size;//0x1E
	bool write;//0x26
	int bytes_read;
	bool kernel_is_used;//0x27
	uintptr_t base_address;//base address of the game process
	int HeartBeat;//il vas increase depuis le coté usermode si le driver vois que ca increase plus il se deconnecte et arret le loop
};

class Driver
{
public:
	DriverOperation* Op;

	void Init(void* shared_memory) {
		Op = (DriverOperation*)shared_memory;
		memset(Op, 0, sizeof(DriverOperation));  
	}

	void SetPid(int target_pid) {
		Op->pid = target_pid; 
	}

	void SetCR3(uintptr_t cr3) {
		Op->cr3 = cr3;
	}

	void Connect() {
		Op->user_connected = true;
	}

	bool IsDriverConnected() {
		return Op->driver_connected;
	}

	bool ReadMemory(uint64_t address, uint64_t &out_address, size_t size) {
		Op->read_operation = true;
		Op->write_operation = false;
		Op->address = address;
		//Op->buffer = (uint64_t)buffer;
		Op->size = size;
		Op->kernel_is_used = true;

		//while (Op->kernel_is_used) {
		//	_mm_pause();//Sleep(1);
		//}

		//out_address = Op->buffer;
		//printf("Op->buffer: %p\n", Op->buffer);
		out_address = Op->buffer;

		return true;
	}


	template <typename T>
	T rpm(uint64_t address) {
		T buffer;
		ReadMemory(address, (uint64_t&)buffer, sizeof(T));
		return buffer;
	}

	bool WriteMemory(uint64_t address, uint64_t buffer, size_t size) {
		Op->read_operation = false;
		Op->write_operation = true;
		Op->address = address;
		Op->buffer = buffer;
		Op->size = size;

		while (Op->kernel_is_used) {
			Sleep(1);
		}

		return true;
	}

} driver;

uintptr_t CreateCodeCave(HANDLE proc,size_t size = 0x40)
{
	return (uintptr_t)VirtualAllocEx(proc, NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}

DWORD FindProcessId(const std::wstring& processName)
{
	DWORD processId = 0;
	HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hSnapshot != INVALID_HANDLE_VALUE)
	{
		PROCESSENTRY32 pe;
		pe.dwSize = sizeof(PROCESSENTRY32);
		if (Process32First(hSnapshot, &pe))
		{
			do
			{
				if (wcscmp(pe.szExeFile, processName.c_str()) == 0)
				{
					processId = pe.th32ProcessID;
					break;
				}
			} while (Process32Next(hSnapshot, &pe));
		}
		CloseHandle(hSnapshot);
	}
	return processId;
}

uintptr_t GetModuleBaseAddress(DWORD pid, const std::wstring& moduleName)
{
	uintptr_t moduleBaseAddress = 0;
	HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
	if (hSnapshot != INVALID_HANDLE_VALUE)
	{
		MODULEENTRY32 me;
		me.dwSize = sizeof(MODULEENTRY32);
		if (Module32First(hSnapshot, &me))
		{
			do
			{
				printf("Module Found: %ws at Base Address: %p\n", me.szModule, me.modBaseAddr);
				if (wcscmp(me.szModule, moduleName.c_str()) == 0)
				{

					
					moduleBaseAddress = (uintptr_t)me.modBaseAddr;
					break;
				}
			} while (Module32Next(hSnapshot, &me));
		}
		CloseHandle(hSnapshot);
	}
	return moduleBaseAddress;
}

void ScanByte(int pid,BYTE* pattern)
{

	for (size_t i = 0; i < sizeof(pattern); i++)
	{
		printf("%02X \n", pattern[i]);
	}

	uintptr_t startAddress = 0x0000000000001000; 
	uintptr_t endAddress = 0x00007FFFFFFFFFFF; 

	HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	size_t bytesRead;
	uintptr_t buffer = 0x0;
	printf("Starting memory scan from %p to %p\n", (LPVOID)startAddress, (LPVOID)endAddress);
	while (true)
	{


		if(!ReadProcessMemory(hProcess, (LPVOID)startAddress, &buffer, endAddress, &bytesRead))
		{
			continue;
		}

		printf("Read %llu bytes from process memory.\n", bytesRead);
		for (SIZE_T i = 0; i < bytesRead - sizeof(pattern); i++)
		{
			printf("Scanning address: %p\n", (LPVOID)(startAddress + i));
			if (memcmp(&buffer + i, pattern, sizeof(pattern)) == 0)
			{
				printf("Pattern found at address: %p\n", (LPVOID)(startAddress + i));
				delete[] & buffer;
				return;
			}
		}

	}

}
 
template<typename T>
T rpm(HANDLE hproc ,uintptr_t address)
{
	T buffer;
	SIZE_T bytesRead;
	HANDLE hProcess = hproc;
	ReadProcessMemory(hProcess, (LPCVOID)address, &buffer, sizeof(T), &bytesRead);
	return buffer;
}

uintptr_t FindCodeCave(HANDLE proc, uintptr_t baseaddress, size_t minSize = 0x40) {
	IMAGE_DOS_HEADER dosHeader = rpm<IMAGE_DOS_HEADER>(proc, baseaddress);
	IMAGE_NT_HEADERS ntHeaders = rpm<IMAGE_NT_HEADERS>(proc, baseaddress + dosHeader.e_lfanew);

	uintptr_t sectionHeaderAddress = baseaddress + dosHeader.e_lfanew +
		offsetof(IMAGE_NT_HEADERS, OptionalHeader) +
		ntHeaders.FileHeader.SizeOfOptionalHeader;

	for (int i = 0; i < ntHeaders.FileHeader.NumberOfSections; i++) {
		IMAGE_SECTION_HEADER section = rpm<IMAGE_SECTION_HEADER>(proc,
			sectionHeaderAddress + (i * sizeof(IMAGE_SECTION_HEADER)));

		// FILTRE : Chercher UNIQUEMENT dans .text
		if (memcmp(section.Name, ".data", 5) != 0) {
			printf("Skipping section %.8s (not .data)\n", section.Name);
			continue;
		}

		DWORD characteristics = section.Characteristics;
		bool isWritable = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
		bool isReadable = (characteristics & IMAGE_SCN_MEM_READ) != 0;
		bool isExecutable = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

		printf("Checking section %.8s (Characteristics: %08X) - %s%s%s\n",
			section.Name,
			characteristics,
			isReadable ? "R" : "",
			isWritable ? "W" : "",
			isExecutable ? "X" : "");

		uintptr_t sectionAddress = baseaddress + section.VirtualAddress;
		uint32_t sectionSize = section.Misc.VirtualSize;

		if (sectionSize == 0 || sectionSize > 0x10000000) {
			continue;
		}

		std::vector<BYTE> buffer(sectionSize);
		SIZE_T bytesRead = 0;

		if (!ReadProcessMemory(proc, (LPCVOID)sectionAddress, buffer.data(), sectionSize, &bytesRead)) {
			printf("Failed to read section %.8s\n", section.Name);
			continue;
		}

		size_t currentCaveSize = 0;
		uintptr_t currentCaveStart = 0;

		// Parcourir la section byte par byte
		for (size_t j = 0; j < sectionSize; j++) {
			BYTE byte = buffer[j];

			// Si c'est un byte "cave" (NULL, INT3, NOP)
			if (byte == 0x00 || byte == 0xCC || byte == 0x90) {
				if (currentCaveSize == 0) {
					currentCaveStart = sectionAddress + j;
				}
				currentCaveSize++;

				// Si on a trouvé une cave assez grande
				if (currentCaveSize >= minSize) {
					printf("Code cave found at: %p in .text (size: %zu bytes)\n",
						(void*)currentCaveStart, currentCaveSize);
					return currentCaveStart;
				}
			}
			else {
				currentCaveSize = 0;
				currentCaveStart = 0;
			}
		}

		// Si on arrive ici, on a scanné .text sans trouver de cave assez grande
		printf("No code cave of size %zu found in .text section\n", minSize);
		return 0;
	}

	printf(".text section not found\n");
	return 0;
}
void ParseIdaSig(const char* idaSig, PUCHAR pattern, PUCHAR mask, size_t& outLen)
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

PBYTE PatternScanIDA(PVOID Base, DWORD Size, const char* idaSig)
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
PVOID UMFindPattern(HANDLE hProcess, PVOID ModuleBase, const char* idaSig)
{
	IMAGE_DOS_HEADER dos = { 0 };
	SIZE_T bytesRead = 0;

	if (!ReadProcessMemory(hProcess, ModuleBase, &dos, sizeof(IMAGE_DOS_HEADER), &bytesRead) || bytesRead != sizeof(IMAGE_DOS_HEADER))
		return nullptr;

	if (dos.e_magic != IMAGE_DOS_SIGNATURE)
		return nullptr;

	IMAGE_NT_HEADERS64 nt = { 0 };
	uint64_t nt_header_addr = (uint64_t)ModuleBase + dos.e_lfanew;

	if (!ReadProcessMemory(hProcess, (PVOID)nt_header_addr, &nt, sizeof(IMAGE_NT_HEADERS64), &bytesRead) || bytesRead != sizeof(IMAGE_NT_HEADERS64))
		return nullptr;

	if (nt.Signature != IMAGE_NT_SIGNATURE)
		return nullptr;

	uint64_t first_section_addr = nt_header_addr + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;

	for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i)
	{
		IMAGE_SECTION_HEADER section = { 0 };
		uint64_t section_header_addr = first_section_addr + (i * sizeof(IMAGE_SECTION_HEADER));

		if (!ReadProcessMemory(hProcess, (PVOID)section_header_addr, &section, sizeof(IMAGE_SECTION_HEADER), &bytesRead) || bytesRead != sizeof(IMAGE_SECTION_HEADER))
			continue;

		if (!memcmp(section.Name, ".data", 5) || !memcmp(section.Name, "PAGE", 4))
		{
			DWORD scan_size = section.Misc.VirtualSize;

			if (scan_size == 0 || scan_size > 50 * 1024 * 1024)
				continue;

			PBYTE section_buffer = (PBYTE)malloc(scan_size);
			if (!section_buffer)
				continue;

			uint64_t section_va = (uint64_t)ModuleBase + section.VirtualAddress;

			if (!ReadProcessMemory(hProcess, (PVOID)section_va, section_buffer, scan_size, &bytesRead) || bytesRead != scan_size)
			{
				free(section_buffer);
				continue;
			}

			PBYTE found = PatternScanIDA(section_buffer, scan_size, idaSig);

			if (found)
			{
				uint64_t offset = (uint64_t)(found - section_buffer);
				PBYTE result = (PBYTE)(section_va + offset);
				free(section_buffer);
				printf("Um Scanner Result %p\n", result);
				return result;
			}

			free(section_buffer);
		}
	}

	return nullptr;
}

int main()
{
	printf("SharedMem UM Loaded\n");

	DWORD pid = FindProcessId(L"notepad.exe");
	printf("pid %d \n", pid);
	HANDLE hproc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	printf("hproc %x\n",hproc );

	//code cave pour que le driver trouve notre ptr de notre code cave pour (eviter de creer le meme nom du proc)
	//uint64_t target_cave= CreateCodeCave(hproc, 0x40);
	uintptr_t baseAddress = GetModuleBaseAddress(pid, L"notepad.exe");
	printf("baseAddress %p \n", baseAddress);

	//check if pattern exists if not use code cave function we use the old one 
	uintptr_t addr = (uintptr_t)UMFindPattern(hproc,(PVOID)baseAddress,"68 69 64 65 6d 65 70");
	printf("Pattern found at address: %p\n", (LPVOID)addr);

	
	uint64_t target_cave = FindCodeCave(hproc, baseAddress, 0x50);

	if (addr)
	{
		target_cave = addr;
		printf("Using pattern address as code cave: %p\n", (LPVOID)target_cave);
	}

	printf("Code cave at address: %p\n", (LPVOID)target_cave);
	std::string key_comm = "hidemeplss";//le nom pour que le driver detect le bon proc
	DWORD MyPid = GetCurrentProcessId();
	std::cin.get();
	//allocation to our process
	//auto alloc_addr = VirtualAlloc(NULL, 0x200, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	auto alloc_addr = FindCodeCave(GetCurrentProcess(), (uint64_t)GetModuleHandle(0), 0x200);
	

	WriteProcessMemory(hproc, (LPVOID)target_cave, &key_comm, key_comm.size(), NULL);//key pour notre scan est trouvé lemplacement
	WriteProcessMemory(hproc, LPVOID(target_cave + 8), &alloc_addr, sizeof(alloc_addr), NULL);//alloc de notre processus
	WriteProcessMemory(hproc, LPVOID(target_cave + 0x10), &MyPid, sizeof(MyPid), NULL);//pid de notre processus

	int pid_drv = 0;
	ReadProcessMemory(hproc, (LPCVOID)(target_cave + 0x10), &pid_drv, sizeof(pid_drv), NULL);
	printf("Driver read pid: %d\n", pid_drv);

	driver.Init((void*)alloc_addr);
	driver.SetPid(pid);
	driver.Connect();


	while (true)
	{

		//read back the structure to see if driver connected
		if (driver.IsDriverConnected())
		{
			//inrease heartbeat to tell driver we are alive
			driver.Op->HeartBeat++;
			printf("Driver connected\n");
			printf("CR3: %llx\n", driver.Op->cr3);
			uint64_t returned_address = 0;

			const int count = 10000;

			auto start = std::chrono::high_resolution_clock::now();

			for (int i = 0; i < count; i++)
			{
				uint64_t value = driver.rpm<uint64_t>(baseAddress + i * 8);

				if(i % 2000 == 0)
					printf("Read %d: %llx\n", i, value);
		
			}

			auto end = std::chrono::high_resolution_clock::now();
			auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);

			double duration_ms = duration.count() / 1000.0;

			printf("%d reads: %f ms (%f ms/read, %d reads/sec)\n",
				count,
				duration_ms,
				duration_ms / count,
				(int)((count * 1000.0) / duration_ms));
		
			
			//printf("  Security Code: %d\n", driver.Op->security_code);
		}

		printf("Allocated memory at address: %p\n", alloc_addr);
		Sleep(1);
	}
	return 0;
}
