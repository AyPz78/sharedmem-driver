#pragma once
#include "../../includes.h"
class scanner
{
	public:
		PBYTE PatternScanEx(PVOID Module, DWORD Size, LPCSTR Pattern, LPCSTR Mask);
		PBYTE PatternScan(PVOID Module, LPCSTR Pattern, LPCSTR Mask);
		void ParseIdaSig(const char* idaSig, PUCHAR pattern, PUCHAR mask, size_t& outLen);
		PBYTE PatternScanIDA(PVOID Base, DWORD Size, const char* idaSig);
		PBYTE KMFindPattern(PVOID ModuleBase, const char* idaSig);
		PBYTE UMFindPattern(uintptr_t cr3,PVOID ModuleBase, const char* idaSig);
};

inline scanner instance_scanner;