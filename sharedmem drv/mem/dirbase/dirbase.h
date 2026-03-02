#pragma once
#include "../../includes.h"
class dirbase
{
	public:
		uint64_t get_process_cr3(DriverOperation x);
		uint64_t get_process_cr3ByPid(DWORD pid);
		
};

inline dirbase instance_dirbase;