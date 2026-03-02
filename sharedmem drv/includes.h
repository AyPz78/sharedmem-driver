#pragma once
#include <ntifs.h>
#include <windef.h>
#include <ntimage.h>
#include <cstdint>
#include <intrin.h>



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

#define log(...) DbgPrintEx(0, 0, __VA_ARGS__)

#include "encryptions/encrypt.h"
#include "encryptions/callstack.h"

#include "mem/module/module.h"
#include "mem/scan/scanner.h"

#include "mem/cpy/copy.h"
#include "mem/dirbase/dirbase.h"

#include "handler/handler.h"




