#pragma once
#include <ntifs.h>
#include <windef.h>
#include "../core/handlers/structs.h"
#include "../core/handlers/ioctl_codes.h"
#include "../core/handlers/cr3.h"
#include "../core/helper/helper.h"
#include "../core/handlers/import.h"


namespace Read
{
	NTSTATUS ReadMemory(ReadStruct x);
	NTSTATUS read(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read);
}