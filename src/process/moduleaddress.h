#pragma once
#include <ntifs.h>
#include <windef.h>
#include "../core/handlers/structs.h"
#include "../core/handlers/ioctl_codes.h"

namespace ModuleAddress
{
	NTSTATUS GetModuleAddress(ModuleAddressStruct x);
}