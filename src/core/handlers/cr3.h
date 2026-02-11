#pragma once
#include <ntifs.h>
#include <windef.h>
#include "structs.h"
#include "../helper/helper.h"


namespace EacBypass
{
	NTSTATUS DecryptCr3Packet(DTBStruct ControlRegister);
}