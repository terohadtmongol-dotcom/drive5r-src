#pragma once
#include <ntifs.h>
#include <windef.h>
#include "../ioctl_codes.h"
#include "../structs.h"
#include "../../../memory/read.h"
#include "../../../memory/write.h"
#include "../../../process/baseaddress.h"
#include "../../../process/moduleaddress.h"
#include "../../../mouse/mouse.h"
#include "../../../process/process.h"

namespace Handler
{
	NTSTATUS io_controller(PDEVICE_OBJECT device_obj, PIRP irp);
}