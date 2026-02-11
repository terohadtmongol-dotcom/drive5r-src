#include <ntifs.h>
#include <windef.h>
#include "../handlers/cr3.h"
#include "../handlers/structs.h"
#include "../handlers/ioctl_codes.h"
#include "../../memory/read.h"
#include "../../memory/write.h"
#include "../../process/baseaddress.h"
#include "../handlers/handler/handler.h"
#include "../handlers/import.h"
#include "../handlers/ntos base/ntos_base.h"
#include "../../mouse/mouse.h"
#include "../handlers/trace/global.h"
#include "../handlers/imports.h"

//UNICODE_STRING name, link;

static inline void custom_Memcpy(const void* dstp, const void* srcp, UINT len)
{
	SPOOF_FUNC;
	ULONG* dst = (ULONG*)dstp;
	ULONG* src = (ULONG*)srcp;
	UINT i, tail;

	for (i = 0; i < (len / sizeof(ULONG)); i++)
		*dst++ = *src++;

	tail = len & (sizeof(ULONG) - 1);
	if (tail) {

		UCHAR* dstb = (UCHAR*)dstp;
		UCHAR* srcb = (UCHAR*)srcp;

		for (i = len - tail; i < len; i++)
			dstb[i] = srcb[i];
	}
}

UNICODE_STRING concatenate_strings(const wchar_t* str1, const wchar_t* str2)
{
	SPOOF_FUNC;
	UNICODE_STRING result;
	ud_spoof(RtlInitUnicodeString)(&result, nullptr);

	size_t length1 = wcslen(str1);
	size_t length2 = wcslen(str2);
	size_t totalLength = length1 + length2;

	result.Buffer = (wchar_t*)ud_spoof(ExAllocatePool)(NonPagedPool, (totalLength + 1) * sizeof(wchar_t));

	if (result.Buffer)
	{
		result.Length = (USHORT)(totalLength * sizeof(wchar_t));
		result.MaximumLength = (USHORT)((totalLength + 1) * sizeof(wchar_t));

		custom_Memcpy(result.Buffer, str1, length1 * sizeof(wchar_t));

		custom_Memcpy(result.Buffer + length1, str2, (length2 + 1) * sizeof(wchar_t));
	}

	return result;
}

typedef unsigned long long QWORD;
typedef unsigned short WORD;

typedef struct _RTL_PROCESS_MODULE_INFORMATION
{
	HANDLE Section;
	PVOID MappedBase;
	PVOID ImageBase;
	ULONG ImageSize;
	ULONG Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT OffsetToFileName;
	UCHAR  FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES
{
	ULONG NumberOfModules;
	RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;


#define MM_UNLOADED_DRIVERS_SIZE 50

typedef struct _MM_UNLOADED_DRIVER
{
	UNICODE_STRING 	Name;
	PVOID 			ModuleStart;
	PVOID 			ModuleEnd;
	ULONG64 		UnloadTime;
} MM_UNLOADED_DRIVER, * PMM_UNLOADED_DRIVER;

typedef struct PiDDBCacheEntry
{
	LIST_ENTRY		List;
	UNICODE_STRING	DriverName;
	ULONG			TimeDateStamp;
	NTSTATUS		LoadStatus;
	char			_0x0028[16];
}PIDCacheobj;

extern "C" NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(PUNICODE_STRING ObjectPath, ULONG Attributes, PACCESS_STATE PassedAccessState, ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID * ObjectPtr);
extern "C" POBJECT_TYPE * IoDriverObjectType;
extern "C" NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength);
extern "C" NTSTATUS WINAPI ZwQuerySystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
extern "C" NTSTATUS NTAPI ZwProtectVirtualMemory(HANDLE ProcessHandle, PVOID * BaseAddress, SIZE_T * NumberOfBytesToProtect, ULONG NewAccessProtection, PULONG OldAccessProtection);
extern "C" NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress, PEPROCESS TargetProcess, PVOID TargetAddress, SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);
extern "C" NTKERNELAPI NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS * Process);
extern "C" NTSYSAPI PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(IN PVOID                ModuleAddress);
extern "C" NTSYSAPI PVOID RtlLookupElementGenericTableAvl(PRTL_AVL_TABLE Table, PVOID Buffer);
extern "C" NTKERNELAPI PPEB  NTAPI PsGetProcessPeb(IN PEPROCESS Process);

typedef struct _ga {
	ULONGLONG* address;
} ga, * pga;

NTSTATUS unsupported_dispatch(PDEVICE_OBJECT device_obj, PIRP irp) {
	SPOOF_FUNC;
	UNREFERENCED_PARAMETER(device_obj);

	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	IoCompleteRequest(irp, IO_NO_INCREMENT);

	return irp->IoStatus.Status;
}

NTSTATUS dispatch_handler(PDEVICE_OBJECT device_obj, PIRP irp) {
	SPOOF_FUNC;
	UNREFERENCED_PARAMETER(device_obj);

	PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);

	switch (stack->MajorFunction) {
	case IRP_MJ_CREATE:
		break;
	case IRP_MJ_CLOSE:
		break;
	default:
		break;
	}

	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return irp->IoStatus.Status;
}

#define DEVICE_MODULE E(L"{564c6c62-ee64-4097-8da1-c17137850a1c}")
UNICODE_STRING device, dos_device; 

_declspec(noinline) auto resolve_address(
	std::uintptr_t Instruction,
	ULONG OffsetOffset,
	ULONG InstructionSize) -> std::uintptr_t
{
	LONG RipOffset = *(PLONG)(Instruction + OffsetOffset);
	auto ResolvedAddr = (
		Instruction +
		InstructionSize +
		RipOffset);

	return ResolvedAddr;
}

_declspec(noinline) auto get_ntos_base_address() -> std::uintptr_t
{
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

void DriverUnload(PDRIVER_OBJECT drv_obj)
{
	NTSTATUS Status = IoDeleteSymbolicLink(&dos_device);
	if (!NT_SUCCESS(Status))
		return;

	IoDeleteDevice(drv_obj->DeviceObject);
}

void CleanDriverSys(UNICODE_STRING driver_int, ULONG timeDateStamp) {
	SPOOF_FUNC;
	if (clearCache(driver_int, timeDateStamp) == 0) {
		//DbgPrint(E("[KRNL] PiDDB Cache Cleared"));
	}
	else {
		//DbgPrint(E("[KRNL] PiDDB Cache Failed"));
	}
	if (clearHashBucket(driver_int) == 0) {
		//DbgPrint(E("[KRNL] HashBucket Cache Cleared"));
	}
	else {
		//DbgPrint(E("[KRNL] HashBucket Cache Failed"));
	}
	if (CleanMmu(driver_int) == 0) {
		//DbgPrint(E("[KRNL] MMU / MML Cache Cleared"));
	}
	else {
		//DbgPrint(E("[KRNL] MMU / MML Cache Failed"));
	}
}



typedef struct _KNMI_HANDLER_CALLBACK
{
	struct _KNMI_HANDLER_CALLBACK* Next;
	void(*Callback)();
	void* Context;
	void* Handle;
} KNMI_HANDLER_CALLBACK, * PKNMI_HANDLER_CALLBACK;

typedef struct _KAFFINITY_EX
{
	USHORT Count;                                                           //0x0
	USHORT Size;                                                            //0x2
	ULONG Reserved;                                                         //0x4
	ULONGLONG Bitmap[20];                                                   //0x8
} KAFFINITY_EX, * PKAFFINITY_EX;

typedef ULONG KEPROCESSORINDEX;
extern "C" NTSYSAPI BOOLEAN  NTAPI KeInterlockedSetProcessorAffinityEx(PKAFFINITY_EX pAffinity, KEPROCESSORINDEX idxProcessor);


QWORD PswResolveRelativeAddress(
	QWORD Instruction,
	DWORD OffsetOffset,
	DWORD InstructionSize
)
{

	QWORD Instr = (QWORD)Instruction;
	INT32 RipOffset = *(INT32*)(Instr + OffsetOffset);
	QWORD ResolvedAddr = (QWORD)(Instr + InstructionSize + RipOffset);
	return ResolvedAddr;
}


NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
	SPOOF_FUNC;
	UNREFERENCED_PARAMETER(DriverObject);
	UNREFERENCED_PARAMETER(RegistryPath);

	ULONG RandomTime1 = RandomNumberInRange(1561795696, 1698136146); /* 1 */
	ULONG RandomTime2 = RandomNumberInRange(1561795696, 1698136146); /* 2 */
	CleanDriverSys(UNICODE_STRING(RTL_CONSTANT_STRING(L"Impl32.sys")), RandomTime1); // Clean Current Driver
	CleanDriverSys(UNICODE_STRING(RTL_CONSTANT_STRING(L"gdrv.sys")), RandomTime2); // Clean Vulnerable Driver (Used To Map - Gdrv.sys [time of signing 51D480EB/1372881131/2013 8:32:11 PM]

	if (!struc::ntos_image_base)
	{
		struc::ntos_image_base = NTOS::get_ntos_base_address();
	}

	NTSTATUS status = { };
	PDEVICE_OBJECT device_obj = { };

	device = concatenate_strings(E(L"\\Device\\"), DEVICE_MODULE);
	dos_device = concatenate_strings(E(L"\\DosDevices\\"), DEVICE_MODULE);

	status = IoCreateDevice(DriverObject, 0, &device, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &device_obj);
	
	if (!NT_SUCCESS(status))
		return status;

	status = IoCreateSymbolicLink(&dos_device, &device);
	
	if (!NT_SUCCESS(status))
		return status;

	for (int i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
		DriverObject->MajorFunction[i] = &unsupported_dispatch;

	device_obj->Flags |= DO_BUFFERED_IO;

	DriverObject->MajorFunction[IRP_MJ_CREATE] = &dispatch_handler;
	DriverObject->MajorFunction[IRP_MJ_CLOSE] = &dispatch_handler;
	DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = &Handler::io_controller;
	DriverObject->DriverUnload = DriverUnload;

	

	device_obj->Flags &= ~DO_DEVICE_INITIALIZING;

	return status;
}