#include "baseaddress.h"



NTSTATUS BaseAddress::GetBaseAddress(BaseAddressStruct x) {
	SPOOF_FUNC;

	if (!x->process_id)
		return STATUS_UNSUCCESSFUL;

	PEPROCESS process = NULL;
	ud_spoof(PsLookupProcessByProcessId)((HANDLE)x->process_id, &process);
	if (!process)
		return STATUS_UNSUCCESSFUL;

	ULONGLONG image_base = (ULONGLONG)ud_spoof(PsGetProcessSectionBaseAddress)(process);
	if (!image_base)
		return STATUS_UNSUCCESSFUL;

	RtlCopyMemory(x->address, &image_base, sizeof(image_base));
	ObDereferenceObject(process);

	return STATUS_SUCCESS;
}