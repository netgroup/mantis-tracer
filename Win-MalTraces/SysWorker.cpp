#include "Global.h"
#include "Callout.h"
#include "NetworkFiltering.h"
#include "SysWorker.h"

PDEVICE_OBJECT SysWorkerObject;

//One reference for each queued write. Zero is the initialized state
static EX_RUNDOWN_REF WorkersRundown;

//Wait for the queued writes, new ones are refused
VOID Wait_Workers()
{
	ExWaitForRundownProtectionRelease(&WorkersRundown);
}

NTSTATUS StartUp_Worker(
	_In_ PDEVICE_OBJECT DeviceObject,
	_In_ SaveLine line,
	_In_ IO_WORKITEM_ROUTINE workRoutine
)
{
	//allocate context
	PWIR_Context context = (PWIR_Context)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(WIR_Context), SYS_WORKER_TAG);
	if (context == NULL)
	{
		KdPrint(("[!SYSWORK!] Can't allocate context \n"));
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	//Creation of workItem 
	PIO_WORKITEM workItem;
	workItem = IoAllocateWorkItem(DeviceObject);
	PSaveLine  tmp = (PSaveLine)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(SaveLine), LINE_TAG);

	if (tmp == NULL)
	{
		KdPrint(("[!SYSWORK!] Can't allocate line \n"));
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	if (workItem == NULL) {
		KdPrint(("[!SYSWORK!] Can't allocate work item \n"));
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	else {
		if (!ExAcquireRundownProtection(&WorkersRundown)) {
			//driver is unloading
			IoFreeWorkItem(workItem);
			ExFreePoolWithTag(tmp, LINE_TAG);
			ExFreePoolWithTag(context, SYS_WORKER_TAG);
			return STATUS_DELETE_PENDING;
		}

		RtlCopyMemory((PVOID)tmp, &line, sizeof(SaveLine));
		context->workItem = workItem;
		context->line_to_save = tmp;

		IoQueueWorkItem(workItem, workRoutine, RealTimeWorkQueue, (PVOID)context);
	

		return STATUS_SUCCESS;
	}
}

VOID internal_Contex_Free(PWIR_Context cont) {
	
	IoFreeWorkItem(cont->workItem); //  TODO va in errore ??, studiare se fare rilascio
	ExFreePoolWithTag(cont->line_to_save, LINE_TAG);
	ExFreePoolWithTag(cont, SYS_WORKER_TAG);

}

_Use_decl_annotations_
VOID WIR_SaveFile(
	PDEVICE_OBJECT  DeviceObject,
	PVOID  Context
)
{
	UNREFERENCED_PARAMETER(DeviceObject);
	NTSTATUS status;
	//saving on file
	if (Context != NULL) {
		PWIR_Context tmp = (PWIR_Context)Context;
		PSaveLine line = tmp->line_to_save;

		status = ZwWriteFile(logFile, NULL, NULL, NULL, &IoStatusBlock, (PVOID)line->line, (ULONG)line->Lsize, NULL, NULL);

		if (!NT_SUCCESS(status))
		{
			DbgPrint("[SYSWORK]: Writing file error\n");
		}

		internal_Contex_Free((PWIR_Context)Context);
		ExReleaseRundownProtection(&WorkersRundown);
	}
	else
	{
		DbgPrint("[SYSWORK]: Context null\n");
	}

}