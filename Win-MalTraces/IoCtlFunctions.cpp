#include "Global.h"
#include "Common.h"
#include "IoCtlCommand.h"
#include "Callback.h"

//Global variable

PHT					Monitored_process;



NTSTATUS PROBE_StopMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp) {
	UNREFERENCED_PARAMETER(DeviceObject);
	UNREFERENCED_PARAMETER(Irp);
	NTSTATUS status = STATUS_SUCCESS;
	network_active = FALSE;
	status = StopProcessMonitor();

	ht_destroy(Monitored_process);
	KdPrint(("[PROBE] Hashmap destroy(0x%08X)\n", status));

	return status;
}

NTSTATUS PROBE_AddProcToMonitor(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp) {
	UNREFERENCED_PARAMETER(DeviceObject);
	UNREFERENCED_PARAMETER(Irp);
	NTSTATUS status = STATUS_SUCCESS;
	
	PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

	if (stack->Parameters.DeviceIoControl.IoControlCode != PROBE_ADDPROCESS) {
		KdPrint(("[!] Error on control code\n"));
		return STATUS_DATA_ERROR;
	}
	if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(TargetProcess))
	{
		KdPrint(("[!] STATUS_BUFFER_TOO_SMALL (%lu)\n", stack->Parameters.DeviceIoControl.InputBufferLength));
		return STATUS_BUFFER_TOO_SMALL;
	}

	TargetProcess* target = (TargetProcess*)stack->Parameters.DeviceIoControl.Type3InputBuffer;

	if (target == nullptr)
	{
		KdPrint(("[!] STATUS_INVALID_PARAMETER\n"));
		return STATUS_INVALID_PARAMETER;
	}
	
	status = UpdateOrInsertIntoHashMapWithValue(Monitored_process, target->PProcessId, target->CProcessId);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in UpdateOrInsertIntoHashMapWithValue \n"));
		return status;
	}
	KdPrint(("[Probe] Process [%lu,%lu] insert into hashmap\n", target->PProcessId, target->CProcessId));



	return status;
}

NTSTATUS PROBE_StartMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp) {

	UNREFERENCED_PARAMETER(DeviceObject);
	NTSTATUS status = STATUS_SUCCESS;

	PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

	if (stack->Parameters.DeviceIoControl.IoControlCode != PROBE_START_MONITORING) {
		KdPrint(("[!] Error on control code\n"));
		return STATUS_DATA_ERROR;
	}
	if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(TargetProcess))
	{
		KdPrint(("[!] STATUS_BUFFER_TOO_SMALL (%lu)\n", stack->Parameters.DeviceIoControl.InputBufferLength));
		return STATUS_BUFFER_TOO_SMALL;
	}

	TargetProcess* target = (TargetProcess*)stack->Parameters.DeviceIoControl.Type3InputBuffer;

	if (target == nullptr)
	{
		KdPrint(("[!] STATUS_INVALID_PARAMETER\n"));
		return STATUS_INVALID_PARAMETER;
	}

	//create hash map
	Monitored_process = ht_create();
	KdPrint(("[PROBE] Monitored_process created at (%p)\n", Monitored_process));



	//START PROCESS MONITORING
	status = InsertIntoHashMap(Monitored_process, target->PProcessId, NULL);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in InsertIntoHashMap Parent process \n"));
		return status;
	}
	KdPrint(("[Probe] Process %lu insert into hashmap\n", target->PProcessId));
	status = InsertIntoHashMap(Monitored_process, target->CProcessId, NULL);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in InsertIntoHashMap Current process \n"));
		return status;
	}
	KdPrint(("[PROBE ADD] Process %lu insert into hashmap\n", target->CProcessId));


	//start monitoring process
	status = StartProcessMonitor();
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in StartProcessMonitor \n"));
		return status;
	}
	KdPrint(("[+PROBE+] PROBE_StartMonitoring completed with status (0x%08X)\n", status));

	network_active = TRUE;

	return status;
}