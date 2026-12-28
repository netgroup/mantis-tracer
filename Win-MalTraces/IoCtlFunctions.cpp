#include "Global.h"
#include "Common.h"
#include "IoCtlCommand.h"
#include "Callback.h"

//Global variable

PHT					Monitored_process;


//Serializes start, stop and add. Not a fast mutex: the notify functions need PASSIVE_LEVEL
static KMUTEX MonitorMutex;
static BOOLEAN monitoring_active = FALSE;

static VOID LockMonitor() {
	KeWaitForSingleObject(&MonitorMutex, Executive, KernelMode, FALSE, NULL);
}

static VOID UnlockMonitor() {
	KeReleaseMutex(&MonitorMutex, FALSE);
}

VOID PROBE_Initialize() {
	KeInitializeMutex(&MonitorMutex, 0);
}

static VOID StopMonitoringLocked() {
	if (!monitoring_active) {
		return;
	}

	network_active = FALSE;
	StopProcessMonitor();
	monitoring_active = FALSE;

	//the table is not freed here, a network callout in progress can still use it
	ht_clear(Monitored_process);
	KdPrint(("[PROBE] Hashmap cleared\n"));
}

//Unload, first step: no more notify and handle callbacks
VOID PROBE_Shutdown() {
	LockMonitor();
	StopMonitoringLocked();
	UnlockMonitor();
}

//Unload, last step: call it after the callouts are unregistered
VOID PROBE_FreeMap() {
	if (Monitored_process != NULL) {
		ht_destroy(Monitored_process);
		Monitored_process = NULL;
	}
}

NTSTATUS PROBE_StopMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp) {
	UNREFERENCED_PARAMETER(DeviceObject);
	UNREFERENCED_PARAMETER(Irp);

	LockMonitor();
	StopMonitoringLocked();
	UnlockMonitor();

	return STATUS_SUCCESS;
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
	
	LockMonitor();
	status = monitoring_active ?
		UpdateOrInsertIntoHashMapWithValue(Monitored_process, target->PProcessId, target->CProcessId) :
		STATUS_DEVICE_NOT_READY;
	UnlockMonitor();
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in UpdateOrInsertIntoHashMapWithValue \n"));
		return status;
	}
	KdPrint(("[Probe] Process [%lu,%lu] insert into hashmap\n", target->PProcessId, target->CProcessId));



	return status;
}

static NTSTATUS StartMonitoringLocked(_In_ PIRP Irp) {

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

	//a second start must not touch the running session
	if (monitoring_active)
	{
		KdPrint(("[!] Monitoring already active\n"));
		return STATUS_DEVICE_BUSY;
	}

	//create hash map, only the first time: it is freed on unload
	if (Monitored_process == NULL)
	{
		Monitored_process = ht_create();
		if (Monitored_process == NULL)
		{
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}
	KdPrint(("[PROBE] Monitored_process at (%p)\n", Monitored_process));

	//START PROCESS MONITORING
	status = InsertIntoHashMap(Monitored_process, target->PProcessId, NULL);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in InsertIntoHashMap Parent process \n"));
		ht_clear(Monitored_process);
		return status;
	}
	KdPrint(("[Probe] Process %lu insert into hashmap\n", target->PProcessId));
	status = InsertIntoHashMap(Monitored_process, target->CProcessId, NULL);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in InsertIntoHashMap Current process \n"));
		ht_clear(Monitored_process);
		return status;
	}
	KdPrint(("[PROBE ADD] Process %lu insert into hashmap\n", target->CProcessId));


	//start monitoring process
	status = StartProcessMonitor();
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!] Error in StartProcessMonitor \n"));
		ht_clear(Monitored_process);
		return status;
	}
	KdPrint(("[+PROBE+] PROBE_StartMonitoring completed with status (0x%08X)\n", status));

	monitoring_active = TRUE;
	network_active = TRUE;

	return status;
}

NTSTATUS PROBE_StartMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp) {
	UNREFERENCED_PARAMETER(DeviceObject);

	LockMonitor();
	NTSTATUS status = StartMonitoringLocked(Irp);
	UnlockMonitor();

	return status;
}
