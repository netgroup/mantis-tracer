#include "Global.h"
#include "IoCtlCommand.h"
#include "NetworkFiltering.h"

//Functions

void DriverClose(PDRIVER_OBJECT DriverObject);

NTSTATUS DeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);


extern "C"

NTSTATUS
DriverEntry(
	_In_ PDRIVER_OBJECT DriverObject,
	_In_ PUNICODE_STRING RegistryPath)
{
	KdPrint(("[+MALTRACE+] RegistryPath at (%S)\n", RegistryPath->Buffer));

	NTSTATUS status = STATUS_SUCCESS;
	//NETWORK START

	
	status = Network_config_start(DriverObject,RegistryPath);
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!MALTRACE!] Failed to Network_config_start (0x%08X)\n", status));
		return status;
	}
	

	DriverObject->DriverUnload = DriverClose;
	DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DeviceControl;


	KdPrint(("[+MALTRACE+] Driver Entry completed\n"));
	return status;
}



/* This function operate the io control*/
NTSTATUS
DeviceControl(
	_In_ PDEVICE_OBJECT DeviceObject,
	_In_ PIRP Irp)
{
	NTSTATUS status = STATUS_SUCCESS;
	ULONG_PTR length = 0;
	PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
	ULONG location = stack->Parameters.DeviceIoControl.IoControlCode;

	switch (location)
	{
	case PROBE_START_MONITORING:
	{
		status = PROBE_StartMonitoring(DeviceObject, Irp);
		break;
	}
	case PROBE_STOP_MONITORING:
	{
		status = PROBE_StopMonitoring(DeviceObject, Irp);
		break;
	}
	case PROBE_TEST:
	{
		KdPrint(("[!MALTRACE!] TESTINGGGGG\n"));
		break;
	}
	case PROBE_ADDPROCESS:
	{
		status = PROBE_AddProcToMonitor(DeviceObject, Irp);
		break;
	}
	default:
		status = STATUS_INVALID_DEVICE_REQUEST;
		KdPrint(("[!MALTRACE!] STATUS_INVALID_DEVICE_REQUEST\n"));
		break;
	}

	Irp->IoStatus.Status = status;
	Irp->IoStatus.Information = length;

	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	return status;
}


/*
* Clean del driver
*/
void
DriverClose(
	PDRIVER_OBJECT DriverObject)
{
	UNREFERENCED_PARAMETER(DriverObject);
	KdPrint(("[+MALTRACE+] DriverClose\n"));
	Network_driver_unload();
	
}