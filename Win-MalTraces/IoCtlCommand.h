#pragma once

#define PROBE_DEVICE	0x8000 //according to windows documentation, start value for 3rd party driver

#define	TP_TAG		'TPtg'

//Probe command
//based on Windows documentation function start from 0x800
#define PROBE_START_MONITORING		CTL_CODE(PROBE_DEVICE, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_STOP_MONITORING		CTL_CODE(PROBE_DEVICE, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_TEST					CTL_CODE(PROBE_DEVICE, 0x802, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_GETHEAD				CTL_CODE(PROBE_DEVICE, 0x803, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_ADDPROCESS			CTL_CODE(PROBE_DEVICE, 0x803, METHOD_NEITHER, FILE_ANY_ACCESS)

extern VOID PROBE_Initialize();
extern VOID PROBE_Shutdown();
extern VOID PROBE_FreeMap();
extern NTSTATUS PROBE_StartMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
extern NTSTATUS PROBE_StopMonitoring(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
extern NTSTATUS PROBE_AddProcToMonitor(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
//extern NTSTATUS PROBE_GetHeadEvent(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
