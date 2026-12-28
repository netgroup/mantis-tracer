#pragma once

#define	SYS_WORKER_TAG		'Tbrk'

typedef struct __saveLine {
    char line[256];
    size_t Lsize = 256 * sizeof(char);
}SaveLine, * PSaveLine;

typedef struct _WIR_Context
{
    PIO_WORKITEM workItem;
    PSaveLine line_to_save;
}WIR_Context, * PWIR_Context;


extern PDEVICE_OBJECT SysWorkerObject;
extern VOID Wait_Workers();
extern NTSTATUS StartUp_Worker(_In_ PDEVICE_OBJECT DeviceObject, _In_ SaveLine line,_In_ IO_WORKITEM_ROUTINE workRoutine);
IO_WORKITEM_ROUTINE WIR_SaveFile;