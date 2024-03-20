#pragma once

/*Starting function for callback mechanism*/
extern NTSTATUS StartProcessMonitor();
extern NTSTATUS StopProcessMonitor();


/*Effective callback function*/
void
OnProcessNotify(
	_Inout_ PEPROCESS Process,
	_In_ HANDLE ProcessId,
	_Inout_ PPS_CREATE_NOTIFY_INFO CreateInfo);

void OnCreateThreadNotify(
	_In_ HANDLE ProcessId,
	_In_ HANDLE ThreadId,
	_In_ BOOLEAN Create
);
