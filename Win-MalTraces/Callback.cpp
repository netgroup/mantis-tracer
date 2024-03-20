#include "Global.h"
#include "Callback.h"

NTSTATUS StopProcessMonitor() {
	
	NTSTATUS status = STATUS_SUCCESS;

	/*Process notify deletion*/
	status = PsSetCreateProcessNotifyRoutineEx(OnProcessNotify, TRUE);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("[!PROBE!] PsSetCreateProcessNotifyRoutineEx deletion failed (0x%08X)\n", status);
	}

	/*Thread notify deletion*/
	status = PsRemoveCreateThreadNotifyRoutine(OnCreateThreadNotify);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("[!PROBE!] PsRemoveCreateThreadNotifyRoutine deletion failed (0x%08X)\n", status);
	}

	KdPrint(("[+PROBE+] StopProcess completed last status (0x%08X)\n", status));
	return STATUS_SUCCESS;
}

/*Starting function for callback mechanism implementation*/
NTSTATUS StartProcessMonitor() {

	NTSTATUS status = STATUS_SUCCESS;
	/*Process notify creation*/
	status = PsSetCreateProcessNotifyRoutineEx(OnProcessNotify, FALSE);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("[!PROBE!] PsSetCreateProcessNotifyRoutineEx failed (0x%08X)\n", status);
		StopProcessMonitor();
		return status;
	}

	/*Thread notify creation*/
	status = PsSetCreateThreadNotifyRoutine(OnCreateThreadNotify);
	if (!NT_SUCCESS(status))
	{
		DbgPrint("[!PROBE!] PsSetCreateThreadNotifyRoutine failed (0x%08X)\n", status);
		StopProcessMonitor();
		return status;
	}

	KdPrint(("[+PROBE+] StartProcess completed with status (0x%08X)\n", status));
	return status;
}


void
OnProcessNotify(
	_Inout_ PEPROCESS Process,
	_In_	HANDLE ProcessId,
	_Inout_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
	UNREFERENCED_PARAMETER(Process);
	/*Create info is null if the process exiting*/


	if (CreateInfo) {
		//Logic for process creation monitoring

		//is a process creation, need to control only Parent process

		ULONG processParent = PtrToUlong(CreateInfo->CreatingThreadId.UniqueProcess);

		//check if parent is in hashmap
		if (NT_SUCCESS(LookupInHashMap(Monitored_process, processParent))) {

			//parent process is in hash map so the actual process need to be monitored
			if (!NT_SUCCESS(InsertIntoHashMap(Monitored_process, PtrToUlong(ProcessId), NULL)))
			{
				KdPrint(("[!] Error in InsertIntoHashMap (new process) \n"));
				return;
			}


		}


	}
	else
	{
		//Logic for process exiting monitoring
		//remove from watched

		//check if process is in hashmap
		ULONG pid = PtrToUlong(ProcessId);
		if (NT_SUCCESS(LookupInHashMap(Monitored_process, pid))) {

			if (!NT_SUCCESS(RemoveFromHashMap(Monitored_process, pid)))
			{
				KdPrint(("[!] Error in RemoveFromHashMap process %lu \n", pid));
				return;
			}

		}

	}
}

void OnCreateThreadNotify(
	_In_ HANDLE		ProcessId,
	_In_ HANDLE		ThreadId,
	_In_ BOOLEAN	Create
)
{

	UNREFERENCED_PARAMETER(ThreadId);
	ULONG pid = PtrToUlong(ProcessId);
	if (NT_SUCCESS(LookupInHashMap(Monitored_process, pid))) {
		//ULONG tid = PtrToUlong(ThreadId);
		
		if (Create == TRUE)
		{
			//TODO not need to monitor this thread
			
			


		}
		else
		{
			//TODO not need to monitor this thread


		}

	}


}


