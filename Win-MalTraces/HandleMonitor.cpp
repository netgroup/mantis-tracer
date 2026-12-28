#include "Global.h"
#include "HandleMonitor.h"

//not defined in the kernel headers
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION	(0x0008)
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE		(0x0020)
#endif

//must be unique between the drivers loaded on the machine
#define HANDLE_MONITOR_ALTITUDE L"385120.7719"

static PVOID ObRegistrationHandle = NULL;

/*Rights needed to write a payload in the target or to duplicate its thread pool objects*/
static BOOLEAN IsProcessInjectionAccess(ACCESS_MASK access)
{
	const ACCESS_MASK writeMask = PROCESS_VM_WRITE | PROCESS_VM_OPERATION;

	return (access & writeMask) == writeMask || (access & PROCESS_DUP_HANDLE) != 0;
}

/*Process and thread objects are signaled on exit: no exit notify will clean them from the map*/
static BOOLEAN IsObjectTerminated(PVOID Object)
{
	LARGE_INTEGER noWait = { 0 };

	return KeWaitForSingleObject(Object, Executive, KernelMode, FALSE, &noWait) == STATUS_SUCCESS;
}

/*Post operation: only the handles really granted are considered, not the denied requests*/
static VOID OnHandlePostOperation(
	_In_ PVOID RegistrationContext,
	_In_ POB_POST_OPERATION_INFORMATION Info)
{
	UNREFERENCED_PARAMETER(RegistrationContext);

	if (Info->KernelHandle || !NT_SUCCESS(Info->ReturnStatus)) {
		return;
	}

	ACCESS_MASK access;
	if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
		access = Info->Parameters->CreateHandleInformation.GrantedAccess;
	}
	else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
		access = Info->Parameters->DuplicateHandleInformation.GrantedAccess;
	}
	else {
		return;
	}

	//select the target, check the rights first because this runs for every handle of the system
	ULONG targetPid;
	ULONG targetTid = 0;
	BOOLEAN isThread = (Info->ObjectType == *PsThreadType);

	if (isThread) {
		//THREAD_SET_CONTEXT is needed to queue a user APC and to change the context
		if ((access & THREAD_SET_CONTEXT) == 0) {
			return;
		}
		targetPid = PtrToUlong(PsGetThreadProcessId((PETHREAD)Info->Object));
		targetTid = PtrToUlong(PsGetThreadId((PETHREAD)Info->Object));
	}
	else {
		if (!IsProcessInjectionAccess(access)) {
			return;
		}
		targetPid = PtrToUlong(PsGetProcessId((PEPROCESS)Info->Object));
	}

	ULONG pid = PtrToUlong(PsGetCurrentProcessId());
	ULONG tid = PtrToUlong(PsGetCurrentThreadId());

	//a process handle to itself gives nothing new and must not drop its own thread filter
	if (targetPid == 0 || (isThread && targetTid == 0) || (!isThread && targetPid == pid)) {
		return;
	}

	if (!IsThreadMonitored(Monitored_process, pid, tid) || IsObjectTerminated(Info->Object)) {
		return;
	}

	NTSTATUS status = isThread ?
		AddTargetThread(Monitored_process, targetPid, targetTid) :
		InsertIntoHashMap(Monitored_process, targetPid, NULL);

	if (!NT_SUCCESS(status)) {
		KdPrint(("[!HANDLE!] Error adding target [%lu,%lu] (0x%08X)\n", targetPid, targetTid, status));
	}
	else if (status != STATUS_OBJECT_NAME_EXISTS) {
		KdPrint(("[HANDLE] [%lu,%lu] got access 0x%08X, target [%lu,%lu] now monitored\n",
			pid, tid, access, targetPid, targetTid));
	}
}

NTSTATUS StartHandleMonitor()
{
	OB_OPERATION_REGISTRATION operations[2] = { 0 };
	OB_CALLBACK_REGISTRATION registration = { 0 };

	operations[0].ObjectType = PsProcessType;
	operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
	operations[0].PostOperation = OnHandlePostOperation;

	operations[1].ObjectType = PsThreadType;
	operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
	operations[1].PostOperation = OnHandlePostOperation;

	registration.Version = OB_FLT_REGISTRATION_VERSION;
	registration.OperationRegistrationCount = ARRAYSIZE(operations);
	RtlInitUnicodeString(&registration.Altitude, HANDLE_MONITOR_ALTITUDE);
	registration.OperationRegistration = operations;

	return ObRegisterCallbacks(&registration, &ObRegistrationHandle);
}

VOID StopHandleMonitor()
{
	if (ObRegistrationHandle != NULL) {
		//waits for the callbacks in progress
		ObUnRegisterCallbacks(ObRegistrationHandle);
		ObRegistrationHandle = NULL;
	}
}
