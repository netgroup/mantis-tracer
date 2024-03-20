#include <stdio.h>
#include <Windows.h>
#include <strsafe.h>

#define PROBE_DEVICE	0x8000 //according to windows documentation, start value for 3rd party driver
#define PROBE_START_MONITORING		CTL_CODE(PROBE_DEVICE, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_STOP_MONITORING		CTL_CODE(PROBE_DEVICE, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_ADDPROCESS			CTL_CODE(PROBE_DEVICE, 0x803, METHOD_NEITHER, FILE_ANY_ACCESS)


typedef struct
{
	ULONG PProcessId;
	ULONG CProcessId;
}TargetProcess;


void printError(LPTSTR lpszFunction)
{
	// Retrieve the system error message for the last-error code

	LPVOID lpMsgBuf;
	LPVOID lpDisplayBuf;
	DWORD dw = GetLastError();

	FormatMessage(
		FORMAT_MESSAGE_ALLOCATE_BUFFER |
		FORMAT_MESSAGE_FROM_SYSTEM |
		FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		dw,
		MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
		(LPTSTR)&lpMsgBuf,
		0, NULL);

	// Display the error message and exit the process

	lpDisplayBuf = (LPVOID)LocalAlloc(LMEM_ZEROINIT,
		(lstrlen((LPCTSTR)lpMsgBuf) + lstrlen((LPCTSTR)lpszFunction) + 40) * sizeof(TCHAR));
	StringCchPrintf((LPTSTR)lpDisplayBuf,
		LocalSize(lpDisplayBuf) / sizeof(TCHAR),
		TEXT("%s failed with error %d: %s"),
		lpszFunction, dw, lpMsgBuf);
	//MessageBox(NULL, (LPCTSTR)lpDisplayBuf, TEXT("Error"), MB_OK);
	printf("ERROR: %ls\n", (LPCTSTR)lpDisplayBuf);

	LocalFree(lpMsgBuf);
	LocalFree(lpDisplayBuf);
	//ExitProcess(dw);
}

void safeExit(DWORD pid, DWORD tid) {
	printf("Closing the handles...\n");
	CloseHandle(ULongToHandle(pid));
	CloseHandle(ULongToHandle(tid));
}

int main(int argc, const char* argv[])
{
	TargetProcess target;
	BOOL success;
	// check arg length
	if (argc < 2)
	{
		printf("Usage:  TetingClient.exe <option>\nUse TetingClient.exe -h for options list\n");
		return 1;
	}

	printf("--- Opening handle to device ---\n");

	HANDLE hDriver = CreateFile(
		L"\\\\.\\WINMALTRACE",
		GENERIC_WRITE,
		FILE_SHARE_WRITE,
		nullptr,
		OPEN_EXISTING,
		0,
		nullptr);

	if (hDriver == INVALID_HANDLE_VALUE)
	{
		printf("!! Failed open Driver (%d)\n", GetLastError());
		return 1;
	}

	else
		printf("Get handle Driver complete [%p]\n\n", hDriver);

	if (strcmp(argv[1], "-h") == 0)
	{
		printf("---->  TetingClient.exe <option> LIST:\n\n");
		printf("\t-->  start start process monitoring\n");
		printf("\t-->  add add process monitoring\n");
		printf("\t-->  stop stop process monitoring\n");
		printf("\t-->  Extra arg: \n");
		printf("\t\t->  -pp (--parent) parent process value\n");
		printf("\t\t->  -cp (--child) child process value\n");
		printf("\t\t->  -th (--thread) thread value\n");
	}
	else if (strcmp(argv[1], "start") == 0) {
		if (argc < 6)
		{
			printf("Usage: TestingClient.exe start -pp <PPID> -cp <PID>\n");
			return 1;
		}

		printf("-- Starting PROBE_START_MONITORING --\n");

		if ( ( strcmp(argv[2], "-pp") != 0 || strcmp(argv[2], "--parent") ) &&
			 ( strcmp(argv[4], "-cp") != 0 || strcmp(argv[2], "--child" ) ) )
		{
			printf("!! Wrong usage!!\nUsage: TestingClient.exe start -pp <PPID> -cp <PID>\n");
		}
		
		target.PProcessId = atoi(argv[3]);
		target.CProcessId = atoi(argv[5]);
		printf("Target PProcessId:%d\nTarget ProcessId:%d\nStruct size %zu\n"
			, target.PProcessId, target.CProcessId, sizeof(target));

		success = DeviceIoControl(
			hDriver,
			PROBE_START_MONITORING,
			&target,
			sizeof(target),
			NULL,
			0,
			NULL,
			NULL);

		if (success)
		{
			printf("Start success!\n");
		}
		else
		{
			printf("Start failed\n");
		}
		

	}
	else if (strcmp(argv[1], "stop") == 0) {
		if (argc > 2)
		{
			printf("Usage: TestingClient.exe stop\n");
			return 1;
		}
		printf("-- Starting PROBE_STOP_MONITORING --\n");
		success = DeviceIoControl(
			hDriver,
			PROBE_STOP_MONITORING,
			NULL,
			NULL,
			NULL,
			0,
			NULL,
			NULL);

		if (success)
		{
			printf("Stop success!\n");
		}
		else
		{
			printf("Stop failed\n");
		}
		
	}
	else if (strcmp(argv[1], "add") == 0) {
		if (argc < 6)
		{
			printf("Usage: TestingClient.exe add -pp <PPID> -th <TID>\n");
			return 1;
		}

		printf("-- Starting PROBE_ADDPROCESS --\n");

		if ((strcmp(argv[2], "-pp") != 0 || strcmp(argv[2], "--parent")) &&
			(strcmp(argv[4], "-th") != 0 || strcmp(argv[2], "--thread")))
		{
			printf("!! Wrong usage!!\nUsage: TestingClient.exe add -pp <PPID> -th <TID>\n");
		}

		target.PProcessId = atoi(argv[3]);
		target.CProcessId = atoi(argv[5]);
		printf("Target PProcessId:%d\nTarget Thread:%d\nStruct size %zu\n"
			, target.PProcessId, target.CProcessId, sizeof(target));

		success = DeviceIoControl(
			hDriver,
			PROBE_ADDPROCESS,
			&target,
			sizeof(target),
			NULL,
			0,
			NULL,
			NULL);

		if (success)
		{
			printf("Add success!\n");
		}
		else
		{
			printf("Add failed\n");
		}


	}
	else
	{
		printf("[!] Unknown option\nUse TetingClient.exe -h for options list \n");
	}


	CloseHandle(hDriver);


	return 0;
}
