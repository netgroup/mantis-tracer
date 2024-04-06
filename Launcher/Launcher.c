#include <stdio.h>
#include <Windows.h>
#include <strsafe.h>

#define PROBE_DEVICE	0x8000 //according to windows documentation, start value for 3rd party driver
#define PROBE_START_MONITORING		CTL_CODE(PROBE_DEVICE, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
#define PROBE_STOP_MONITORING		CTL_CODE(PROBE_DEVICE, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS)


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



int main(int argc, char* argv[])
{
    DWORD ParentPid = 0, ProcessId = 0;
    SIZE_T cbAttributeListSize = 0;
    PROCESS_INFORMATION pi;
    STARTUPINFOEX sie = { sizeof(sie) };
    HANDLE hParentProcess = NULL, ThreadHandle = NULL, hDriver = NULL;
    PPROC_THREAD_ATTRIBUTE_LIST pAttributeList = NULL;
    char szCommand[2048];
    szCommand[0] = L'\0';
    int ret;

    if (argc < 3) {
        printf("Usage: %s <parent_pid> <path> \"[command_line]\"\n", argv[0]);
        printf("<parent_pid>: use -1 for not explicit parent\n");
        return EXIT_FAILURE;
    }
    if (!(argv[2] && strlen(argv[2]))) {
        printf("FAIL ON ARGV 2 \n");
        return EXIT_FAILURE;
    }
    if (argc == 3) {
        rsize_t len = strlen(argv[2]) + 1;
        strncpy_s(szCommand, len, argv[2], len);
    }
    else
    {
        int i;
        for (i = 3; i <= argc; i++)
        {
            if (argv[i] && strlen(argv[i])
                )
            {
                strcat_s(szCommand, sizeof(szCommand), " ");
                strcat_s(szCommand, sizeof(szCommand), argv[i]);
                
            }
            
        }
    }


    memset(&sie, 0, sizeof(sie));
    memset(&pi, 0, sizeof(pi));

    ParentPid = atoi(argv[1]);
    if (ParentPid == 0) {
        printf("ParentPid is not correct!\n");
        return EXIT_FAILURE;
    }

    ParentPid = ParentPid == -1 ? GetCurrentProcessId() : ParentPid;

    printf("ParentPid = %d\n", ParentPid);

    InitializeProcThreadAttributeList(NULL, 1, 0, &cbAttributeListSize);

    pAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, cbAttributeListSize);

    if (pAttributeList == NULL)
    {
        printf("HeapAlloc error\n");
        return EXIT_FAILURE;
    }

    if (!InitializeProcThreadAttributeList(pAttributeList, 1, 0, &cbAttributeListSize))
    {
        printError(TEXT("InitializeProcThreadAttributeList"));
        return EXIT_FAILURE;
    }

    //----------------------------------------------------------------------------
    hDriver = CreateFile(
        L"\\\\.\\WINMALTRACE",
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);

    if (hDriver == INVALID_HANDLE_VALUE)
    {
        printf("!! Failed open Driver (%d)\n", GetLastError());
        return EXIT_FAILURE;
    }
    else
        printf("Get handle Driver complete\n");


    //----------------------------------------------------------------------------

    hParentProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ParentPid);

    if (hParentProcess == NULL)
    {
        printError(TEXT("OpenProcess"));
        return EXIT_FAILURE;
    }

    if (!UpdateProcThreadAttribute(pAttributeList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, &hParentProcess, sizeof(HANDLE), NULL, NULL))
    {
        printError(TEXT("UpdateProcThreadAttribute"));
        return EXIT_FAILURE;
    }

    sie.lpAttributeList = pAttributeList;

    printf("Going to create the process, with ParentPid = %d\n", ParentPid);
    printf("module name = %s\n", argv[2]);
    printf("command line = %s\n", szCommand);

   // getchar();

    BOOL result = CreateProcessA(
        argv[2],    // module name
        szCommand,  // command line
        NULL,       // Process handle not inheritable
        NULL,       // Thread handle not inheritable
        FALSE,      // handle inheritable == FALSE
        CREATE_DEFAULT_ERROR_MODE | CREATE_SUSPENDED | CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT, // creation flags
        NULL,       // use parent's environment
        NULL,       // use parent's current directory
        &sie,        // pointer to STARTUPINFO
        &pi);       // pointer to PROCESSINFORMATION

    if (!result) {
        printError(TEXT("CreateProcessA"));
        return EXIT_FAILURE;
    }

    DeleteProcThreadAttributeList(pAttributeList);

    CloseHandle(hParentProcess);

    DWORD pid = pi.dwProcessId;
    DWORD tid = pi.dwThreadId;

    if (!pid) {
        printf("General error. Failed to execute %s\n", szCommand);
        return EXIT_FAILURE;
    }

    printf("Suspended process: PID=0x%04X (%d), TID=0x%04X (%d)\n", pid, pid, tid, tid);
    
    //driver invocation
    //----------------------------------------------------
      

    printf("-- Starting PROBE_START_MONITORING --\n");

    TargetProcess* target = (TargetProcess*)VirtualAlloc(NULL, sizeof(TargetProcess), MEM_COMMIT, PAGE_READWRITE);

    if (target == NULL)
    {
        printf("!! Failed open Driver (%d)\n", GetLastError());
        return EXIT_FAILURE;
    }

    target->PProcessId = ParentPid;
    target->CProcessId = pid;

    printf("Target PProcessId:%d\nTarget ProcessId:%d\nStruct size %zu\n"
        , target->PProcessId, target->CProcessId, sizeof(target));


    BOOL success = DeviceIoControl(
        hDriver,
        PROBE_START_MONITORING,
        target,
        sizeof(TargetProcess),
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

    CloseHandle(hDriver);

    
    //---------------------------------------------------------------------------

    ThreadHandle = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);

    if (ThreadHandle == NULL) {
        printError(TEXT("OpenThread"));
        //CloseHandle(hDriver);
        safeExit(pid, tid);
        return EXIT_FAILURE;
    }

    DWORD resumeError = ResumeThread(ThreadHandle);

    if (resumeError == (DWORD)-1) {
        printError(TEXT("ResumeThread"));
        //CloseHandle(hDriver);
        CloseHandle(ThreadHandle);
        safeExit(pid, tid);

        return EXIT_FAILURE;
    }

    printf("Thread resumed. Waiting for the process to finish...\n");
    //WaitForSingleObject(pid, INFINITE);

    printf("WaitForSingleObject terminated.\n");

    

    VirtualFree(target, 0, MEM_RELEASE);


    CloseHandle(ThreadHandle);
    safeExit(pid, tid);
    

}