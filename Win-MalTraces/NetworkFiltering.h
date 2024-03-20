#pragma once


#define FILEPATH L"\\\?\?\\C:\\MalwareTraces\\logs.txt"
#define DIRPATH L"\\\?\?\\C:\\MalwareTraces"

extern HANDLE              logFile;
extern UNICODE_STRING      filePath;
extern OBJECT_ATTRIBUTES   ObjectAttributes;
extern IO_STATUS_BLOCK     IoStatusBlock;


#define PORTNUMBERMIN 3960
#define PORTNUMBERMAX 65535
#define STARTSEEDNUMBER 719124

typedef struct port_list {
	ULONG Monitored_port_pid[PORTNUMBERMAX + 1];
	ULONG Monitored_port_tid[PORTNUMBERMAX + 1];
}PL_ENTRY, * PPL_ENTRY;

extern PPL_ENTRY sys_port;

extern NTSTATUS Network_config_start(_In_ PDRIVER_OBJECT driver_obj,
	_In_ PUNICODE_STRING registry_path);

extern VOID Network_driver_unload();