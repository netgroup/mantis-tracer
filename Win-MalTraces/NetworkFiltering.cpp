#include "Global.h"
#include "NetworkFiltering.h"
#include "SysWorker.h"
#include "Callout.h"


//external references

HANDLE              logFile;
UNICODE_STRING      filePath;
OBJECT_ATTRIBUTES   ObjectAttributes;
IO_STATUS_BLOCK     IoStatusBlock;

PPL_ENTRY sys_port;

/************************************
	Private Data and Prototypes
************************************/
//Name for ioctl
UNICODE_STRING deviceName = RTL_CONSTANT_STRING(L"\\Device\\WINMALTRACE");
UNICODE_STRING symlink = RTL_CONSTANT_STRING(L"\\??\\WINMALTRACE");
VOID
NonPnpEvtDeviceFileCreate(
	IN WDFDEVICE            Device,
	IN WDFREQUEST Request,
	IN WDFFILEOBJECT        FileObject
);

VOID
NonPnpEvtFileClose(
	IN WDFFILEOBJECT    FileObject
);

// Variables

// Global handle to the WFP Base Filter Engine
HANDLE filter_engine_handle = NULL;
UNICODE_STRING deviceName2 = RTL_CONSTANT_STRING(L"\\Device\\WFPTmpDevice");
BOOLEAN network_active = FALSE;



#define NETWORK_DEVICE_STRING L"\\Device\\WFPMTDEV1"
#define NETWORK_DOS_DEVICE_STRING L"\\DosDevices\\WFPMTDEV1"
//define for callout
#define NETWORK_CALLOUT_NAME		L"MTCallout1"
#define NETWORK_CALLOUT_DESCRIPTION	L"A callout used for Malware traces demonstrator"

//see https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-and-exporting-new-guids 
DEFINE_GUID(NETWORK_CALLOUT_OUT_GUID,	 /* b27544fd-3a4c-4dbf-af66-d40dd2d77430 */
	0xb27544fd, 0x3a4c, 0x4dbf, 0xaf, 0x66, 0xd4, 0x0d, 0xd2, 0xd7, 0x74, 0x30);

DEFINE_GUID(NETWORK_CALLOUT_IN_GUID,	 /* 6239553a-d919-4a25-811c-65e68a70ccf0 */
	0x6239553a, 0xd919, 0x4a25, 0x81, 0x1c, 0x65, 0xe6, 0x8a, 0x70, 0xcc, 0xf0);

DEFINE_GUID(NETWORK_CALLOUT_BIND_GUID,
	0x86e0d1e0L, 0x8089, 0x11d0, 0x9c, 0xe4, 0x08, 0x00, 0x3e, 0x30, 0x1f, 0x73);

DEFINE_GUID(NETWORK_CALLOUT_RELEASE_GUID,
	0x4D36E978, 0xE325, 0x11CE, 0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18);

DEFINE_GUID(NETWORK_CALLOUT_BIND_V6_GUID, /* 1e548431-abcd-406c-b4ab-db92ef0d4935 */
	0x1e548431, 0xabcd, 0x406c, 0xb4, 0xab, 0xdb, 0x92, 0xef, 0x0d, 0x49, 0x35);

DEFINE_GUID(NETWORK_CALLOUT_RELEASE_V6_GUID, /* 9bb59dbe-83e4-4241-84a7-0fd973b02e20 */
	0x9bb59dbe,	0x83e4,	0x4241, 0x84, 0xa7, 0x0f, 0xd9, 0x73, 0xb0, 0x2e, 0x20 );

UINT32 out_callout_id;	// This id gets assigned by the filter engine, must preserve to unregister
UINT32 in_callout_id;
UINT32 bind_callout_id;
UINT32 release_callout_id;
UINT32 bind_v6_callout_id;
UINT32 release_v6_callout_id;

// Data and constants for the Filter
#define NETWORK_FILTER_OUT_NAME L"NetworkFilter1"
#define NETWORK_FILTER_IN_NAME L"NetworkFilter2"
#define NETWORK_FILTER_BIND_NAME L"NetworkFilter3"
#define NETWORK_FILTER_RELEASE_NAME L"NetworkFilter4"
#define NETWORK_FILTER_BIND_V6_NAME L"NetworkFilter5"
#define NETWORK_FILTER_RELEASE_V6_NAME L"NetworkFilter6"
#define NETWORK_FILTER_DESCRIPTION L"A filter that uses the callout"

UINT64 out_filter_id = 0;
UINT64 in_filter_id = 0;
UINT64 bind_filter_id = 0;
UINT64 release_filter_id = 0;
UINT64 bind_v6_filter_id = 0;
UINT64 release_v6_filter_id = 0;

//functions
EVT_WDF_DRIVER_DEVICE_ADD empty_evt_add;
EVT_WDF_DRIVER_UNLOAD empty_evt_unload;
NTSTATUS init_driver_objects(DRIVER_OBJECT* driver_obj, UNICODE_STRING* registry_path,
	WDFDRIVER* driver, WDFDEVICE* device);

//for filter
NTSTATUS register_out_filter();
NTSTATUS register_in_filter();
NTSTATUS register_bind_filter();
NTSTATUS register_release_filter();
NTSTATUS register_bind_v6_filter();
NTSTATUS register_release_v6_filter();

//for callout
NTSTATUS register_out_callout(DEVICE_OBJECT* wdm_device);
NTSTATUS register_in_callout(DEVICE_OBJECT* wdm_device);
NTSTATUS register_bind_callout(DEVICE_OBJECT* wdm_device);
NTSTATUS register_release_callout(DEVICE_OBJECT* wdm_device);
NTSTATUS register_bind_v6_callout(DEVICE_OBJECT* wdm_device);
NTSTATUS register_release_v6_callout(DEVICE_OBJECT* wdm_device);

//unregister functions
NTSTATUS unregister_out_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, out_filter_id);
}

NTSTATUS unregister_out_callout()
{
	return FwpsCalloutUnregisterById(out_callout_id);
}

NTSTATUS unregister_in_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, in_filter_id);
}

NTSTATUS unregister_in_callout()
{
	return FwpsCalloutUnregisterById(in_callout_id);
}

NTSTATUS unregister_bind_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, bind_filter_id);
}

NTSTATUS unregister_bind_callout()
{
	return FwpsCalloutUnregisterById(bind_callout_id);
}

NTSTATUS unregister_release_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, release_filter_id);
}

NTSTATUS unregister_release_callout()
{
	return FwpsCalloutUnregisterById(release_callout_id);
}

NTSTATUS unregister_bind_v6_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, bind_v6_filter_id);
}

NTSTATUS unregister_bind_v6_callout()
{
	return FwpsCalloutUnregisterById(bind_v6_callout_id);
}

NTSTATUS unregister_release_v6_filter()
{
	return FwpmFilterDeleteById(filter_engine_handle, release_v6_filter_id);
}

NTSTATUS unregister_release_v6_callout()
{
	return FwpsCalloutUnregisterById(release_v6_callout_id);
}


//----------------------------------------------------

//TODO the part for directory dosen't work

// call it in a driver entry
NTSTATUS Network_config_start(_In_ PDRIVER_OBJECT driver_obj,
	_In_ PUNICODE_STRING registry_path)
{


	WDFDRIVER driver = { 0 }; //TODO is this the position?
	WDFDEVICE device = { 0 }; //TODO is this the position?
	FWPM_SESSION wdf_session = { 0 }; //TODO is this the position?
	DEVICE_OBJECT* wdm_device = NULL; //TODO is this the position?

	BOOLEAN callout_registered = FALSE;
	BOOLEAN callout_registered2 = FALSE;
	BOOLEAN callout_registered3 = FALSE;
	BOOLEAN callout_registered4 = FALSE;
	BOOLEAN callout_registered5 = FALSE;
	BOOLEAN callout_registered6 = FALSE;
	BOOLEAN in_transaction = FALSE;
	BOOLEAN sys_work_ok = FALSE;
	NTSTATUS status;

	status = init_driver_objects(driver_obj, registry_path, &driver, &device);
	if (!NT_SUCCESS(status)) goto Exit;

	//open saving file
	//create device for sysworker
	status = IoCreateDevice(
		driver_obj,
		0, //sixe of driver extension
		&deviceName2,
		FILE_DEVICE_UNKNOWN,
		0,
		FALSE,
		&SysWorkerObject
	);

	//expected STATUS_OBJECT_NAME_COLLISION
	if (!NT_SUCCESS(status))
	{
		KdPrint(("[!WFP!] Failed to create Device Object (0x%08X)\n", status));
		if (status == STATUS_OBJECT_NAME_COLLISION) {
			KdPrint(("[!WFP!] device already present\n"));
		}
		goto Exit;
	}
	sys_work_ok = TRUE;
	UNICODE_STRING      dirName;

	if (!RtlCreateUnicodeString(&dirName, DIRPATH)) {
		DbgPrint("[WFP!]: Creating dir unicode string error\n");
		goto Exit;
	}

	if (!RtlCreateUnicodeString(&filePath, FILEPATH)) {
		DbgPrint("[WFP!]: Creating file unicode string error\n");
		goto Exit;
	}


	sys_port = (PPL_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(PL_ENTRY), TAG);
	if (!sys_port) {
		KdPrint(("[ERROR] Failed to allocate sys_Port \n"));
		goto Exit;
	}
	//create dir if not exist 
	///*
	OBJECT_ATTRIBUTES ObjectAttributes2;
	HANDLE FileHandle = NULL;

	IO_STATUS_BLOCK iosb;

	DbgPrint("[WFP!]: DIR = %wZ \n", &dirName);
	InitializeObjectAttributes(
		&ObjectAttributes2,
		&dirName,
		(OBJ_CASE_INSENSITIVE |
			OBJ_KERNEL_HANDLE),
		NULL,
		NULL
	);


	status = ZwCreateFile(
		&FileHandle,
		GENERIC_READ | FILE_GENERIC_WRITE,
		&ObjectAttributes,
		&iosb,
		0,
		FILE_ATTRIBUTE_NORMAL,
		0,
		FILE_OPEN_IF,
		FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
		NULL,
		0
	);

	if (!NT_SUCCESS(status))
	{
		DbgPrint("[WFP!]: Creating dir error\n");
		//TODO if error go to exit 
		//goto Exit;
	}

	if (FileHandle) {
		ZwClose(FileHandle);
	}
	//*/

	//create log file

	InitializeObjectAttributes(&ObjectAttributes, &filePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

	status = ZwCreateFile(&logFile, FILE_GENERIC_READ | FILE_GENERIC_WRITE, &ObjectAttributes,
		&IoStatusBlock, NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OVERWRITE_IF,
		FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

	if (!NT_SUCCESS(status))
	{
		DbgPrint("[WFP!]: Creating file error\n");
		goto Exit;
	}

	// Begin a transaction to the FilterEngine. You must register objects (filter, callouts, sublayers)
	// to the filter engine in the context of a 'transaction'
	wdf_session.flags = FWPM_SESSION_FLAG_DYNAMIC;	// <-- Automatically destroys all filters and callouts after this wdf_session ends

	status = FwpmEngineOpen(NULL, RPC_C_AUTHN_WINNT, NULL, &wdf_session, &filter_engine_handle);
	if (!NT_SUCCESS(status)) goto Exit;
	status = FwpmTransactionBegin(filter_engine_handle, 0);
	if (!NT_SUCCESS(status)) goto Exit;
	in_transaction = TRUE;


	//registering callouts
	wdm_device = WdfDeviceWdmGetDeviceObject(device);

	//OUT
	status = register_out_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered = TRUE;

	status = register_out_filter();
	if (!NT_SUCCESS(status)) goto Exit;


	//IN

	status = register_in_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered2 = TRUE;

	status = register_in_filter();
	if (!NT_SUCCESS(status)) goto Exit;

	//BIND
	status = register_bind_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered3 = TRUE;

	status = register_bind_filter();
	if (!NT_SUCCESS(status)) goto Exit;

	//RELEASE
	status = register_release_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered4 = TRUE;

	status = register_release_filter();
	if (!NT_SUCCESS(status)) goto Exit;

	//BIND V6
	status = register_bind_v6_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered5 = TRUE;

	status = register_bind_v6_filter();
	if (!NT_SUCCESS(status)) goto Exit;

	//RELEASE V6
	status = register_release_v6_callout(wdm_device);
	if (!NT_SUCCESS(status)) goto Exit;
	callout_registered6 = TRUE;

	status = register_release_v6_filter();
	if (!NT_SUCCESS(status)) goto Exit;


	// Commit transaction to the Filter Engine
	status = FwpmTransactionCommit(filter_engine_handle);
	if (!NT_SUCCESS(status)) goto Exit;
	in_transaction = FALSE;



Exit:

	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] filter driver failed to load, status 0x%08x\n", status));
		if (sys_work_ok == TRUE)
		{
			ExFreePoolWithTag(sys_port, TAG);
		}
		if (in_transaction == TRUE) {
			FwpmTransactionAbort(filter_engine_handle);
			_Analysis_assume_lock_not_held_(filter_engine_handle); // Potential leak if "FwpmTransactionAbort" fails
		}
		if (callout_registered == TRUE) {
			unregister_out_callout();
		}

		if (callout_registered2 == TRUE) {
			unregister_in_callout();
		}
		if (callout_registered3 == TRUE) {
			unregister_bind_callout();
		}
		if (callout_registered4 == TRUE) {
			unregister_release_callout();
		}
		if (callout_registered5 == TRUE) {
			unregister_bind_v6_callout();
		}
		if (callout_registered6 == TRUE) {
			unregister_release_v6_callout();
		}

		status = STATUS_FAILED_DRIVER_ENTRY;
	}
	else {
		KdPrint(("--- [WFP] filter driver loaded successfully ---\n"));
		network_active = TRUE;
	}

	return status;

}

VOID Network_driver_unload() {

	NTSTATUS status = STATUS_SUCCESS;
	UNICODE_STRING symlink2 = { 0 };

	ExFreePoolWithTag(sys_port, TAG);
	ZwClose(logFile);
	RtlFreeUnicodeString(&filePath);

	status = unregister_out_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister out filter, status: 0x%08x\n", status));
	status = unregister_out_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister out callout, status: 0x%08x\n", status));

	status = unregister_in_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister in filter, status: 0x%08x\n", status));
	status = unregister_in_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister in callout, status: 0x%08x\n", status));

	status = unregister_bind_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister bind filter, status: 0x%08x\n", status));
	status = unregister_bind_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister bind callout, status: 0x%08x\n", status));

	status = unregister_release_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister release filter, status: 0x%08x\n", status));
	status = unregister_release_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister release callout, status: 0x%08x\n", status));

	status = unregister_bind_v6_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister bind filter, status: 0x%08x\n", status));
	status = unregister_bind_v6_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister bind callout, status: 0x%08x\n", status));

	status = unregister_release_v6_filter();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister release filter, status: 0x%08x\n", status));
	status = unregister_release_v6_callout();
	if (!NT_SUCCESS(status)) KdPrint(("[WFP] Failed to unregister release callout, status: 0x%08x\n", status));


	// Close handle to the WFP Filter Engine
	if (filter_engine_handle) {
		FwpmEngineClose(filter_engine_handle);
		filter_engine_handle = NULL;
	}

	RtlInitUnicodeString(&symlink2, NETWORK_DOS_DEVICE_STRING);
	IoDeleteSymbolicLink(&symlink2);
	IoDeleteSymbolicLink(&symlink);

	IoDeleteDevice(SysWorkerObject);

	KdPrint(("--- [WFP] filter driver unloaded ---\n"));
	return;
}



NTSTATUS init_driver_objects(DRIVER_OBJECT* driver_obj, UNICODE_STRING* registry_path,
	WDFDRIVER* driver, WDFDEVICE* device)
{
	NTSTATUS status = STATUS_SUCCESS;
	WDF_DRIVER_CONFIG config = { 0 };
	UNICODE_STRING device_name = { 0 };
	UNICODE_STRING device_symlink = { 0 };
	FWPM_SESSION wdf_session = { 0 }; //is this position correct?
	PWDFDEVICE_INIT device_init = NULL;
	PWDFDEVICE_INIT pInit = NULL;
	

	RtlInitUnicodeString(&device_name, NETWORK_DEVICE_STRING);
	RtlInitUnicodeString(&device_symlink, NETWORK_DOS_DEVICE_STRING);

	// Create a WDFDRIVER for this driver
	WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
	config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
	//config.EvtDriverDeviceAdd = empty_evt_add;
	config.EvtDriverUnload = empty_evt_unload; // <-- Necessary for this driver to unload correctly
	status = WdfDriverCreate(driver_obj, registry_path, WDF_NO_OBJECT_ATTRIBUTES, &config, driver);
	if (!NT_SUCCESS(status)) return status;

	// Create a WDFDEVICE for this driver
	device_init = WdfControlDeviceInitAllocate(*driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);	// only admins and kernel can access device
	if (!device_init) {
		status = STATUS_INSUFFICIENT_RESOURCES;
		return status;
	}

	// Configure the WDFDEVICE_INIT with a name to allow for access from user mode
	WdfDeviceInitSetDeviceType(device_init, FILE_DEVICE_NETWORK);
	WdfDeviceInitSetCharacteristics(device_init, FILE_DEVICE_SECURE_OPEN, FALSE);
	WdfDeviceInitAssignName(device_init, &device_name);
	WdfPdoInitAssignRawDevice(device_init, &GUID_DEVCLASS_NET);
	WdfDeviceInitSetDeviceClass(device_init, &GUID_DEVCLASS_NET);


	status = WdfDeviceCreate(&device_init, WDF_NO_OBJECT_ATTRIBUTES, device);
	if (!NT_SUCCESS(status)) {
		WdfDeviceInitFree(device_init);
		return status;
	}

	WdfControlFinishInitializing(*device);
	
	WDF_FILEOBJECT_CONFIG fileConfig;
	WDFDEVICE controlDevice = { 0 };
	pInit = WdfControlDeviceInitAllocate(
		*driver,
		&SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RW_RES_R
	);
	if (pInit == NULL) {
		status = STATUS_INSUFFICIENT_RESOURCES;
		return status;
	}

	WdfDeviceInitSetDeviceType(pInit, FILE_DEVICE_UNKNOWN);
	WdfDeviceInitAssignName(pInit, &deviceName);

	WDF_FILEOBJECT_CONFIG_INIT(
		&fileConfig,
		NonPnpEvtDeviceFileCreate,
		NonPnpEvtFileClose,
		WDF_NO_EVENT_CALLBACK // not interested in Cleanup
	);
	WdfDeviceInitSetFileObjectConfig(pInit,
		&fileConfig,
		WDF_NO_OBJECT_ATTRIBUTES);
	status = WdfDeviceCreate(&pInit, WDF_NO_OBJECT_ATTRIBUTES,&controlDevice);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[!MALTRACE!] Failed to create Device Object (0x%08X)\n", status));
		return status;
	}
	status = WdfDeviceCreateSymbolicLink(controlDevice,&symlink);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[!MALTRACE!] Failed to create symlink  (0x%08X)\n", status));
		return status;
	}
	WdfControlFinishInitializing(controlDevice);
	if (pInit != NULL) {
		WdfDeviceInitFree(pInit);
	}

	

	return status;
}


NTSTATUS register_out_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_OUT_GUID;
	s_callout.classifyFn = mt_Callout_Classify_out_layer2;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &out_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_OUT_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-
	m_callout.applicableLayer = FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] OUT Callout Registered\n"));
	}

	return status;

}

NTSTATUS register_in_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_IN_GUID;
	s_callout.classifyFn = mt_Callout_Classify_in_layer2;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &in_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_IN_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-

	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	//FWPM_LAYER_ALE_BIND_REDIRECT_V4
	m_callout.applicableLayer = FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] IN Callout Registered\n"));
	}

	return status;

}

NTSTATUS register_bind_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_BIND_GUID;
	s_callout.classifyFn = mt_Callout_Classify_bind_layer;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &bind_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_BIND_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-

	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	//FWPM_LAYER_ALE_BIND_REDIRECT_V4
	m_callout.applicableLayer = FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] BIND Callout Registered\n"));
	}

	return status;

}

NTSTATUS register_release_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_RELEASE_GUID;
	s_callout.classifyFn = mt_Callout_Classify_release_layer;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &release_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_RELEASE_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-

	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	//FWPM_LAYER_ALE_BIND_REDIRECT_V4
	m_callout.applicableLayer = FWPM_LAYER_ALE_RESOURCE_RELEASE_V4;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] BIND Callout Registered\n"));
	}

	return status;

}


NTSTATUS register_bind_v6_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_BIND_V6_GUID;
	s_callout.classifyFn = mt_Callout_Classify_bind_layer_v6;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &bind_v6_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_BIND_V6_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-

	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	//FWPM_LAYER_ALE_BIND_REDIRECT_V4
	m_callout.applicableLayer = FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind v6 callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] BIND V6 Callout Registered\n"));
	}

	return status;

}

NTSTATUS register_release_v6_callout(DEVICE_OBJECT* wdm_device)
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPS_CALLOUT s_callout = { 0 };
	FWPM_CALLOUT m_callout = { 0 };
	FWPM_DISPLAY_DATA display_data = { 0 };

	if (filter_engine_handle == NULL)
		return STATUS_INVALID_HANDLE;

	display_data.name = NETWORK_CALLOUT_NAME;
	display_data.description = NETWORK_CALLOUT_DESCRIPTION;

	// Register a new Callout with the Filter Engine using the provided callout functions
	s_callout.calloutKey = NETWORK_CALLOUT_RELEASE_V6_GUID;
	s_callout.classifyFn = mt_Callout_Classify_release_layer_v6;
	s_callout.notifyFn = mt_Callout_Notify;
	s_callout.flowDeleteFn = mt_Callout_flowDelete;
	status = FwpsCalloutRegister((void*)wdm_device, &s_callout, &release_v6_callout_id);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register bind callout functions, status 0x%08x\n", status));
		return status;
	}

	// Setup a FWPM_CALLOUT structure to store/track the state associated with the FWPS_CALLOUT
	m_callout.calloutKey = NETWORK_CALLOUT_RELEASE_V6_GUID;
	m_callout.displayData = display_data;

	//TODO different filtering layer
	// see https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-

	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	//FWPM_LAYER_ALE_BIND_REDIRECT_V4
	m_callout.applicableLayer = FWPM_LAYER_ALE_RESOURCE_RELEASE_V6;
	m_callout.flags = 0; //TODO which flags are needed 

	status = FwpmCalloutAdd(filter_engine_handle, &m_callout, NULL, NULL);
	if (!NT_SUCCESS(status)) {
		KdPrint(("[WFP] Failed to register release v6 callout, status 0x%08x\n", status));
	}
	else
	{
		KdPrint(("[WFP] RELEASE V6 Callout Registered\n"));
	}

	return status;

}

NTSTATUS register_out_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_OUT_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	filter.layerKey = FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_OUT_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(out_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register out filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network out filter registered\n"));
	}

	return status;
}

NTSTATUS register_in_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_IN_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	filter.layerKey = FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_IN_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(in_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register in filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network in filter registered\n"));
	}

	return status;
}

NTSTATUS register_bind_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_BIND_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	filter.layerKey = FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_BIND_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(bind_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register bind filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network bind filter registered\n"));
	}

	return status;
}

NTSTATUS register_release_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_RELEASE_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	filter.layerKey = FWPM_LAYER_ALE_RESOURCE_RELEASE_V4;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_RELEASE_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(release_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register release filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network release filter registered\n"));
	}

	return status;
}


NTSTATUS register_bind_v6_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_BIND_V6_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	filter.layerKey = FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_BIND_V6_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(bind_v6_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register bind v6 filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network bind v6 filter registered\n"));
	}

	return status;
}

NTSTATUS register_release_v6_filter()
{
	NTSTATUS status = STATUS_SUCCESS;
	FWPM_FILTER filter = { 0 };

	filter.displayData.name = NETWORK_FILTER_RELEASE_V6_NAME;
	filter.displayData.description = NETWORK_FILTER_DESCRIPTION;
	filter.action.type = FWP_ACTION_CALLOUT_TERMINATING;	// Says this filter's callout MUST make a block/permit decission
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = 0xf;		// The weight of this filter within its sublayer
	filter.numFilterConditions = 0;	// If you specify 0, this filter invokes its callout for all traffic in its layer
	//TODO see layerKey 
	//FWPM_LAYER_OUTBOUND_IPPACKET_V4
	//FWPM_LAYER_STREAM_PACKET_V4 
	//FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET
	filter.layerKey = FWPM_LAYER_ALE_RESOURCE_RELEASE_V6;	// This layer must match the layer that ExampleCallout is registered to
	filter.action.calloutKey = NETWORK_CALLOUT_RELEASE_V6_GUID;
	status = FwpmFilterAdd(filter_engine_handle, &filter, NULL, &(release_v6_filter_id));
	if (status != STATUS_SUCCESS) {
		KdPrint(("[WFP] Failed to register release v6 filter, status 0x%08x\n", status));
	}
	else {
		KdPrint(("[WFP] Network release v6 filter registered\n"));
	}

	return status;
}


VOID empty_evt_unload(WDFDRIVER Driver)
{
	UNREFERENCED_PARAMETER(Driver);
	KdPrint(("[!TEST] CLOSE INVOCATION\n"));
	return;
}

NTSTATUS empty_evt_add(
	    WDFDRIVER Driver,
		PWDFDEVICE_INIT DeviceInit
)
{
	UNREFERENCED_PARAMETER(Driver);
	UNREFERENCED_PARAMETER(DeviceInit);
	return STATUS_SUCCESS;
}


VOID
NonPnpEvtFileClose(
	IN WDFFILEOBJECT    FileObject
) {
	UNREFERENCED_PARAMETER(FileObject);
	return;
}

VOID
NonPnpEvtDeviceFileCreate(
	IN WDFDEVICE            Device,
	IN WDFREQUEST			Request,
	IN WDFFILEOBJECT        FileObject
) {
	UNREFERENCED_PARAMETER(Device);
	UNREFERENCED_PARAMETER(FileObject);
	NTSTATUS status = STATUS_SUCCESS;
	WdfRequestComplete(Request, status);
	return;
}