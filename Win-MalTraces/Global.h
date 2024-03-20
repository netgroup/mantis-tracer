#pragma once

//Includes

#define NDIS61 1		//need this to compile
//#include <ndis.h>
#include <ntifs.h>
#include <aux_klib.h>
#include <ntddk.h>

#include <ntstrsafe.h>
#include <ntintsafe.h>

#include <wdf.h>

#include <fwpmk.h>				// Functions used for managing IKE and AuthIP main mode (MM) policy and security associations
#pragma warning(push)
#pragma warning(disable: 4201)	// Disable "Nameless struct/union" compiler warning for fwpsk.h only!
#include <fwpsk.h>				// Functions and enumerated types used to implement callouts in kernel mode
#pragma warning(pop)
// Re-enable "Nameless struct/union" compiler warning





#include <fwpvi.h>				// Mappings of OS specific function versions (i.e. fn's that end in 0 or 1)
#include <guiddef.h>			// Used to define GUID's
#include <initguid.h>			// Used to define GUID's
#include "devguid.h"


#include "Struct.h"


extern PHT					Monitored_process;	//pointer to hash table for monitored process
extern BOOLEAN				network_active;		//network stuf state [TRUE == ON]



#define	GB_TAG		'Gbtg'