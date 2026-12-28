#include "Global.h"

//Protects buckets and entries of the hash map.
//Taken at IRQL <= DISPATCH_LEVEL by the notify routines, the ioctl and the network callouts.
//Functions with the Locked suffix need the lock already held by the caller.
static KSPIN_LOCK HashMapLock; //zero is the initialized state

LONG Hash6432shift(LONGLONG key) {
    key = (key << 18) - key - 1;//key = (~key) + (key << 18); // key = (key << 18) - key - 1;
    key = key ^ (key >> 31);
    key = (key + (key << 2)) + (key << 4);//key = key * 21; // key = (key + (key << 2)) + (key << 4);
    key = key ^ (key >> 11);
    key = key + (key << 6);
    key = key ^ (key >> 22);
    return (LONG)key;
}

ULONGLONG Hash64Shift(ULONGLONG key) {
    key = (key << 21) - key - 1;//key = (~key) + (key << 21); // key = (key << 21) - key - 1;
    key = key ^ (key >> 24);
    key = (key + (key << 3)) + (key << 8); // key * 265
    key = key ^ (key >> 14);
    key = (key + (key << 2)) + (key << 4); // key * 21
    key = key ^ (key >> 28);
    key = key + (key << 31);
    return key;
}

ULONG Hash32ShiftMult(ULONG key) {
    ULONG c2 = 0x27d4eb2d; // A prime or an odd constant
    key = (key ^ 61) ^ (key >> 16);
    key = key + (key << 3);
    key = key ^ (key >> 4);
    key = key * c2;
    key = key ^ (key >> 15);
    return key;
}



PHT ht_create(void) {
    // Allocate space for hash table struct.
    PHT table = (PHT)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HT), HT_TAG);

    if (table == NULL) {
        KdPrint(("[!HT!] Can't allocate table \n"));
        return NULL;
    }

    RtlZeroMemory(table, sizeof(table));
    return table;
}

//Remove all the entries, the table stays valid and can be used again
void ht_clear(PHT map) {
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    for (int i = 0; i < HASH_MAP_SIZE; i++) {
        PHT_ENTRY entry = map->Buckets[i];
        map->Buckets[i] = NULL;
        while (entry) {
            PHT_ENTRY temp = entry;
            entry = entry->Next;
            ExFreePoolWithTag(temp, HTE_TAG);
        }
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);
}

//Only when nobody can use the table anymore (callbacks and callouts unregistered)
void ht_destroy(PHT map) {
    ht_clear(map);
    ExFreePoolWithTag(map, HT_TAG);
}

static PHT_ENTRY FindEntryLocked(PHT map, ULONG key) {
    PHT_ENTRY entry = map->Buckets[Hash32ShiftMult(key) % HASH_MAP_SIZE];

    while (entry && entry->key != key) {
        entry = entry->Next;
    }

    return entry;
}

static VOID LinkEntryLocked(PHT map, PHT_ENTRY entry) {
    size_t index = Hash32ShiftMult(entry->key) % HASH_MAP_SIZE;

    entry->Next = map->Buckets[index];
    map->Buckets[index] = entry;
}

static BOOLEAN ContainsThreadLocked(PHT_ENTRY entry, ULONG tid) {
    for (int i = 0; i < VALUE_MAP_SIZE && entry->value[i] != VALUE_MAP_ZERO; i++) {
        if (entry->value[i] == tid) {
            return TRUE;
        }
    }

    return FALSE;
}

static NTSTATUS AddThreadLocked(PHT_ENTRY entry, ULONG tid) {
    for (int i = 0; i < VALUE_MAP_SIZE; i++) {
        if (entry->value[i] == tid) {
            return STATUS_SUCCESS; //already present
        }
        if (entry->value[i] == VALUE_MAP_ZERO) {
            entry->value[i] = tid;
            return STATUS_SUCCESS;
        }
    }

    return STATUS_BUFFER_TOO_SMALL;
}

static BOOLEAN IsThreadMonitoredLocked(PHT map, ULONG pid, ULONG tid) {
    PHT_ENTRY entry = FindEntryLocked(map, pid);

    return entry != NULL && (!entry->threadFilter || ContainsThreadLocked(entry, tid));
}

NTSTATUS LookupInHashMap(PHT map, ULONG key) {
    return LookupAndGetInHashMap(map, key) != NULL ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

//The entry can be freed as soon as the lock is released: use the result only for the NULL check
PHT_ENTRY LookupAndGetInHashMap(PHT map, ULONG key) {
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY entry = FindEntryLocked(map, key);
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return entry;
}

//Get the entry of the process, if missing create it without tids and without thread filter
static PHT_ENTRY GetOrCreateEntryLocked(PHT map, ULONG key, PBOOLEAN created) {
    PHT_ENTRY entry = FindEntryLocked(map, key);

    *created = FALSE;
    if (entry == NULL) {
        //ExAllocatePool2 returns zeroed memory
        entry = (PHT_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HT_ENTRY), HTE_TAG);
        if (entry != NULL) {
            entry->key = key;
            LinkEntryLocked(map, entry);
            *created = TRUE;
        }
    }

    return entry;
}

//Monitor all the threads of the process (key), an existing thread filter is removed.
//Returns STATUS_OBJECT_NAME_EXISTS (a success code) if it was already fully monitored.
NTSTATUS InsertIntoHashMap(PHT map, ULONG key, void* value) {
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN created;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(value);

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY entry = GetOrCreateEntryLocked(map, key, &created);
    if (entry == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
    }
    else if (entry->threadFilter) {
        entry->threadFilter = FALSE;
        RtlZeroMemory(entry->value, sizeof(entry->value));
    }
    else if (!created) {
        status = STATUS_OBJECT_NAME_EXISTS;
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return status;
}

//Add a tid (value) to the process (key) and restrict the monitoring to the listed threads
NTSTATUS UpdateOrInsertIntoHashMapWithValue(PHT map, ULONG key, ULONG value) {
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN created;
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY entry = GetOrCreateEntryLocked(map, key, &created);
    if (entry == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
    }
    else if (value != VALUE_MAP_ZERO) {
        //zero is not a tid: the process is monitored without thread filter
        status = AddThreadLocked(entry, value);
        if (NT_SUCCESS(status)) {
            entry->threadFilter = TRUE;
        }
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return status;
}

//Monitor a single thread without narrowing a process already fully monitored.
//Returns STATUS_OBJECT_NAME_EXISTS (a success code) if the thread was already monitored.
NTSTATUS AddTargetThread(PHT map, ULONG pid, ULONG tid) {
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN created;
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    if (IsThreadMonitoredLocked(map, pid, tid)) {
        status = STATUS_OBJECT_NAME_EXISTS;
    }
    else {
        PHT_ENTRY entry = GetOrCreateEntryLocked(map, pid, &created);
        if (entry == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else {
            //new entry, or entry that already has the filter
            entry->threadFilter = TRUE;
            status = AddThreadLocked(entry, tid);
        }
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return status;
}

NTSTATUS RemoveFromHashMap(PHT map, ULONG key) {
    KIRQL oldIrql;
    PHT_ENTRY removed = NULL;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY* link = &map->Buckets[Hash32ShiftMult(key) % HASH_MAP_SIZE];
    while (*link) {
        if ((*link)->key == key) {
            removed = *link;
            *link = removed->Next;
            break;
        }
        link = &(*link)->Next;
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    if (removed == NULL) {
        return STATUS_NOT_FOUND;
    }

    ExFreePoolWithTag(removed, HTE_TAG);
    return STATUS_SUCCESS;
}

//TRUE if the process is monitored and the thread is not excluded by its thread filter
BOOLEAN IsThreadMonitored(PHT map, ULONG pid, ULONG tid) {
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    BOOLEAN monitored = IsThreadMonitoredLocked(map, pid, tid);
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return monitored;
}

//A new thread inherits the monitoring from its creator.
//Without thread filter there is nothing to do, all the threads are already monitored.
NTSTATUS AddChildThread(PHT map, ULONG pid, ULONG tid, ULONG creatorPid, ULONG creatorTid) {
    NTSTATUS status = STATUS_SUCCESS;
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY entry = FindEntryLocked(map, pid);
    if (entry != NULL && entry->threadFilter &&
        IsThreadMonitoredLocked(map, creatorPid, creatorTid)) {
        status = AddThreadLocked(entry, tid);
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);

    return status;
}

//threadFilter is not reset: an empty list must not turn into "all threads monitored"
VOID RemoveThread(PHT map, ULONG pid, ULONG tid) {
    KIRQL oldIrql;

    KeAcquireSpinLock(&HashMapLock, &oldIrql);
    PHT_ENTRY entry = FindEntryLocked(map, pid);
    if (entry != NULL) {
        int found = -1;
        int count = 0;

        while (count < VALUE_MAP_SIZE && entry->value[count] != VALUE_MAP_ZERO) {
            if (entry->value[count] == tid) {
                found = count;
            }
            count++;
        }

        if (found >= 0) {
            //move the last tid in the free slot to avoid holes
            entry->value[found] = entry->value[count - 1];
            entry->value[count - 1] = VALUE_MAP_ZERO;
        }
    }
    KeReleaseSpinLock(&HashMapLock, oldIrql);
}


VOID InsertEventEntryHead(PLIST_ENTRY  ListHead, PVOID Entry, PKSPIN_LOCK Lock) {
    PEVENT_ENTRY modEntry = (PEVENT_ENTRY)Entry;
    ExInterlockedInsertHeadList(ListHead, &(modEntry->SingleListEntry), Lock);
}

VOID InsertEventEntryTail(PLIST_ENTRY  ListHead, PVOID Entry, PKSPIN_LOCK Lock) {
    PEVENT_ENTRY modEntry = (PEVENT_ENTRY)Entry;
    ExInterlockedInsertTailList(ListHead, &(modEntry->SingleListEntry), Lock);
}

PEVENT_ENTRY RemoveEventEntryHead(PLIST_ENTRY ListHead, PKSPIN_LOCK Lock)
{
    PLIST_ENTRY SingleListEntry;
    SingleListEntry = ExInterlockedRemoveHeadList(ListHead, Lock);

    if (SingleListEntry == NULL)
    {
        return NULL;
    }

    return CONTAINING_RECORD(SingleListEntry, EVENT_ENTRY, SingleListEntry);
}


