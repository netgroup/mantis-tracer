#include "Global.h"

//TODO concurrency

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

void ht_destroy(PHT map) {
    for (int i = 0; i < HASH_MAP_SIZE; i++) {
        PHT_ENTRY entry = map->Buckets[i];
        while (entry) {
            PHT_ENTRY temp = entry;
            entry = entry->Next;
            ExFreePoolWithTag(temp, HTE_TAG);
        }
    }

    // Then free entries array and table itself.
    ExFreePoolWithTag(map, HT_TAG);
}

NTSTATUS LookupInHashMap(PHT map, ULONG key) {
    ULONG hash = Hash32ShiftMult(key);
    size_t index = hash % HASH_MAP_SIZE;

    PHT_ENTRY entry = map->Buckets[index];

    while (entry)
    {
        if (entry->key == key) {
            return STATUS_SUCCESS;
        }
        entry = entry->Next;
    }

    return STATUS_NOT_FOUND;
}

PHT_ENTRY LookupAndGetInHashMap(PHT map, ULONG key) {
    ULONG hash = Hash32ShiftMult(key);
    size_t index = hash % HASH_MAP_SIZE;

    PHT_ENTRY entry = map->Buckets[index];

    while (entry)
    {
        if (entry->key == key) {
            return entry;
        }
        entry = entry->Next;
    }

    return NULL;
}


NTSTATUS InsertIntoHashMap(PHT map, ULONG key, void* value) {
    ULONG hash = Hash32ShiftMult(key);
    size_t index = hash % HASH_MAP_SIZE;

    UNREFERENCED_PARAMETER(value);

    PHT_ENTRY newEntry = (PHT_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HT_ENTRY), HTE_TAG);
    if (!newEntry) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    newEntry->key = key;

    //newEntry->value = value;
    
    newEntry->Next = map->Buckets[index];
    map->Buckets[index] = newEntry;

    return STATUS_SUCCESS;
}

NTSTATUS UpdateOrInsertIntoHashMapWithValue(PHT map, ULONG key, ULONG value) {
    ULONG hash = Hash32ShiftMult(key);
    size_t index = hash % HASH_MAP_SIZE;
    PHT_ENTRY Entry = LookupAndGetInHashMap(map,key);

    if (Entry == NULL) {
        Entry = (PHT_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(HT_ENTRY), HTE_TAG);
        if (!Entry) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        Entry->key = key;
        Entry->Next = map->Buckets[index];
        map->Buckets[index] = Entry;
    }


    int i = 0;
    while (i < VALUE_MAP_SIZE) {
        if (Entry->value[i] == VALUE_MAP_ZERO) {
            Entry->value[i] = value;
            break;
        }
        i++;
    }
    if (i >= VALUE_MAP_SIZE) {
        //TODO
        KdPrint(("[!PROBE_GetHeadEvent] STATUS_BUFFER_TOO_SMALL\n"));
    }

    return STATUS_SUCCESS;
}

NTSTATUS RemoveFromHashMap(PHT map, ULONG key) {
    ULONG hash = Hash32ShiftMult(key);
    size_t index = hash % HASH_MAP_SIZE;

    PHT_ENTRY current = map->Buckets[index];
    PHT_ENTRY prev = NULL;

    while (current) {
        if (current->key == key) {
            if (prev) {
                prev->Next = current->Next;
            }
            else {
                map->Buckets[index] = current->Next;
            }

            ExFreePool(current);
            return STATUS_SUCCESS;
        }

        prev = current;
        current = current->Next;
    }

    return STATUS_NOT_FOUND;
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


