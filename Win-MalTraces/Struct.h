#pragma once

//define
#define HASH_MAP_SIZE 100  // must not be zero
#define VALUE_MAP_SIZE 128 // max monitored threads for each process
#define VALUE_MAP_ZERO  0
#define	HT_TAG		'HTtg'
#define	HTE_TAG		'Hetg'

//struct
typedef struct node {
    ULONG key;  // key is NULL if this slot is empty
    ULONG value[VALUE_MAP_SIZE] = { (ULONG)VALUE_MAP_ZERO };  // monitored tids, no holes, zero terminated if not full
    BOOLEAN threadFilter;  // FALSE == all threads monitored, TRUE == only the tids in value (even if empty)
    node* Next;
} HT_ENTRY, * PHT_ENTRY;



// Hash table structure: create with ht_create, free with ht_destroy.
typedef struct {
    PHT_ENTRY Buckets[HASH_MAP_SIZE];

} HT, * PHT;


typedef struct {
    ULONG key;  // current key
    void* value;      // eventual info

    // Don't use these fields directly.
    PHT _table;       // reference to hash table being iterated
    size_t _index;    // current index into ht._entries
} HTI, * PHTI;

//---------- EVENT --------------

typedef enum _MONITORED_EVENT_TYPE {
    PROCESS_CREATE,
    PROCESS_DELETE,
    THREAD_CREATE,
    THREAD_DELETE,
    LOAD_INFO,
    POST_PROCESS_CREATE,
    POST_PROCESS_DUPLICATE,
    POST_THREAD_CREATE,
    POST_THREAD_DUPLICATE

}MONITORED_EVENT_TYPE, * PMONITORED_EVENT_TYPE;

typedef struct _EVENT_ENTRY {
    MONITORED_EVENT_TYPE type;
    ULONG processId;
    LIST_ENTRY SingleListEntry;
}EVENT_ENTRY, * PEVENT_ENTRY;

typedef struct _PROC_EVENT_ENTRY {
    MONITORED_EVENT_TYPE type;
    ULONG processId;
    LIST_ENTRY SingleListEntry;

    ULONG parentProcessId;


}PROC_EVENT_ENTRY, * PPROC_EVENT_ENTRY;

typedef struct _THREAD_EVENT_ENTRY {
    MONITORED_EVENT_TYPE type;
    ULONG processId;
    LIST_ENTRY SingleListEntry;

    ULONG threadId;


}THREAD_EVENT_ENTRY, * PTHREAD_EVENT_ENTRY;

typedef struct _LOAD_EVENT_ENTRY {
    MONITORED_EVENT_TYPE type;
    ULONG processId;
    LIST_ENTRY SingleListEntry;

    UNICODE_STRING FullImageName;

    PVOID  ImageBase;
    SIZE_T ImageSize;

}LOAD_EVENT_ENTRY, * PLOAD_EVENT_ENTRY;


typedef struct _POST_EVENT_ENTRY {
    MONITORED_EVENT_TYPE type;
    ULONG processId;
    LIST_ENTRY SingleListEntry;

    POBJECT_TYPE ObjectType; // can be *PsProcessType or *PsThreadType
    ULONG threadId;


}POST_EVENT_ENTRY, * PPOST_EVENT_ENTRY;

union allstructs {
    PROC_EVENT_ENTRY a;
    THREAD_EVENT_ENTRY b;
    LOAD_EVENT_ENTRY c;
    POST_EVENT_ENTRY d;
};

#define MAX_EVENT_ENTRY_SIZE sizeof(union allstructs)



extern VOID InsertEventEntryHead(PLIST_ENTRY  ListHead, PVOID Entry, PKSPIN_LOCK Lock);
extern VOID InsertEventEntryTail(PLIST_ENTRY  ListHead, PVOID Entry, PKSPIN_LOCK Lock);
extern PEVENT_ENTRY RemoveEventEntryHead(PLIST_ENTRY ListHead, PKSPIN_LOCK Lock);



//function

extern PHT ht_create(void);
extern void ht_clear(PHT table);
extern void ht_destroy(PHT table);
extern NTSTATUS LookupInHashMap(PHT map, ULONG key);
extern PHT_ENTRY LookupAndGetInHashMap(PHT map, ULONG key);
extern NTSTATUS InsertIntoHashMap(PHT map, ULONG key, void* value);
extern NTSTATUS UpdateOrInsertIntoHashMapWithValue(PHT map, ULONG key, ULONG value);
extern NTSTATUS RemoveFromHashMap(PHT map, ULONG key);

//thread monitoring
extern BOOLEAN IsThreadMonitored(PHT map, ULONG pid, ULONG tid);
extern NTSTATUS AddChildThread(PHT map, ULONG pid, ULONG tid, ULONG creatorPid, ULONG creatorTid);
extern NTSTATUS AddTargetThread(PHT map, ULONG pid, ULONG tid);
extern VOID RemoveThread(PHT map, ULONG pid, ULONG tid);
