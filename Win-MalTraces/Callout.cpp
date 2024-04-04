#include "Global.h"
#include "Callout.h"
#include "NetworkStruct.h"
#include "NetworkFiltering.h"
#include "SysWorker.h"

#define FORMAT_ADDR(x) (x>>24)&0xFF, (x>>16)&0xFF, (x>>8)&0xFF, x&0xFF
#define FORMAT_MAC(x) x[0],x[1],x[2],x[3],x[4],x[5]

ULONG Seed = STARTSEEDNUMBER;

void mt_Callout_Classify_out_layer2(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {

    //eventualy remove 
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    //control input
    if (layerData == NULL) {
        goto Out;
    }

    ULONG pid = PtrToUlong(PsGetCurrentProcessId());
    ULONG tid = PtrToUlong(PsGetCurrentThreadId());

    PHT_ENTRY mon_proc = NULL;
    if (network_active && Monitored_process != NULL &&
        ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {
        //Process under monitoring
        //if no thread in struct skip threads lookup

        int i = 0;
        if (mon_proc->value[i] != 0) {
            //search if tid is in list

            while (i < VALUE_MAP_SIZE) {
                if (mon_proc->value[i] == tid) {
                    //found a monitored thread
                    KdPrint(("[WFP] Monitored thread found\n"));
                    goto Monitored_pkt;
                }
                i++;
            }
            if (i >= VALUE_MAP_SIZE) {

                KdPrint(("[WFP] Not monitored thread\n"));
                goto Out;
            }

        }//end thread search logic

    Monitored_pkt:
        //start pkt saving

        //first net_buf retrive pkt logic start
        PNET_BUFFER_LIST rawData;
        PNET_BUFFER netBuffer;

        rawData = (PNET_BUFFER_LIST)layerData;
        netBuffer = NET_BUFFER_LIST_FIRST_NB(rawData);

        // Allocate packet.
        UINT32 packetLen = NET_BUFFER_DATA_LENGTH(netBuffer);
        PVOID data;

        WinSockRawPacket* packet = (WinSockRawPacket*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            sizeof(WinSockRawPacket) + packetLen, TAG);
        if (!packet) {
            KdPrint(("[ERROR] Failed to allocate packet in callout Classify\n"));
            goto Out;
        }
        packet->packetLen = packetLen;

        // Retrieve data.
        data = NdisGetDataBuffer(netBuffer, packetLen, &packet->packetData, 1, 0);
        if (!data) {
            KdPrint(("[ERROR] Failed to retrieve packet data in callout Classify\n"));
            ExFreePoolWithTag(packet, TAG);
            goto Out;
        }
        //if Ndis.. give information in data copying in packet
        if (data != &packet->packetData) {
            RtlCopyMemory(&packet->packetData, data, packetLen);
        }

        //start parsing logic
        PETH     eth_hdr;
        PIPHDR   ip_hdr;
        PTCPHDR  tcp_hdr;
        PUDPHDR  udp_hdr;
        PICMPHDR icmp_hdr;
        eth_hdr = (PETH)data; //ethernet header assign


        PVOID temp;

        char layer2str[50];
        char layer3str[60];
        char layer4str[50];
        size_t size_2 = 50 * sizeof(char);
        size_t size_3 = 60 * sizeof(char);
        size_t size_4 = 50 * sizeof(char);

        //create layer 2 out string
        RtlStringCbPrintfA(layer2str, size_2,
            "%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.4x",
            FORMAT_MAC(eth_hdr->h_source), FORMAT_MAC(eth_hdr->h_dest), htons(eth_hdr->h_proto));
        RtlStringCbPrintfA(layer3str, size_3, "");
        RtlStringCbPrintfA(layer4str, size_4, "");

        //default other layer strings

        //explore next header true protocol value

        if (ntohs(eth_hdr->h_proto) == ETH_P_IPV4)
        {
            temp = (char*)eth_hdr + sizeof(ETH);
            ip_hdr = (PIPHDR)(temp);

            //format layer 3 out string

            RtlStringCbPrintfA(layer3str, size_3,
                "%d.%d.%d.%d,%d.%d.%d.%d,%hhu",
                FORMAT_ADDR(ntohl(ip_hdr->saddr)), FORMAT_ADDR(ntohl(ip_hdr->daddr)), ip_hdr->protocol);

            //size of ip header
            temp = (char*)ip_hdr + (4 * (ip_hdr->ihl & 0x0F));

            //based on protocol continue pkt analysis
            if (ip_hdr->protocol == IP_P_ICMP)
            {
                //ICMP
                icmp_hdr = (PICMPHDR)temp;
                RtlStringCbPrintfA(layer4str, size_4,
                    "%hhu,%hhu",
                    icmp_hdr->type, icmp_hdr->code);


            }
            else if (ip_hdr->protocol == IP_P_TCP)
            {
                //TCP
                tcp_hdr = (PTCPHDR)temp;

                RtlStringCbPrintfA(layer4str, size_4,
                    "%hu,%hu",
                    ntohs(tcp_hdr->source), ntohs(tcp_hdr->dest));

            }
            else if (ip_hdr->protocol == IP_P_UDP)
            {
                //UDP
                udp_hdr = (PUDPHDR)temp;
                RtlStringCbPrintfA(layer4str, size_4,
                    "%hu,%hu",
                    ntohs(udp_hdr->source), ntohs(udp_hdr->dest));
            }
            else
            {
                //default
                goto Save;
            }

            //end if IPV4 
        }
        else if (ntohs(eth_hdr->h_proto) == ETH_P_IPV6) {
            //TODO logic
            goto Save;
        }
        else
        {
            //default save pkt 
            goto Save;
        }

        //TODO save information into file 
    Save:

        SaveLine line;

        //retrive system info
        LARGE_INTEGER CurrentTime;
        KeQuerySystemTimePrecise(&CurrentTime);

        //save line
        RtlStringCbPrintfA(line.line, line.Lsize,
            "%lld,OUT,%lu,%lu,%s,%s,%s\n",
            CurrentTime.QuadPart, pid, tid, layer2str, layer3str, layer4str);
        //update line leght based on lasr printA
        RtlStringCchLengthA(line.line, line.Lsize, &line.Lsize);

        NTSTATUS status;
        status = StartUp_Worker(SysWorkerObject, line, WIR_SaveFile);
        if (!NT_SUCCESS(status))
        {
            DbgPrint("[CALLOUT]: Writing file error\n");
        }

        ExFreePoolWithTag(packet, TAG);

    }

Out:
    //out if classifier
    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}


void mt_Callout_Classify_in_layer2(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {
    //eventualy remove 
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    if (layerData == NULL) {
        goto Out;
    }

    //v4

    //parsing packet 
    FWP_BYTE_ARRAY6* dest_address = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_MAC_LOCAL_ADDRESS].value.byteArray6;
    FWP_BYTE_ARRAY6* source_address = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_MAC_REMOTE_ADDRESS].value.byteArray6;
    UINT16 eter_type = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_ETHER_TYPE].value.uint16;

    //retrive packet
    PNET_BUFFER_LIST rawData;
    PNET_BUFFER netBuffer;

    rawData = (PNET_BUFFER_LIST)layerData;
    netBuffer = NET_BUFFER_LIST_FIRST_NB(rawData);

    // Allocate packet.
    UINT32 packetLen = NET_BUFFER_DATA_LENGTH(netBuffer);
    PVOID data;

    //KdPrint(("[TEST] packetLen[%hu]\n", packetLen));
    WinSockRawPacket* packet = (WinSockRawPacket*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        sizeof(WinSockRawPacket) + packetLen, TAG);
    if (!packet) {
        KdPrint(("[ERROR] Failed to allocate packet in callout Classify\n"));
        goto Out;
    }
    packet->packetLen = packetLen;

    // Retrieve data.
    data = NdisGetDataBuffer(netBuffer, packetLen, &packet->packetData, 1, 0);
    if (!data) {
        KdPrint(("[ERROR] Failed to retrieve packet data in callout Classify\n"));

        goto OutFree;
    }
    //if Ndis.. give information in data copying in packet
    if (data != &packet->packetData) {
        RtlCopyMemory(&packet->packetData, data, packetLen);
    }
    // value for parsing
    PVOID temp;
    PIPHDR   ip_hdr;
    PTCPHDR  tcp_hdr;
    PUDPHDR  udp_hdr;
    ULONG pid, tid;

    ip_hdr = (PIPHDR)data;
    if (eter_type == ETH_P_IPV4)
    {
        //size of ip header
        temp = (char*)ip_hdr + (4 * (ip_hdr->ihl & 0x0F));
        //based on protocol continue pkt analysis
        if (ip_hdr->protocol == IP_P_ICMP)
        {
            //ICMP
            //TODO no port nothing to do
            KdPrint(("[WFP] IN ICMP packet\n"));


        }
        else if (ip_hdr->protocol == IP_P_TCP)
        {
            //TCP
            tcp_hdr = (PTCPHDR)temp;

            //control destination port
            pid = sys_port->Monitored_port_pid[ntohs(tcp_hdr->dest)];
            tid = sys_port->Monitored_port_tid[ntohs(tcp_hdr->dest)];


            PHT_ENTRY mon_proc = NULL;
            if (network_active && Monitored_process != NULL &&
                ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {
                //todo tid logic

                //save info
                char layer2str[50];
                char layer3str[60];
                char layer4str[50];
                size_t size_2 = 50 * sizeof(char);
                size_t size_3 = 60 * sizeof(char);
                size_t size_4 = 50 * sizeof(char);

                RtlStringCbPrintfA(layer2str, size_2,
                    "%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.4x",
                    FORMAT_MAC(source_address->byteArray6), FORMAT_MAC(dest_address->byteArray6), eter_type);
                RtlStringCbPrintfA(layer3str, size_3,
                    "%d.%d.%d.%d,%d.%d.%d.%d,%hhu",
                    FORMAT_ADDR(ntohl(ip_hdr->saddr)), FORMAT_ADDR(ntohl(ip_hdr->daddr)), ip_hdr->protocol);
                RtlStringCbPrintfA(layer4str, size_4,
                    "%hu,%hu",
                    ntohs(tcp_hdr->source), ntohs(tcp_hdr->dest));

                SaveLine line;
                NTSTATUS status;

                //retrive system info
                LARGE_INTEGER CurrentTime;
                KeQuerySystemTimePrecise(&CurrentTime);

                //save line

                RtlStringCbPrintfA(line.line, line.Lsize,
                    "%lld,IN,%lu,%lu,%s,%s,%s\n",
                    CurrentTime.QuadPart, pid, tid, layer2str, layer3str, layer4str);
                //update line leght based on lasr printA
                RtlStringCchLengthA(line.line, line.Lsize, &line.Lsize);
                status = StartUp_Worker(SysWorkerObject, line, WIR_SaveFile);
                if (!NT_SUCCESS(status))
                {
                    DbgPrint("[CALLOUT]: Writing file error\n");
                }


            }


        }
        else if (ip_hdr->protocol == IP_P_UDP)
        {
            //UDP
            udp_hdr = (PUDPHDR)temp;
            //control destination port
            pid = sys_port->Monitored_port_pid[ntohs(udp_hdr->dest)];
            tid = sys_port->Monitored_port_tid[ntohs(udp_hdr->dest)];


            PHT_ENTRY mon_proc = NULL;
            if (network_active && Monitored_process != NULL &&
                ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {

                //todo tid logic
                //save info
                char layer2str[50];
                char layer3str[60];
                char layer4str[50];
                size_t size_2 = 50 * sizeof(char);
                size_t size_3 = 60 * sizeof(char);
                size_t size_4 = 50 * sizeof(char);

                RtlStringCbPrintfA(layer2str, size_2,
                    "%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.2x:%.2x:%.2x:%.2x:%.2x:%.2x,%.4x",
                    FORMAT_MAC(source_address->byteArray6), FORMAT_MAC(dest_address->byteArray6), eter_type);
                RtlStringCbPrintfA(layer3str, size_3,
                    "%d.%d.%d.%d,%d.%d.%d.%d,%hhu",
                    FORMAT_ADDR(ntohl(ip_hdr->saddr)), FORMAT_ADDR(ntohl(ip_hdr->daddr)), ip_hdr->protocol);
                RtlStringCbPrintfA(layer4str, size_4,
                    "%hu,%hu",
                    ntohs(udp_hdr->source), ntohs(udp_hdr->dest));

                SaveLine line;
                NTSTATUS status;

                //retrive system info
                LARGE_INTEGER CurrentTime;
                KeQuerySystemTimePrecise(&CurrentTime);

                //save line

                RtlStringCbPrintfA(line.line, line.Lsize,
                    "%lld,IN,%lu,%lu,%s,%s,%s\n",
                    CurrentTime.QuadPart, pid, tid, layer2str, layer3str, layer4str);

                //update line leght based on lasr printA
                RtlStringCchLengthA(line.line, line.Lsize, &line.Lsize);
                status = StartUp_Worker(SysWorkerObject, line, WIR_SaveFile);
                if (!NT_SUCCESS(status))
                {
                    DbgPrint("[CALLOUT]: Writing file error\n");
                }

            }
        }
        else
        {
            //default
            goto OutFree;
        }

        //end if IPV4 
    }
    else if (eter_type == ETH_P_IPV6) {
        //TODO logic ipv6
        goto OutFree;
    }
    else
    {
        //default save pkt 
        goto OutFree;
    }

OutFree:

    ExFreePoolWithTag(packet, TAG);
Out:
    //out if classifier
    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}

void mt_Callout_Classify_bind_layer(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    UINT8 ipProtocol = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_PROTOCOL].value.uint8;
    UINT16 local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_PORT].value.uint16;
    UINT32 local_address = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS].value.uint32;

    ULONG pid = PtrToUlong(PsGetCurrentProcessId());
    ULONG tid = PtrToUlong(PsGetCurrentThreadId());

    

    //PHT_ENTRY mon_proc = NULL;
    //TODO add this only if mon proc (but more efficient this way??)
    //if (network_active && Monitored_process != NULL &&
      //  ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {


        DbgPrint("[TESTTT BIND] PID,TID for process: %lu , %lu\n", pid, tid);

        DbgPrint("[TESTTT BIND] Example Classify found a packet[%hhu]: %d.%d.%d.%d:%hu --> \n",
            ipProtocol, FORMAT_ADDR(local_address), local_port);


        sys_port->Monitored_port_pid[local_port] = pid;
        sys_port->Monitored_port_tid[local_port] = tid;
    //}

    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}

void mt_Callout_Classify_bind_layer_v6(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    UINT8 ipProtocol = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_PROTOCOL].value.uint8;
    UINT16 local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_PORT].value.uint16;
    UINT32 local_address = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_ADDRESS].value.uint32;

    ULONG pid = PtrToUlong(PsGetCurrentProcessId());
    ULONG tid = PtrToUlong(PsGetCurrentThreadId());



    //PHT_ENTRY mon_proc = NULL;
    //TODO add this only if mon proc (but more efficient this way??)
    //if (network_active && Monitored_process != NULL &&
      //  ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {


    DbgPrint("[TESTTT BIND v6] PID,TID for process: %lu , %lu\n", pid, tid);

    DbgPrint("[TESTTT BIND v6] Example Classify found a packet[%hhu]: %d.%d.%d.%d:%hu --> \n",
        ipProtocol, FORMAT_ADDR(local_address), local_port);


    sys_port->Monitored_port_pid[local_port] = pid;
    sys_port->Monitored_port_tid[local_port] = tid;
    //}

    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}

void mt_Callout_Classify_release_layer(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    UINT8 ipProtocol = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V4_IP_PROTOCOL].value.uint8;
    UINT16 local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V4_IP_LOCAL_PORT].value.uint16;
    UINT32 local_address = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V4_IP_LOCAL_ADDRESS].value.uint32;

    ULONG pid = PtrToUlong(PsGetCurrentProcessId());
    ULONG tid = PtrToUlong(PsGetCurrentThreadId());



    //PHT_ENTRY mon_proc = NULL;
    //TODO add this only if mon proc (but more efficient this way??)
    //if (network_active && Monitored_process != NULL &&
      //  ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {


    DbgPrint("[TESTTT RELEASE] PID,TID for process: %lu , %lu\n", pid, tid);

    DbgPrint("[TESTTT RELEASE] Example Classify found a packet[%hhu]: %d.%d.%d.%d:%hu --> \n",
        ipProtocol, FORMAT_ADDR(local_address), local_port);


    sys_port->Monitored_port_pid[local_port] = 0;
    sys_port->Monitored_port_tid[local_port] = 0;
    //}

    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}

void mt_Callout_Classify_release_layer_v6(
    _In_ const FWPS_INCOMING_VALUES0* inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void* layerData,
    _In_opt_ const void* classifyContext,
    _In_ const FWPS_FILTER3* filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* classifyOut
) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(filter);

    UINT8 ipProtocol = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V6_IP_PROTOCOL].value.uint8;
    UINT16 local_port = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V6_IP_LOCAL_PORT].value.uint16;
    UINT32 local_address = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_RELEASE_V6_IP_LOCAL_ADDRESS].value.uint32;

    ULONG pid = PtrToUlong(PsGetCurrentProcessId());
    ULONG tid = PtrToUlong(PsGetCurrentThreadId());



    //PHT_ENTRY mon_proc = NULL;
    //TODO add this only if mon proc (but more efficient this way??)
    //if (network_active && Monitored_process != NULL &&
      //  ((mon_proc = LookupAndGetInHashMap(Monitored_process, pid)) != NULL)) {


    DbgPrint("[TESTTT RELEASE v6] PID,TID for process: %lu , %lu\n", pid, tid);

    DbgPrint("[TESTTT RELEASE v6] Example Classify found a packet[%hhu]: %d.%d.%d.%d:%hu --> \n",
        ipProtocol, FORMAT_ADDR(local_address), local_port);


    sys_port->Monitored_port_pid[local_port] = 0;
    sys_port->Monitored_port_tid[local_port] = 0;
    //}

    classifyOut->actionType = FWP_ACTION_PERMIT;
    return;
}

NTSTATUS mt_Callout_Notify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_ const GUID* filterKey,
    _Inout_ FWPS_FILTER3* filter
)
{
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);

    switch (notifyType) {
    case FWPS_CALLOUT_NOTIFY_ADD_FILTER:
        KdPrint(("A new filter has registered Callout as its action\n"));
        break;
    case FWPS_CALLOUT_NOTIFY_DELETE_FILTER:
        KdPrint(("A filter that uses Callout has just been deleted\n"));
        break;
    }
    return status;
}

void mt_Callout_flowDelete(
    _In_ UINT16 layerId,
    _In_ UINT32 calloutId,
    _In_ UINT64 flowContext
)
{
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    UNREFERENCED_PARAMETER(flowContext);
}
