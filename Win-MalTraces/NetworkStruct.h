#pragma once


#define ETH_ALEN 6



__pragma(pack(push, 1))

typedef struct __eth {
	UINT8  h_dest[ETH_ALEN];  /* destination eth addr  */
	UINT8  h_source[ETH_ALEN];  /* source ether addr  */
	UINT16    h_proto;            /* packet type ID field  */
}ETH, *PETH;


typedef struct __tcphdr {
	UINT16	source;
	UINT16	dest;
	UINT32	seq;
	UINT32	ack_seq;
	UINT16	flags;
	UINT16	window;
	UINT16	check;
	UINT16	urg_ptr;
}TCPHDR, * PTCPHDR;


typedef struct __udphdr {
	UINT16	source;
	UINT16	dest;
	UINT16	len;
	UINT16	check;
}UDPHDR,* PUDPHDR;


typedef struct __icmphdr {
	UINT8		type;
	UINT8		code;
	UINT16	checksum;
	union {
		struct {
			UINT16	id;
			UINT16	sequence;
		} echo;
		UINT32	gateway;
		struct {
			UINT16	__unused;
			UINT16	mtu;
		} frag;
	} un;
}ICMPHDR,*PICMPHDR;


typedef struct __iphdr {

	UINT8 ihl : 4,
		version : 4;
	UINT8	tos;
	UINT16	tot_len;
	UINT16	id;
	UINT16	frag_off;
	UINT8	ttl;
	UINT8	protocol;
	UINT16	check;
	UINT32	saddr;
	UINT32	daddr;
}IPHDR, * PIPHDR;

__pragma(pack(pop))

static __inline UINT16 __bswap16(UINT16 __x)
{
	return __x << 8 | __x >> 8;
}

static __inline UINT32 __bswap32(UINT32 __x)
{
	return __x >> 24 | __x >> 8 & 0xff00 | __x << 8 & 0xff0000 | __x << 24;
}

#define htons(x) __bswap16(x)
#define ntohs(x) __bswap16(x)

#define htonl(x) __bswap32(x)
#define ntohl(x) __bswap32(x)

#define ETH_P_IPV6	0x86dd
#define ETH_P_IPV4	0x0800
#define IP_P_ICMP	1
#define IP_P_TCP	6
#define IP_P_UDP	17