/* Peter Vo
 * CSCE 612
 * Fall 2026
 */

#ifndef DNS_H
#define DNS_H

#include "pch.h"

#define MAX_DNS_SIZE 512 // max size for dns packets
#define MAX_HOST_LEN 256
#define DNS_PTR 12 //IP to name
#define DNS_INET 1 //internet class
#define DNS_RD (1 << 8) //recursion desired
#define DNS_OK 0 //no error rcode

#pragma pack(push,1)
//dns question header, 4 bytes
class query_header {
public:
	USHORT q_type;
	USHORT q_class;
};

//fixed dns header, 12 bytes
class fixed_dns_header {
public:
	USHORT id;
	USHORT flags;
	USHORT questions;
	USHORT answers;
	USHORT authority;
	USHORT additional;
};

//dns answer header, 10 bytes
class dns_answer_header {
public:
	USHORT a_type;
	USHORT a_class;
	u_int a_ttl;
	USHORT a_length;
};
#pragma pack(pop)

int make_ptr_query(char* buf, DWORD ip, USHORT txid);
bool parse_ptr_reply(unsigned char* buf, int buf_len, char* name);

#endif //DNS_H
