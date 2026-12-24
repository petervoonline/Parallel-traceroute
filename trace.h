/* Peter Vo
 * CSCE 612
 * Fall 2026
 */

#ifndef TRACE_H
#define TRACE_H

#include "pch.h"
#include "dns.h"

#define IP_HDR_SIZE 20 // RFC 791
#define ICMP_HDR_SIZE 8 // RFC 792
// max payload size of an ICMP message originated in the program
#define MAX_SIZE 65200
// max size of an IP datagram
#define MAX_ICMP_SIZE (MAX_SIZE + ICMP_HDR_SIZE)
//replies usually have the IP header and 8 bytes of the original message, but can be longer
#define MAX_REPLY_SIZE (IP_HDR_SIZE + ICMP_HDR_SIZE + MAX_ICMP_SIZE)

// ICMP packet types
#define ICMP_ECHO_REPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_TTL_EXPIRED 11
#define ICMP_ECHO_REQUEST 8

// remember the current packing state
#pragma pack(push)
#pragma pack(1)

//IP header, 20 bytes
struct IPHeader {
	u_char h_len : 4; //header length in dwords
	u_char version : 4; //IP version, 4
	u_char tos;
	u_short len; //packet length
	u_short ident;
	u_short flags; //flags and fragment offset
	u_char ttl;
	u_char protocol;
	u_short checksum;
	u_long source_ip;
	u_long dest_ip;
};

//ICMP header, 8 bytes
struct ICMPHeader {
	u_char type;
	u_char code;
	u_short checksum;
	u_short id; //process ID
	u_short seq; //TTL of the probe
};

// now restore the previous packing state
#pragma pack(pop)

#define MAX_HOPS 30 //max TTL
#define MAX_PROBES 3 //probes per hop before *
#define DEFAULT_RTO 0.5 //starting timeout in sec
#define MIN_RTO 0.05 //lowest timeout in sec
#define DNS_TIMEOUT 5.0 //sec to wait for a dns reply

u_short ip_checksum(u_short* buffer, int size);

//probe state of one TTL
class Hop {
public:
	int probes;
	double tx_time; //last send time
	double rto;
	bool replied;
	DWORD ip; //router IP
	double rtt; //in ms
	int type; //ICMP type of the reply
	int code;
	bool dns_done;
	double dns_time; //dns query send time
	char name[MAX_HOST_LEN];
	Hop();
};

//min heap of retx times, one entry per TTL
class RetxHeap {
public:
	RetxHeap();
	void push(int ttl, double time);
	void remove(int ttl);
	void update(int ttl, double time);
	int pop();
	bool contains(int ttl) { return pos[ttl] != -1; }
	bool empty() { return size == 0; }
	double top_time() { return when[heap[0]]; }
private:
	int heap[MAX_HOPS]; //TTLs ordered by retx time
	int pos[MAX_HOPS + 1]; //index of each TTL in heap
	double when[MAX_HOPS + 1]; //retx time of each TTL
	int size;
	void swap_nodes(int a, int b);
	void sift_up(int i);
	void sift_down(int i);
};

//parallel traceroute to one target
class Tracer {
public:
	Tracer();
	~Tracer();
	bool open(DWORD target_ip);
	bool run();
	void print();
	double elapsed();
private:
	SOCKET sock; //raw ICMP socket
	SOCKET dns_sock;
	struct sockaddr_in remote;
	struct sockaddr_in dns_server;
	u_short id;
	int last_hop; //first hop with an echo reply or error
	LARGE_INTEGER start_time;
	LARGE_INTEGER freq;
	Hop hops[MAX_HOPS + 1]; //index is TTL
	RetxHeap heap;
	bool send_probe(int ttl);
	double neighbor_rto(int ttl);
	void recv_icmp();
	void recv_dns();
	void send_dns(int ttl);
	bool finished();
};

#endif //TRACE_H
