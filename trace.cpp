/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "trace.h"

// ======================================================================
// ip_checksum: compute Internet checksums
// Returns the checksum. No errors possible.
// ======================================================================
u_short ip_checksum(u_short* buffer, int size) {
	u_long cksum = 0;

	// sum all the words together, adding the final byte if size is odd
	while (size > 1) {
		cksum += *buffer++;
		size -= sizeof(u_short);
	}

	if (size) {
		cksum += *(u_char*)buffer;
	}

	// add carry bits to lower u_short word
	cksum = (cksum >> 16) + (cksum & 0xffff);

	// return a bitwise complement of the resulting mishmash
	return (u_short)(~cksum);
}

Hop::Hop() {
	probes = 0;
	tx_time = 0;
	rto = DEFAULT_RTO;
	replied = false;
	ip = 0;
	rtt = 0;
	type = 0;
	code = 0;
	dns_done = false;
	dns_time = 0;
	strcpy(name, "<no DNS entry>");
}

RetxHeap::RetxHeap() {
	size = 0;
	for (int i = 0; i <= MAX_HOPS; i++) {
		pos[i] = -1;
		when[i] = 0;
	}
}

void RetxHeap::swap_nodes(int a, int b) {
	int tmp = heap[a];
	heap[a] = heap[b];
	heap[b] = tmp;
	pos[heap[a]] = a;
	pos[heap[b]] = b;
}

void RetxHeap::sift_up(int i) {
	while (i > 0 && when[heap[i]] < when[heap[(i - 1) / 2]]) {
		swap_nodes(i, (i - 1) / 2);
		i = (i - 1) / 2;
	}
}

void RetxHeap::sift_down(int i) {
	while (true) {
		int smallest = i;
		int left = 2 * i + 1;
		int right = 2 * i + 2;
		if (left < size && when[heap[left]] < when[heap[smallest]]) {
			smallest = left;
		}
		if (right < size && when[heap[right]] < when[heap[smallest]]) {
			smallest = right;
		}
		if (smallest == i) {
			return;
		}
		swap_nodes(i, smallest);
		i = smallest;
	}
}

void RetxHeap::push(int ttl, double time) {
	when[ttl] = time;
	heap[size] = ttl;
	pos[ttl] = size;
	size++;
	sift_up(size - 1);
}

void RetxHeap::remove(int ttl) {
	int i = pos[ttl];
	if (i == -1) {
		return;
	}
	size--;
	if (i != size) {
		swap_nodes(i, size);
		sift_up(i);
		sift_down(i);
	}
	pos[ttl] = -1;
}

void RetxHeap::update(int ttl, double time) {
	when[ttl] = time;
	sift_up(pos[ttl]);
	sift_down(pos[ttl]);
}

int RetxHeap::pop() {
	int ttl = heap[0];
	remove(ttl);
	return ttl;
}

Tracer::Tracer() {
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&start_time);
	sock = INVALID_SOCKET;
	dns_sock = INVALID_SOCKET;
	id = (u_short)GetCurrentProcessId();
	last_hop = MAX_HOPS;
	memset(&remote, 0, sizeof(remote));
	memset(&dns_server, 0, sizeof(dns_server));
}

Tracer::~Tracer() {
	if (sock != INVALID_SOCKET) {
		closesocket(sock);
	}
	if (dns_sock != INVALID_SOCKET) {
		closesocket(dns_sock);
	}
}

//seconds since the tracer was created
double Tracer::elapsed() {
	LARGE_INTEGER now;
	QueryPerformanceCounter(&now);
	return (double)(now.QuadPart - start_time.QuadPart) / freq.QuadPart;
}

bool Tracer::open(DWORD target_ip) {
	sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (sock == INVALID_SOCKET) {
		printf("Unable to create an ICMP socket: error %d\n", WSAGetLastError());
		return false;
	}
	remote.sin_family = AF_INET;
	remote.sin_addr.s_addr = target_ip;

	dns_sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (dns_sock == INVALID_SOCKET) {
		printf("Unable to create a DNS socket: error %d\n", WSAGetLastError());
		return false;
	}
	struct sockaddr_in local;
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = INADDR_ANY;
	local.sin_port = htons(0);
	if (bind(dns_sock, (struct sockaddr*)&local, sizeof(local)) == SOCKET_ERROR) {
		printf("bind failed with %d\n", WSAGetLastError());
		return false;
	}

	//local dns server from the network settings
	FIXED_INFO info[4];
	ULONG info_len = sizeof(info);
	if (GetNetworkParams(info, &info_len) != ERROR_SUCCESS) {
		printf("Unable to find the local DNS server\n");
		return false;
	}
	dns_server.sin_family = AF_INET;
	dns_server.sin_addr.s_addr = inet_addr(info[0].DnsServerList.IpAddress.String);
	dns_server.sin_port = htons(53);
	return true;
}

bool Tracer::send_probe(int ttl) {
	ICMPHeader icmp;
	icmp.type = ICMP_ECHO_REQUEST;
	icmp.code = 0;
	icmp.id = id;
	icmp.seq = ttl; //TTL is matched with the reply
	icmp.checksum = 0;
	icmp.checksum = ip_checksum((u_short*)&icmp, sizeof(ICMPHeader));
	if (setsockopt(sock, IPPROTO_IP, IP_TTL, (const char*)&ttl, sizeof(ttl)) == SOCKET_ERROR) {
		printf("setsockopt failed with %d\n", WSAGetLastError());
		return false;
	}
	hops[ttl].tx_time = elapsed();
	if (sendto(sock, (char*)&icmp, sizeof(icmp), 0, (struct sockaddr*)&remote, sizeof(remote)) == SOCKET_ERROR) {
		printf("sendto failed with %d\n", WSAGetLastError());
		return false;
	}
	hops[ttl].probes++;
	return true;
}
