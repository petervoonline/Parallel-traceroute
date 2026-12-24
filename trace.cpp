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

//timeout from the closest replied hops below and above
double Tracer::neighbor_rto(int ttl) {
	double below = -1;
	double above = -1;
	for (int t = ttl - 1; t >= 1; t--) {
		if (hops[t].replied) {
			below = hops[t].rtt / 1000;
			break;
		}
	}
	for (int t = ttl + 1; t <= MAX_HOPS; t++) {
		if (hops[t].replied) {
			above = hops[t].rtt / 1000;
			break;
		}
	}
	double rto;
	if (below >= 0 && above >= 0) {
		rto = below + above; //double the average
	}
	else if (above >= 0) {
		rto = 2 * above;
	}
	else {
		return DEFAULT_RTO;
	}
	return max(rto, MIN_RTO);
}

void Tracer::recv_icmp() {
	u_char buf[MAX_REPLY_SIZE];
	int bytes = recvfrom(sock, (char*)buf, MAX_REPLY_SIZE, 0, NULL, NULL);
	if (bytes == SOCKET_ERROR) {
		return;
	}
	double now = elapsed();
	IPHeader* router_ip_hdr = (IPHeader*)buf;
	int ip_len = router_ip_hdr->h_len * 4;
	if (bytes < ip_len + ICMP_HDR_SIZE) {
		return;
	}
	ICMPHeader* router_icmp_hdr = (ICMPHeader*)(buf + ip_len);
	ICMPHeader* probe; //echo request header that was sent
	if (router_icmp_hdr->type == ICMP_ECHO_REPLY) {
		probe = router_icmp_hdr;
	}
	else {
		//errors carry the original IP and ICMP headers after their own
		if (bytes < ip_len + ICMP_HDR_SIZE + IP_HDR_SIZE) {
			return;
		}
		IPHeader* orig_ip_hdr = (IPHeader*)(buf + ip_len + ICMP_HDR_SIZE);
		int orig_len = orig_ip_hdr->h_len * 4;
		if (bytes < ip_len + ICMP_HDR_SIZE + orig_len + ICMP_HDR_SIZE || orig_ip_hdr->protocol != IPPROTO_ICMP) {
			return;
		}
		probe = (ICMPHeader*)(buf + ip_len + ICMP_HDR_SIZE + orig_len);
	}
	int ttl = probe->seq;
	if (probe->id != id || ttl < 1 || ttl > MAX_HOPS || hops[ttl].replied) {
		return;
	}

	Hop& h = hops[ttl];
	h.replied = true;
	h.ip = router_ip_hdr->source_ip;
	h.rtt = (now - h.tx_time) * 1000;
	h.type = router_icmp_hdr->type;
	h.code = router_icmp_hdr->code;
	heap.remove(ttl);
	//echo reply or error ends the path
	if (h.type != ICMP_TTL_EXPIRED && ttl < last_hop) {
		last_hop = ttl;
		for (int t = ttl + 1; t <= MAX_HOPS; t++) {
			heap.remove(t);
		}
	}
	send_dns(ttl);

	//waiting hops get new timeouts from this reply
	for (int t = 1; t <= last_hop; t++) {
		if (heap.contains(t)) {
			hops[t].rto = neighbor_rto(t);
			heap.update(t, hops[t].tx_time + hops[t].rto);
		}
	}
}

void Tracer::send_dns(int ttl) {
	Hop& h = hops[ttl];
	char buf[MAX_DNS_SIZE];
	int size = make_ptr_query(buf, h.ip, ttl);
	h.dns_time = elapsed();
	if (size == -1 || sendto(dns_sock, buf, size, 0, (struct sockaddr*)&dns_server, sizeof(dns_server)) == SOCKET_ERROR) {
		h.dns_done = true;
	}
}

void Tracer::recv_dns() {
	unsigned char buf[MAX_DNS_SIZE];
	int bytes = recvfrom(dns_sock, (char*)buf, MAX_DNS_SIZE, 0, NULL, NULL);
	if (bytes < (int)sizeof(fixed_dns_header)) {
		return;
	}
	//txid tells which hop the reply is for
	fixed_dns_header* fdh = (fixed_dns_header*)buf;
	int ttl = ntohs(fdh->id);
	if (ttl < 1 || ttl > MAX_HOPS || !hops[ttl].replied || hops[ttl].dns_done) {
		return;
	}
	parse_ptr_reply(buf, bytes, hops[ttl].name);
	hops[ttl].dns_done = true;
}

//every hop has a reply or used all probes, and dns is done
bool Tracer::finished() {
	for (int t = 1; t <= last_hop; t++) {
		if (!hops[t].replied && heap.contains(t)) {
			return false;
		}
		if (hops[t].replied && !hops[t].dns_done) {
			return false;
		}
	}
	return true;
}

bool Tracer::run() {
	for (int ttl = 1; ttl <= MAX_HOPS; ttl++) {
		if (!send_probe(ttl)) {
			return false;
		}
		heap.push(ttl, hops[ttl].tx_time + hops[ttl].rto);
	}
	while (!finished()) {
		//wake up at the next retx or dns timeout
		double now = elapsed();
		double wake = now + DNS_TIMEOUT;
		if (!heap.empty()) {
			wake = min(wake, heap.top_time());
		}
		for (int t = 1; t <= last_hop; t++) {
			if (hops[t].replied && !hops[t].dns_done) {
				wake = min(wake, hops[t].dns_time + DNS_TIMEOUT);
			}
		}
		double wait = max(0.0, wake - now);
		fd_set fd;
		FD_ZERO(&fd);
		FD_SET(sock, &fd);
		FD_SET(dns_sock, &fd);
		struct timeval timeout;
		timeout.tv_sec = (long)wait;
		timeout.tv_usec = (long)((wait - timeout.tv_sec) * 1e6);
		if (select(0, &fd, NULL, NULL, &timeout) == SOCKET_ERROR) {
			printf("select failed with %d\n", WSAGetLastError());
			return false;
		}
		if (FD_ISSET(sock, &fd)) {
			recv_icmp();
		}
		if (FD_ISSET(dns_sock, &fd)) {
			recv_dns();
		}

		now = elapsed();
		while (!heap.empty() && heap.top_time() <= now) {
			int ttl = heap.pop();
			//no more probes, hop gets *
			if (hops[ttl].probes == MAX_PROBES) {
				continue;
			}
			hops[ttl].rto = neighbor_rto(ttl);
			if (!send_probe(ttl)) {
				return false;
			}
			heap.push(ttl, hops[ttl].tx_time + hops[ttl].rto);
		}
		for (int t = 1; t <= last_hop; t++) {
			if (hops[t].replied && !hops[t].dns_done && now - hops[t].dns_time >= DNS_TIMEOUT) {
				hops[t].dns_done = true;
			}
		}
	}
	return true;
}

void Tracer::print() {
	for (int t = 1; t <= last_hop; t++) {
		Hop& h = hops[t];
		if (!h.replied) {
			printf("%2d *\n", t);
			continue;
		}
		struct in_addr addr;
		addr.s_addr = h.ip;
		printf("%2d %s (%s) %.3f ms (%d)", t, h.name, inet_ntoa(addr), h.rtt, h.probes);
		if (h.type != ICMP_TTL_EXPIRED && h.type != ICMP_ECHO_REPLY) {
			printf(" other error: code %d, type %d", h.code, h.type);
		}
		printf("\n");
	}
}
