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
