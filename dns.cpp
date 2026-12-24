/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "dns.h"

// parse uncompressed and compressed dns names
// return false if the name is invalid, otherwiser return true
bool parse_name(unsigned char* buf, int buf_len, int pos, char* out, int* next_pos) {
	bool visited[MAX_DNS_SIZE] = {false}; // jump targets already visited, for loop detection
	bool jumped = false;
	int out_len = 0;

	// fail if name starts past the end of the packet
	if (pos >= buf_len) {
		return false;
	}
	visited[pos] = true;

	while (true) {
		// fail if the packket ends before the 0 byte
		if (pos >= buf_len) {
			return false;
		}
		unsigned char len = buf[pos];

		// compression pointer, offset is the lower 14 bits
		if (len >= 0xC0) {
			// fail fi the pointer is missing second byte
			if (pos + 1 >= buf_len) {
				return false;
			}
			int offset = ((len & 0x3F) << 8) | buf[pos + 1];
			// fail if name jump into fixed dns header
			if (offset < (int)sizeof(fixed_dns_header)) {
				return false;
			}
			// fail if name jump beyond packet boundary
			if (offset >= buf_len) {
				return false;
			}
			// fail with jump loop if  name is already visited
			if (visited[offset]) {
				return false;
			}
			visited[offset] = true;

			// record resumes after the first pointer
			if (!jumped) {
				*next_pos = pos + 2;
				jumped = true;
			}
			pos = offset;
			continue;
		}

		if (len == 0) {
			if (!jumped) {
				*next_pos = pos + 1;
			}
			out[out_len] = '\0';
			return true;
		}

		// fail if label longer than the bytes left
		if (pos + 1 + len > buf_len) {
			return false;
		}
		// fail if name exceeds max length
		if (out_len + len + 2 > MAX_HOST_LEN) {
			return false;
		}
		if (out_len > 0) {
			out[out_len++] = '.';
		}
		memcpy(out + out_len, buf + pos + 1, len);
		out_len += len;
		pos += 1 + len;
	}
}

// build the question for the dns packet buffer, return the question size
int make_dns_question(char* buf, const char* host) {
	int cur_pos = 0;
	int label_len;
	const char* ptr = host;
	while (true) {
		if (*ptr == '\0') {
			buf[cur_pos++] = 0;
			break;
		}
		const char* label_ptr = ptr;
		label_len = (int)strcspn(label_ptr, ".");
		if ((label_len > 63) || (label_len == 0)) {
			return -1;
		}
		ptr = ptr + label_len;
		buf[cur_pos++] = label_len;
		memcpy(buf + cur_pos, label_ptr, label_len);
		cur_pos = cur_pos + label_len;
		if (*ptr == '.') {
			ptr = ptr + 1;
		}
	}
	return cur_pos;
}

//build a reverse lookup query, return the packet size
int make_ptr_query(char* buf, DWORD ip, USHORT txid) {
	unsigned char* b = (unsigned char*)&ip;
	char query_name[MAX_HOST_LEN];
	sprintf(query_name, "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);

	fixed_dns_header* fdh = (fixed_dns_header*)buf;
	fdh->id = htons(txid);
	fdh->flags = htons(DNS_RD);
	fdh->questions = htons(1);
	fdh->answers = 0;
	fdh->authority = 0;
	fdh->additional = 0;

	int name_len = make_dns_question(buf + sizeof(fixed_dns_header), query_name);
	if (name_len == -1) {
		return -1;
	}
	query_header* qh = (query_header*)(buf + sizeof(fixed_dns_header) + name_len);
	qh->q_type = htons(DNS_PTR);
	qh->q_class = htons(DNS_INET);
	return sizeof(fixed_dns_header) + name_len + sizeof(query_header);
}

//find the PTR name in a dns reply, return false if there is none
bool parse_ptr_reply(unsigned char* buf, int buf_len, char* name) {
	fixed_dns_header* fdh = (fixed_dns_header*)buf;
	if ((ntohs(fdh->flags) & 0x0F) != DNS_OK) {
		return false;
	}
	char tmp[MAX_HOST_LEN];
	int pos = sizeof(fixed_dns_header);
	//skip the questions
	for (int i = 0; i < ntohs(fdh->questions); i++) {
		if (!parse_name(buf, buf_len, pos, tmp, &pos)) {
			return false;
		}
		pos += sizeof(query_header);
	}
	for (int i = 0; i < ntohs(fdh->answers); i++) {
		if (!parse_name(buf, buf_len, pos, tmp, &pos)) {
			return false;
		}
		if (pos + (int)sizeof(dns_answer_header) > buf_len) {
			return false;
		}
		dns_answer_header* dah = (dns_answer_header*)(buf + pos);
		pos += sizeof(dns_answer_header);
		int rd_len = ntohs(dah->a_length);
		if (pos + rd_len > buf_len) {
			return false;
		}
		if (ntohs(dah->a_type) == DNS_PTR) {
			if (!parse_name(buf, buf_len, pos, tmp, &pos)) {
				return false;
			}
			strcpy(name, tmp);
			return true;
		}
		pos += rd_len;
	}
	return false;
}
