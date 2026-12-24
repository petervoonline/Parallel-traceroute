/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "trace.h"

int main(int argc, char* argv[]) {
	if (argc != 2) {
		printf("Usage: traceroute.exe <host or IP>\n");
		return 1;
	}
	WSADATA wsa_data;
	if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
		printf("Failed to start Winsock\n");
		return 1;
	}
	Tracer tr;
	//target can be an IP or a hostname
	DWORD ip = inet_addr(argv[1]);
	if (ip == INADDR_NONE) {
		struct hostent* host = gethostbyname(argv[1]);
		if (host == NULL) {
			printf("Invalid target %s\n", argv[1]);
			WSACleanup();
			return 1;
		}
		memcpy(&ip, host->h_addr, host->h_length);
	}
	struct in_addr addr;
	addr.s_addr = ip;
	printf("Tracerouting to %s...\n", inet_ntoa(addr));
	if (!tr.open(ip)) {
		WSACleanup();
		return 1;
	}
	if (!tr.run()) {
		WSACleanup();
		return 1;
	}
	tr.print();
	printf("Total execution time: %d ms\n", (int)(tr.elapsed() * 1000));
	WSACleanup();
	return 0;
}
