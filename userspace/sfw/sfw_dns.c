// SPDX-License-Identifier: GPL-2.0
#include <arpa/nameser.h>
#include <resolv.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <arpa/inet.h>

#include "../libpressure/libpressuresock.h"
#include "sfw_dns.h"

static bool dns_name_eq(const char *a, const char *b)
{
	size_t la, lb;

	if (!a || !b)
		return false;
	la = strlen(a);
	lb = strlen(b);
	if (la > 0 && a[la - 1] == '.')
		la--;
	if (lb > 0 && b[lb - 1] == '.')
		lb--;
	return la == lb && strncasecmp(a, b, la) == 0;
}

int sfw_resolve_ipv4(const char *host, struct in_addr *address)
{
	struct sockaddr_in dns = { .sin_family = AF_INET, .sin_port = htons(53) };
	unsigned char query[NS_PACKETSZ], reply[NS_PACKETSZ];
	char line[256], server[INET_ADDRSTRLEN], expected[NS_MAXDNAME];
	FILE *config = fopen("/etc/resolv.conf", "r");
	uint16_t txid = 0;
	ns_msg message;
	ns_rr qrec;
	int length, fd;

	if (!host || !host[0] || strlen(host) >= sizeof(expected))
		return -1;
	if (!config)
		return -1;
	while (fgets(line, sizeof(line), config))
		if (sscanf(line, "nameserver %15s", server) == 1 &&
		    inet_pton(AF_INET, server, &dns.sin_addr) == 1)
			break;
	fclose(config);
	if (!dns.sin_addr.s_addr)
		return -1;

	length = res_mkquery(ns_o_query, host, ns_c_in, ns_t_a, NULL, 0,
			     NULL, query, sizeof(query));
	if (length < NS_HFIXEDSZ)
		return -1;
	if (getrandom(&txid, sizeof(txid), 0) != sizeof(txid))
		return -1;
	memcpy(query, &txid, sizeof(txid));

	fd = pg_socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	if (pg_connect(fd, &dns, NULL) < 0 || pg_send(fd, query, length) != length) {
		pg_close(fd);
		return -1;
	}
	length = pg_recv(fd, reply, sizeof(reply), 0);
	pg_close(fd);
	if (length < NS_HFIXEDSZ || ns_initparse(reply, length, &message) < 0 ||
	    memcmp(reply, query, 2) || !ns_msg_getflag(message, ns_f_qr) ||
	    ns_msg_getflag(message, ns_f_tc) || ns_msg_getflag(message, ns_f_rcode) ||
	    ns_msg_count(message, ns_s_qd) != 1 ||
	    ns_parserr(&message, ns_s_qd, 0, &qrec) != 0 ||
	    ns_rr_type(qrec) != ns_t_a || ns_rr_class(qrec) != ns_c_in ||
	    !dns_name_eq(ns_rr_name(qrec), host))
		return -1;

	snprintf(expected, sizeof(expected), "%s", host);
	for (int hop = 0; hop < 8; hop++) {
		bool followed_cname = false;
		int ancnt = ns_msg_count(message, ns_s_an);

		for (int i = 0; i < ancnt; i++) {
			ns_rr record;

			if (ns_parserr(&message, ns_s_an, i, &record) != 0 ||
			    ns_rr_class(record) != ns_c_in ||
			    !dns_name_eq(ns_rr_name(record), expected))
				continue;
			if (ns_rr_type(record) == ns_t_a &&
			    ns_rr_rdlen(record) == sizeof(*address)) {
				memcpy(address, ns_rr_rdata(record), sizeof(*address));
				return 0;
			}
			if (ns_rr_type(record) == ns_t_cname) {
				char cname[NS_MAXDNAME];

				if (ns_name_uncompress(ns_msg_base(message),
						       ns_msg_end(message),
						       ns_rr_rdata(record),
						       cname, sizeof(cname)) < 0)
					return -1;
				snprintf(expected, sizeof(expected), "%s", cname);
				followed_cname = true;
				break;
			}
		}
		if (!followed_cname)
			break;
	}
	return -1;
}
