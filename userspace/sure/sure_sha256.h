/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SURE_SHA256_H
#define _SURE_SHA256_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

struct sure_sha256_ctx {
	uint32_t state[8];
	uint64_t bitcount;
	uint8_t buffer[64];
};

static inline uint32_t sure_rotr32(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32U - n));
}

static inline void sure_sha256_transform(struct sure_sha256_ctx *ctx,
					 const uint8_t data[64])
{
	static const uint32_t k[64] = {
		0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
		0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
		0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
		0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
		0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
		0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
		0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
		0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
		0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
		0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
		0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
		0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
		0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
		0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
		0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
		0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
	};
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;

	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)data[i * 4] << 24) |
		       ((uint32_t)data[i * 4 + 1] << 16) |
		       ((uint32_t)data[i * 4 + 2] << 8) |
		       ((uint32_t)data[i * 4 + 3]);
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = sure_rotr32(w[i - 15], 7) ^
			      sure_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = sure_rotr32(w[i - 2], 17) ^
			      sure_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (int i = 0; i < 64; i++) {
		uint32_t s1 = sure_rotr32(e, 6) ^ sure_rotr32(e, 11) ^
			      sure_rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t temp1 = h + s1 + ch + k[i] + w[i];
		uint32_t s0 = sure_rotr32(a, 2) ^ sure_rotr32(a, 13) ^
			      sure_rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

static inline void sure_sha256_init(struct sure_sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667U;
	ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U;
	ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU;
	ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU;
	ctx->state[7] = 0x5be0cd19U;
	ctx->bitcount = 0;
	memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

static inline void sure_sha256_update(struct sure_sha256_ctx *ctx,
				      const uint8_t *data, size_t len)
{
	size_t idx = (size_t)((ctx->bitcount >> 3) & 0x3fU);

	ctx->bitcount += (uint64_t)len << 3;
	while (len > 0) {
		size_t take = 64U - idx;
		if (take > len)
			take = len;
		memcpy(ctx->buffer + idx, data, take);
		idx += take;
		data += take;
		len -= take;
		if (idx == 64U) {
			sure_sha256_transform(ctx, ctx->buffer);
			idx = 0;
		}
	}
}

static inline void sure_sha256_final(struct sure_sha256_ctx *ctx,
				     uint8_t digest[32])
{
	size_t idx = (size_t)((ctx->bitcount >> 3) & 0x3fU);
	uint64_t bits = ctx->bitcount;

	ctx->buffer[idx++] = 0x80U;
	if (idx > 56U) {
		memset(ctx->buffer + idx, 0, 64U - idx);
		sure_sha256_transform(ctx, ctx->buffer);
		idx = 0;
	}
	memset(ctx->buffer + idx, 0, 56U - idx);
	for (int i = 0; i < 8; i++)
		ctx->buffer[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	sure_sha256_transform(ctx, ctx->buffer);

	for (int i = 0; i < 8; i++) {
		digest[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
		digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
		digest[i * 4 + 3] = (uint8_t)(ctx->state[i]);
	}
}

static inline void sure_bytes32_to_hex(const uint8_t raw[32], char hex_out[65])
{
	static const char hc[] = "0123456789abcdef";

	for (int i = 0; i < 32; i++) {
		hex_out[i * 2]     = hc[(raw[i] >> 4) & 0x0f];
		hex_out[i * 2 + 1] = hc[raw[i] & 0x0f];
	}
	hex_out[64] = '\0';
}

static inline bool sure_hex_to_bytes32(const char *hex, uint8_t out[32])
{
	if (!hex || strlen(hex) != 64)
		return false;
	for (int i = 0; i < 32; i++) {
		unsigned int hi, lo;
		char c1 = hex[i * 2], c2 = hex[i * 2 + 1];

		if (c1 >= '0' && c1 <= '9') hi = (unsigned int)(c1 - '0');
		else if (c1 >= 'a' && c1 <= 'f') hi = (unsigned int)(c1 - 'a' + 10);
		else if (c1 >= 'A' && c1 <= 'F') hi = (unsigned int)(c1 - 'A' + 10);
		else return false;

		if (c2 >= '0' && c2 <= '9') lo = (unsigned int)(c2 - '0');
		else if (c2 >= 'a' && c2 <= 'f') lo = (unsigned int)(c2 - 'a' + 10);
		else if (c2 >= 'A' && c2 <= 'F') lo = (unsigned int)(c2 - 'A' + 10);
		else return false;

		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

static inline int sure_sha256_fd(int fd, uint8_t raw_out[32],
				 char hex_out[65])
{
	uint8_t buf[16384];
	struct sure_sha256_ctx ctx;
	struct stat st;

	if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
		return -1;
	if (lseek(fd, 0, SEEK_SET) < 0)
		return -1;
	sure_sha256_init(&ctx);
	for (;;) {
		ssize_t r = read(fd, buf, sizeof(buf));

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			break;
		sure_sha256_update(&ctx, buf, (size_t)r);
	}
	sure_sha256_final(&ctx, raw_out);
	if (hex_out)
		sure_bytes32_to_hex(raw_out, hex_out);
	return 0;
}

static inline int sure_sha256_file(const char *path, uint8_t raw_out[32],
				   char hex_out[65])
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	int rc;

	if (fd < 0)
		return -1;
	rc = sure_sha256_fd(fd, raw_out, hex_out);
	close(fd);
	return rc;
}

#endif /* _SURE_SHA256_H */
