/*
SHA-256, based on the public-domain implementation by Brad Conte
(https://github.com/B-Con/crypto-algorithms). The algorithm code is public
domain; this file as a whole is distributed under the same terms as the rest
of nexHEN, GPL-3.0-or-later.
*/

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint8_t data[64];
  uint32_t datalen;
  uint64_t bitlen;
  uint32_t state[8];
} sha256_ctx;

void sha256_init(sha256_ctx *ctx);
void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *ctx, uint8_t hash[32]);
void sha256_text(const uint8_t hash[32], char out[65]);
int sha256_file(const char *path, char out[65]);

#ifdef __cplusplus
}
#endif
