/*
Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.
*/

#include "daemon.h"
#include "log.h"
#include "sha256.h"

#include <stdlib.h>
#include <string.h>

#include <cstdio>

extern "C" {
#include "aes.h"
}

static_assert(AES_KEYLEN == 32 && AES_BLOCKLEN == 16,
              "mc4 needs AES-256, build it with AES_FLAGS");

static const unsigned char MC4_KEY[] = "304c6528f659c766110239a51cl5dd9c";
static const unsigned char MC4_IV[] = "u@}kzW2u[u(8DWar";

static int base64_value(unsigned char c) {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';

  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;

  if (c >= '0' && c <= '9')
    return c - '0' + 52;

  if (c == '+')
    return 62;

  if (c == '/')
    return 63;

  return c == '=' ? 0 : -1;
}

static uint8_t *base64_decode(const uint8_t *src, size_t len, size_t *out_len) {
  size_t count = 0;

  for (size_t i = 0; i < len; i++)
    if (base64_value(src[i]) >= 0)
      count++;

  if (!count || count % 4)
    return nullptr;

  uint8_t *out = (uint8_t *)malloc(count / 4 * 3);

  if (!out)
    return nullptr;

  uint8_t *pos = out;
  int block[4];
  size_t filled = 0;
  int pad = 0;

  for (size_t i = 0; i < len; i++) {
    int value = base64_value(src[i]);

    if (value < 0)
      continue;

    if (src[i] == '=')
      pad++;

    block[filled++] = value;

    if (filled < 4)
      continue;

    *pos++ = (uint8_t)((block[0] << 2) | (block[1] >> 4));
    *pos++ = (uint8_t)((block[1] << 4) | (block[2] >> 2));
    *pos++ = (uint8_t)((block[2] << 6) | block[3]);
    filled = 0;

    if (pad) {
      if (pad > 2) {
        free(out);
        return nullptr;
      }

      pos -= pad;
      break;
    }
  }

  *out_len = (size_t)(pos - out);

  return out;
}

uint8_t *mc4_decrypt(const uint8_t *data, size_t size, size_t *out_size) {
  size_t raw_size = 0;
  uint8_t *raw = base64_decode(data, size, &raw_size);

  if (!raw) {
    hen_log(ERROR, "[Cheats] MC4 text of %zu bytes is not valid base64", size);
    return nullptr;
  }

  if (raw_size < AES_BLOCKLEN || (raw_size % AES_BLOCKLEN) != 0) {
    hen_log(ERROR, "[Cheats] MC4 data of %zu bytes is not whole AES blocks",
            raw_size);
    free(raw);
    return nullptr;
  }

  uint8_t *plain = (uint8_t *)calloc(raw_size + 1, sizeof(uint8_t));

  if (!plain) {
    free(raw);
    return nullptr;
  }

  memcpy(plain, raw, raw_size);
  free(raw);

  struct AES_ctx ctx;

  AES_init_ctx_iv(&ctx, MC4_KEY, MC4_IV);
  AES_CBC_decrypt_buffer(&ctx, plain, raw_size);

  size_t pad = plain[raw_size - 1];

  if (pad && pad <= AES_BLOCKLEN && pad <= raw_size)
    raw_size -= pad;

  plain[raw_size] = 0;
  *out_size = raw_size;

  return plain;
}

void sha256_digest(const uint8_t *data, size_t size, uint8_t digest[32]) {
  sha256_ctx ctx;

  sha256_init(&ctx);
  sha256_update(&ctx, data, size);
  sha256_final(&ctx, digest);
}

std::string sha256_hex(const uint8_t *data, size_t size) {
  uint8_t digest[32];
  char text[65];

  sha256_digest(data, size, digest);

  for (int i = 0; i < 32; i++)
    snprintf(text + i * 2, sizeof(text) - i * 2, "%02x", digest[i]);

  return text;
}
