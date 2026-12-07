/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _CRYPTO_LMS_H
#define _CRYPTO_LMS_H

#include <linux/types.h>
#include <linux/unaligned.h>

#define HSS_LMS_PUBLIC_KEY_SIZE 60
/* Eight H25/W1 signatures, seven LMS public keys and the HSS count. */
#define HSS_LMS_SIGNATURE_MAX_SIZE 74988

#define LMS_SHA256_M32_H5	0x05
#define LMS_SHA256_M32_H25	0x09
#define LMS_SHAKE_M32_H5	0x0f
#define LMS_SHAKE_M32_H25	0x13

enum hss_lms_hash {
	HSS_LMS_HASH_UNKNOWN,
	HSS_LMS_HASH_SHA256,
	HSS_LMS_HASH_SHAKE256,
};

static inline enum hss_lms_hash hss_lms_type_hash(u32 type)
{
	if (type >= LMS_SHA256_M32_H5 && type <= LMS_SHA256_M32_H25)
		return HSS_LMS_HASH_SHA256;
	if (type >= LMS_SHAKE_M32_H5 && type <= LMS_SHAKE_M32_H25)
		return HSS_LMS_HASH_SHAKE256;
	return HSS_LMS_HASH_UNKNOWN;
}

static inline enum hss_lms_hash hss_lms_key_hash(const u8 *key, size_t key_len)
{
	if (key_len != HSS_LMS_PUBLIC_KEY_SIZE)
		return HSS_LMS_HASH_UNKNOWN;

	return hss_lms_type_hash(get_unaligned_be32(key + sizeof(u32)));
}

int hss_lms_validate_key(const u8 *key, size_t key_len);
int hss_lms_verify(const u8 *key, size_t key_len, const u8 *sig, size_t sig_len,
		   const u8 *message, size_t message_len);

#endif /* _CRYPTO_LMS_H */
