// SPDX-License-Identifier: GPL-2.0
/*
 * HSS/LMS verification with SHA-256 and SHAKE256/256.
 */

#include <crypto/lms.h>
#include <crypto/sha2.h>
#include <crypto/sha3.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/unaligned.h>

#define LMS_N			32
#define LMS_ID_SIZE		16
#define LMS_KEY_SIZE		(2 * sizeof(u32) + LMS_ID_SIZE + LMS_N)
#define LMS_PREFIX_SIZE		(LMS_ID_SIZE + sizeof(u32) + sizeof(u16))
#define LMS_MAX_LEVELS		8

#define LMOTS_SHA256_N32_W1	0x01
#define LMOTS_SHAKE_N32_W1	0x09

#define D_PBLC			0x8080
#define D_MESG			0x8181
#define D_LEAF			0x8282
#define D_INTR			0x8383

struct lmots_params {
	u16 chains;
	u8 width;
	u8 checksum_shift;
};

static const struct lmots_params lmots_n32[] = {
	{ 265, 1, 7 },
	{ 133, 2, 6 },
	{  67, 4, 4 },
	{  34, 8, 0 },
};

struct lms_key {
	const struct lmots_params *ots;
	const u8 *id;
	const u8 *root;
	u32 type;
	u32 ots_type;
	enum hss_lms_hash hash;
	u8 height;
};

static int lms_parse_key(const u8 *key, struct lms_key *parsed)
{
	u32 ots_type = get_unaligned_be32(key + sizeof(u32));
	u32 type = get_unaligned_be32(key);
	enum hss_lms_hash hash = hss_lms_type_hash(type);
	u32 base_type, index;

	switch (hash) {
	case HSS_LMS_HASH_SHA256:
		base_type = LMS_SHA256_M32_H5;
		index = ots_type - LMOTS_SHA256_N32_W1;
		break;
	case HSS_LMS_HASH_SHAKE256:
		base_type = LMS_SHAKE_M32_H5;
		index = ots_type - LMOTS_SHAKE_N32_W1;
		break;
	default:
		return -ENOPKG;
	}

	if (index >= ARRAY_SIZE(lmots_n32))
		return -ENOPKG;

	parsed->ots = &lmots_n32[index];
	parsed->id = key + 2 * sizeof(u32);
	parsed->root = parsed->id + LMS_ID_SIZE;
	parsed->type = type;
	parsed->ots_type = ots_type;
	parsed->hash = hash;
	parsed->height = 5 * (type - base_type + 1);
	return 0;
}

static int hss_parse_key(const u8 *key, size_t key_len, u32 *levels,
			 struct lms_key *parsed)
{
	if (key_len != HSS_LMS_PUBLIC_KEY_SIZE)
		return -EBADMSG;

	*levels = get_unaligned_be32(key);
	if (!*levels || *levels > LMS_MAX_LEVELS)
		return -EBADMSG;

	return lms_parse_key(key + sizeof(u32), parsed);
}

/**
 * hss_lms_validate_key() - Validate an RFC 8554 HSS public key
 * @key: HSS public key bytes
 * @key_len: Length of @key in bytes
 *
 * Return: 0 on success, -EBADMSG for a malformed key, or -ENOPKG for an
 * unsupported parameter set.
 */
int hss_lms_validate_key(const u8 *key, size_t key_len)
{
	struct lms_key parsed;
	u32 levels;

	return hss_parse_key(key, key_len, &levels, &parsed);
}
EXPORT_SYMBOL_GPL(hss_lms_validate_key);

union lms_hash_ctx {
	struct sha256_ctx sha256;
	struct shake_ctx shake256;
};

static void lms_hash_init(union lms_hash_ctx *ctx, enum hss_lms_hash hash)
{
	if (hash == HSS_LMS_HASH_SHA256)
		sha256_init(&ctx->sha256);
	else
		shake256_init(&ctx->shake256);
}

static void lms_hash_update(union lms_hash_ctx *ctx, enum hss_lms_hash hash,
			    const u8 *data, size_t len)
{
	if (hash == HSS_LMS_HASH_SHA256)
		sha256_update(&ctx->sha256, data, len);
	else
		shake_update(&ctx->shake256, data, len);
}

static void lms_hash_final(union lms_hash_ctx *ctx, enum hss_lms_hash hash,
			   u8 *out)
{
	if (hash == HSS_LMS_HASH_SHA256)
		sha256_final(&ctx->sha256, out);
	else
		shake_squeeze(&ctx->shake256, out, LMS_N);
}

static void lms_hash(enum hss_lms_hash hash, const u8 *data, size_t len, u8 *out)
{
	if (hash == HSS_LMS_HASH_SHA256)
		sha256(data, len, out);
	else
		shake256(data, len, out, LMS_N);
}

static void lms_prefix(u8 *buf, const u8 *id, u32 index, u16 domain)
{
	memcpy(buf, id, LMS_ID_SIZE);
	put_unaligned_be32(index, buf + LMS_ID_SIZE);
	put_unaligned_be16(domain, buf + LMS_ID_SIZE + sizeof(u32));
}

static unsigned int lmots_coef(const u8 *q, unsigned int i,
			       unsigned int width)
{
	unsigned int bit = i * width;

	return (q[bit / 8] >> (8 - width - bit % 8)) & ((1U << width) - 1);
}

static void lmots_message_hash(const struct lms_key *key, u32 leaf,
			       const u8 *c, const u8 *message,
			       size_t message_len, u8 *q)
{
	unsigned int width = key->ots->width;
	unsigned int last = (1U << width) - 1;
	u8 prefix[LMS_PREFIX_SIZE];
	union lms_hash_ctx ctx;
	unsigned int sum = 0;
	unsigned int i;

	lms_prefix(prefix, key->id, leaf, D_MESG);
	lms_hash_init(&ctx, key->hash);
	lms_hash_update(&ctx, key->hash, prefix, sizeof(prefix));
	lms_hash_update(&ctx, key->hash, c, LMS_N);
	lms_hash_update(&ctx, key->hash, message, message_len);
	lms_hash_final(&ctx, key->hash, q);

	for (i = 0; i < 8 * LMS_N / width; i++)
		sum += last - lmots_coef(q, i, width);

	put_unaligned_be16(sum << key->ots->checksum_shift, q + LMS_N);
}

static void lmots_candidate(const struct lms_key *key, u32 leaf,
			    const u8 *sig, const u8 *message,
			    size_t message_len, u8 *candidate)
{
	unsigned int width = key->ots->width;
	unsigned int last = (1U << width) - 1;
	u8 chain[LMS_PREFIX_SIZE + 1 + LMS_N];
	u8 q[LMS_N + sizeof(u16)];
	u8 *value = chain + LMS_PREFIX_SIZE + 1;
	union lms_hash_ctx ctx;
	unsigned int i, j;

	lmots_message_hash(key, leaf, sig, message, message_len, q);
	sig += LMS_N;

	lms_prefix(chain, key->id, leaf, D_PBLC);
	lms_hash_init(&ctx, key->hash);
	lms_hash_update(&ctx, key->hash, chain, LMS_PREFIX_SIZE);

	for (i = 0; i < key->ots->chains; i++, sig += LMS_N) {
		put_unaligned_be16(i, chain + LMS_PREFIX_SIZE - sizeof(u16));
		memcpy(value, sig, LMS_N);
		for (j = lmots_coef(q, i, width); j < last; j++) {
			chain[LMS_PREFIX_SIZE] = j;
			lms_hash(key->hash, chain, sizeof(chain), value);
		}
		lms_hash_update(&ctx, key->hash, value, LMS_N);
	}

	lms_hash_final(&ctx, key->hash, candidate);
}

static size_t lms_sig_size(const struct lms_key *key)
{
	/* q, LM-OTS type, C, the chain values, LMS type, and the path. */
	return 3 * sizeof(u32) + LMS_N * (1 + key->ots->chains + key->height);
}

static int lms_verify(const struct lms_key *key, const u8 *sig,
		      const u8 *message, size_t message_len)
{
	const u8 *path = sig + lms_sig_size(key) - key->height * LMS_N;
	u8 input[LMS_PREFIX_SIZE + 2 * LMS_N];
	u8 *children = input + LMS_PREFIX_SIZE;
	u32 leaf = get_unaligned_be32(sig);
	u32 node = 1U << key->height;
	u8 hash[LMS_N];

	if (leaf >= node ||
	    get_unaligned_be32(sig + sizeof(u32)) != key->ots_type ||
	    get_unaligned_be32(path - sizeof(u32)) != key->type)
		return -EBADMSG;

	node += leaf;
	lms_prefix(input, key->id, node, D_LEAF);
	lmots_candidate(key, leaf, sig + 2 * sizeof(u32), message,
			message_len, children);
	lms_hash(key->hash, input, LMS_PREFIX_SIZE + LMS_N, hash);

	while (node > 1) {
		lms_prefix(input, key->id, node / 2, D_INTR);
		if (node & 1) {
			memcpy(children, path, LMS_N);
			memcpy(children + LMS_N, hash, LMS_N);
		} else {
			memcpy(children, hash, LMS_N);
			memcpy(children + LMS_N, path, LMS_N);
		}
		lms_hash(key->hash, input, sizeof(input), hash);
		path += LMS_N;
		node /= 2;
	}

	return memcmp(hash, key->root, LMS_N) ? -EKEYREJECTED : 0;
}

/**
 * hss_lms_verify() - Verify an HSS/LMS signature
 * @key: HSS public key bytes
 * @key_len: Length of @key in bytes
 * @sig: HSS signature bytes
 * @sig_len: Length of @sig in bytes
 * @message: Message bytes
 * @message_len: Length of @message in bytes
 *
 * Return: 0 on success, -EKEYREJECTED for a mismatched signature, -EBADMSG
 * for malformed encodings, or -ENOPKG for an unsupported parameter set.
 */
int hss_lms_verify(const u8 *key, size_t key_len, const u8 *sig, size_t sig_len,
		   const u8 *message, size_t message_len)
{
	struct lms_key parsed;
	enum hss_lms_hash hash;
	u32 levels;
	int ret;

	ret = hss_parse_key(key, key_len, &levels, &parsed);
	if (ret)
		return ret;

	if (sig_len < sizeof(u32) || get_unaligned_be32(sig) != levels - 1)
		return -EBADMSG;
	sig += sizeof(u32);
	sig_len -= sizeof(u32);
	hash = parsed.hash;

	while (--levels) {
		size_t size = lms_sig_size(&parsed);

		if (sig_len < size + LMS_KEY_SIZE)
			return -EBADMSG;

		ret = lms_verify(&parsed, sig, sig + size, LMS_KEY_SIZE);
		if (ret)
			return ret;

		ret = lms_parse_key(sig + size, &parsed);
		if (ret)
			return ret;

		/* Every level of the HSS hierarchy uses the same hash. */
		if (parsed.hash != hash)
			return -EBADMSG;

		sig += size + LMS_KEY_SIZE;
		sig_len -= size + LMS_KEY_SIZE;
	}

	if (sig_len != lms_sig_size(&parsed))
		return -EBADMSG;

	return lms_verify(&parsed, sig, message, message_len);
}
EXPORT_SYMBOL_GPL(hss_lms_verify);

MODULE_DESCRIPTION("HSS/LMS signature verification");
MODULE_LICENSE("GPL");
